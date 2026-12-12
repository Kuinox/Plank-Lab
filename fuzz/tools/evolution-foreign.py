#!/usr/bin/env python3
"""EVF1 inputs: files from pyarrow / DuckDB / polars with an evolving schema over a fixed column vocabulary, each wrapped
with a JSON sidecar of the values pyarrow reads back (the oracle for Plank's generated row readers).

usage: uv run --no-project --with pyarrow --with duckdb --with polars python -I evolution-foreign.py <out-dir> [count] [seed]

Vocabulary (column name -> what the EVF1 row types expect):
  id  INT64 required (always written)      i32 INT32        i64 INT64        f64 DOUBLE      f32 FLOAT
  s   STRING                               ts  TIMESTAMP(us, local)        tz  TIMESTAMP(us, UTC)
  d   DATE                                 dec DECIMAL(9, 2)
Per file each column is present or absent, nullable or not, and written with a drawn variant: narrower/wider ints,
float32/float64, binary instead of string, timestamp unit ms/us/ns, with or without time zone, INT96 (pyarrow), decimal
precision/scale/physical layout (INT32/INT64/FLBA per writer). Output: <writer>-<n>.bin = b"\\xdaEVF1" + u32 json length +
json + parquet bytes; json = {"writer", "variants", "rows", "cols": {name: [canonical value or null, ...]}}.
Canonical values: ints as decimal text, floats as IEEE bit patterns (hex), strings/binary as hex of the bytes, timestamps as
.NET ticks (100 ns since 0001-01-01, UTC instant for tz columns, wall clock otherwise), dates as .NET day numbers, decimals
as normalized decimal text.
"""
import datetime, decimal, io, json, os, random, struct, sys

import pyarrow as pa
import pyarrow.parquet as pq

out = sys.argv[1]
count = int(sys.argv[2]) if len(sys.argv) > 2 else 60
seed = int(sys.argv[3]) if len(sys.argv) > 3 else 1
os.makedirs(out, exist_ok=True)
rnd = random.Random(seed)
EPOCH_TICKS = 621355968000000000
EPOCH_DAY = 719162


def canon(col_type, value):
    if value is None:
        return None
    if pa.types.is_integer(col_type):
        return str(value)
    if pa.types.is_float64(col_type):
        return '%016x' % struct.unpack('<Q', struct.pack('<d', value))[0]
    if pa.types.is_float32(col_type):
        return '%08x' % struct.unpack('<I', struct.pack('<f', value))[0]
    if pa.types.is_string(col_type) or pa.types.is_large_string(col_type):
        return value.encode('utf-8').hex()
    if pa.types.is_binary(col_type) or pa.types.is_large_binary(col_type):
        return bytes(value).hex()
    if pa.types.is_date32(col_type):
        return str((value - datetime.date(1970, 1, 1)).days + EPOCH_DAY)
    if pa.types.is_decimal(col_type):
        return format(value.normalize(), 'f') if value != 0 else '0'
    raise TypeError(col_type)


def canon_timestamps(arr):
    """.NET ticks of a timestamp array (int64 values in the array's unit), floor division to 100 ns."""
    unit = arr.type.unit
    per_tick = {'s': None, 'ms': None, 'us': None, 'ns': 100}[unit]
    ints = arr.cast(pa.int64()).to_pylist()
    out = []
    for v in ints:
        if v is None:
            out.append(None)
        elif unit == 'ns':
            out.append(str(EPOCH_TICKS + v // 100))
        else:
            mult = {'s': 10_000_000, 'ms': 10_000, 'us': 10}[unit]
            out.append(str(EPOCH_TICKS + v * mult))
    return out


def draw_rows():
    return rnd.choice([1, 3, 17, 100, 600])


def ts_value(unit):
    # 1700..2200 so every unit (ns included) can hold it
    lo, hi = -8_520_336_000, 7_258_118_400  # seconds
    s = rnd.choice([0, -1, 1, lo, hi, rnd.randrange(lo, hi)])
    frac = {'s': 0, 'ms': rnd.randrange(1000), 'us': rnd.randrange(10**6), 'ns': rnd.randrange(10**9)}[unit]
    return s * {'s': 1, 'ms': 1000, 'us': 10**6, 'ns': 10**9}[unit] + frac


def canonical_values(name, typ, n):
    if pa.types.is_integer(typ):
        bits = typ.bit_width
        lo, hi = -(1 << (bits - 1)), (1 << (bits - 1)) - 1
        return [rnd.choice([lo, hi, 0, -1, rnd.randint(lo, hi)]) for _ in range(n)]
    if pa.types.is_floating(typ):
        vals = [rnd.choice([0.0, -0.0, 1.5, float('inf'), float('-inf'), float('nan'), rnd.uniform(-1e6, 1e6)]) for _ in range(n)]
        return [struct.unpack('<f', struct.pack('<f', v))[0] for v in vals] if typ == pa.float32() else vals
    if pa.types.is_string(typ):
        return [rnd.choice(['', 'a', 'é', 'k' + str(rnd.randrange(1000))]) for _ in range(n)]
    if pa.types.is_timestamp(typ):
        return [ts_value('us') for _ in range(n)]
    if pa.types.is_date32(typ):
        return [datetime.date(1970, 1, 1) + datetime.timedelta(days=rnd.choice([0, -1, -719162, 2932896, rnd.randrange(-700000, 2900000)])) for _ in range(n)]
    q = decimal.Decimal('0.01')
    return [(decimal.Decimal(rnd.randrange(-(10**9) + 1, 10**9)) * q).quantize(q) for _ in range(n)]


def build_table():
    """A pyarrow table over the vocabulary with drawn variants; returns (table, variants, int96_columns)."""
    n = draw_rows()
    nullp = rnd.choice([0.0, 0.2])
    variants, fields, arrays, int96 = {}, [], [], []

    def col(name, typ, values, nullable):
        if nullable and nullp:
            values = [None if rnd.random() < nullp else v for v in values]
        fields.append(pa.field(name, typ, nullable=nullable))
        arrays.append(pa.array(values, type=typ))

    col('id', pa.int64(), list(range(n)), False)
    for name in ['i32', 'i64', 'f64', 'f32', 's', 'ts', 'tz', 'd', 'dec']:
        if rnd.random() < 0.2:
            variants[name] = 'absent'
            continue
        nullable = rnd.random() < 0.6
        canonical = rnd.random() < 0.75
        if canonical:
            typ = {'i32': pa.int32(), 'i64': pa.int64(), 'f64': pa.float64(), 'f32': pa.float32(), 's': pa.string(),
                   'ts': pa.timestamp('us', tz='UTC'), 'tz': pa.timestamp('us', tz='UTC'), 'd': pa.date32(),
                   'dec': pa.decimal128(9, 2)}[name]
            vals = canonical_values(name, typ, n)
            variants[name] = 'canonical ' + str(typ) + ('' if nullable else ' not null')
            col(name, typ, vals, nullable)
            continue
        if name in ('i32', 'i64'):
            typ = rnd.choice([pa.int32(), pa.int32(), pa.int64(), pa.int16(), pa.int8(), pa.uint32()] if name == 'i32'
                             else [pa.int64(), pa.int64(), pa.int32(), pa.uint64()])
            bits = typ.bit_width
            signed = pa.types.is_signed_integer(typ)
            lo, hi = (-(1 << (bits - 1)), (1 << (bits - 1)) - 1) if signed else (0, (1 << bits) - 1)
            vals = [rnd.choice([lo, hi, 0, -1 if signed else 1, rnd.randint(lo, hi)]) for _ in range(n)]
        elif name in ('f64', 'f32'):
            typ = rnd.choice([pa.float64(), pa.float32()]) if rnd.random() < 0.3 else (pa.float64() if name == 'f64' else pa.float32())
            vals = [rnd.choice([0.0, -0.0, 1.5, -2.25, float('inf'), float('-inf'), float('nan'), rnd.uniform(-1e6, 1e6)]) for _ in range(n)]
            if typ == pa.float32():
                vals = [struct.unpack('<f', struct.pack('<f', v))[0] for v in vals]
        elif name == 's':
            typ = rnd.choice([pa.string(), pa.string(), pa.binary(), pa.large_string()])
            vals = [rnd.choice(['', 'a', 'é', 'k' + str(rnd.randrange(1000)), 'z' * rnd.randrange(40)]) for _ in range(n)]
            if pa.types.is_binary(typ):
                vals = [v.encode('utf-8') for v in vals]
        elif name in ('ts', 'tz'):
            unit = rnd.choice(['ms', 'us', 'us', 'ns'])
            tzv = ('UTC' if name == 'tz' else None) if rnd.random() < 0.8 else ('UTC' if name == 'ts' else None)
            typ = pa.timestamp(unit, tz=tzv)
            vals = [ts_value(unit) for _ in range(n)]
            if rnd.random() < 0.3:
                int96.append(name)
                variants[name + '_int96'] = True
        elif name == 'd':
            typ = pa.date32()
            vals = [datetime.date(1970, 1, 1) + datetime.timedelta(days=rnd.choice([0, -1, 1, -719162, 2932896, rnd.randrange(-700000, 2900000)])) for _ in range(n)]
        else:
            p, sc = rnd.choice([(9, 2), (9, 2), (9, 3), (8, 2), (18, 2), (5, 0), (20, 2)])
            typ = pa.decimal128(p, sc)
            q = decimal.Decimal(1).scaleb(-sc)
            vals = [(decimal.Decimal(rnd.randrange(-(10**p) + 1, 10**p)) * q).quantize(q) for _ in range(n)]
        variants[name] = str(typ) + ('' if nullable else ' not null')
        col(name, typ, vals, nullable)
    return pa.table(arrays, schema=pa.schema(fields)), variants, int96


def write_pyarrow(table, int96):
    buf = io.BytesIO()
    kw = dict(version=rnd.choice(['1.0', '2.4', '2.6']), data_page_version=rnd.choice(['1.0', '2.0']),
              use_dictionary=rnd.random() < 0.5, compression=rnd.choice(['none', 'snappy', 'zstd']),
              write_statistics=True)
    if int96:
        # pyarrow writes INT96 for every timestamp column when asked; keep only the drawn ones as timestamps elsewhere
        kw['use_deprecated_int96_timestamps'] = True
    pq.write_table(table, buf, **kw)
    return buf.getvalue()


def write_duckdb(table):
    import duckdb
    con = duckdb.connect()
    con.register('t', table)
    path = os.path.join(out, '.duck.parquet')
    con.execute(f"COPY t TO '{path}' (FORMAT PARQUET, COMPRESSION {rnd.choice(['uncompressed', 'snappy', 'zstd'])}, "
                f"ROW_GROUP_SIZE {rnd.choice([2, 50, 100000])})")
    con.close()
    data = open(path, 'rb').read()
    os.remove(path)
    return data


def write_polars(table):
    import polars as pl
    df = pl.from_arrow(table)
    buf = io.BytesIO()
    df.write_parquet(buf, compression=rnd.choice(['uncompressed', 'snappy', 'zstd']), statistics=True,
                     row_group_size=rnd.choice([2, 50, 100000]))
    return buf.getvalue()


made = 0
attempts = 0
while made < count and attempts < count * 5:
    attempts += 1
    table, variants, int96 = build_table()
    writer = rnd.choice(['pyarrow', 'pyarrow', 'duckdb', 'polars'])
    if writer != 'pyarrow':
        int96 = []
    try:
        data = write_pyarrow(table, int96) if writer == 'pyarrow' else write_duckdb(table) if writer == 'duckdb' else write_polars(table)
        back = pq.read_table(io.BytesIO(data))
    except Exception as e:  # noqa: BLE001  (a writer refusing a type combination)
        continue
    cols = {}
    for name in back.column_names:
        arr = back.column(name).combine_chunks()
        if pa.types.is_timestamp(arr.type):
            cols[name] = canon_timestamps(arr)
        else:
            try:
                cols[name] = [canon(arr.type, v) for v in arr.to_pylist()]
            except TypeError:
                continue  # a type the EVF1 row types never read (e.g. a writer-specific mapping)
    doc = json.dumps({'writer': writer, 'variants': variants, 'rows': back.num_rows, 'cols': cols}).encode()
    with open(os.path.join(out, f'{writer}-{seed}-{made:04d}.bin'), 'wb') as f:
        f.write(b'\xdaEVF1' + struct.pack('<I', len(doc)) + doc + data)
    made += 1
print(f'evolution-foreign: {made} files ({attempts} attempts)')
