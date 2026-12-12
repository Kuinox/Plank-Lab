#!/usr/bin/env python3
"""External readers over Plank-written files (PLANK_INTEROP_DUMP output).

usage: uv run --no-project --with pyarrow --with duckdb --with polars python -I interop-check.py <dir> <out.jsonl> [timeout]

Each file is checked in its own subprocess (an abort in a native reader is recorded, not fatal):
  pyarrow  : ParquetFile with page checksum verification, every metadata accessor (schema, key-value metadata, every
             row group / column chunk field, statistics min/max/null/distinct, page index presence, sorting columns),
             full read_table, a dataset equality filter on the first primitive column (count must match a scan).
  duckdb   : read_parquet (full), parquet_metadata(), parquet_schema().
  polars   : read_parquet (full).
Values: every reader's rows are canonicalised (floats by bit pattern, bytes as hex, decimals normalised, datetimes as
naive ISO strings in UTC, nested values recursively) and compared with pyarrow's.
"""
import json, os, subprocess, sys

WORKER = r'''
import json, sys, struct, math, decimal, datetime, uuid
f = sys.argv[1]
out = {"file": f.split("/")[-1], "errors": [], "mismatches": [], "warnings": []}
import warnings
warnings.simplefilter("always")

def canon(v):
    if v is None: return None
    if isinstance(v, bool): return v
    if isinstance(v, float): return "f:" + struct.pack("<d", v).hex() if not math.isnan(v) else "nan"
    if isinstance(v, int): return int(v)
    if isinstance(v, (bytes, bytearray, memoryview)): return "b:" + bytes(v).hex()
    if isinstance(v, decimal.Decimal): return "d:" + format(v.normalize(), "f") if v == v else "d:nan"
    if isinstance(v, datetime.datetime):
        if v.tzinfo is not None: v = v.astimezone(datetime.timezone.utc).replace(tzinfo=None)
        return "t:" + v.isoformat()
    if isinstance(v, (datetime.date, datetime.time, datetime.timedelta)): return "t:" + str(v)
    if isinstance(v, uuid.UUID): return "b:" + v.bytes.hex()
    if isinstance(v, str):
        if len(v) == 36 and v.count("-") == 4:
            try: return "b:" + uuid.UUID(v).bytes.hex()
            except ValueError: pass
        return v
    if isinstance(v, dict): return {str(k): canon(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        # map columns: list of (key, value) pairs in pyarrow, dict elsewhere
        if v and all(isinstance(x, tuple) and len(x) == 2 for x in v): return {str(canon(k)): canon(x) for k, x in v}
        return [canon(x) for x in v]
    return repr(v)

def rows(table):
    import pyarrow as pa
    cols = table.column_names
    data = {}
    for c in cols:
        col = table.column(c)
        t = col.type
        # Temporal values as integers in one unit (readers differ in units and datetime range).
        scale = {"s": 1_000_000_000, "ms": 1_000_000, "us": 1_000, "ns": 1}
        if pa.types.is_timestamp(t) or pa.types.is_time32(t) or pa.types.is_time64(t) or pa.types.is_duration(t):
            ints = col.cast(pa.int64() if not pa.types.is_time32(t) else pa.int32()).to_pylist()
            data[c] = [None if x is None else "n:" + str(x * scale[t.unit]) for x in ints]
            continue
        try:
            data[c] = [canon(x) for x in col.to_pylist()]
        except ValueError:
            # nested nanosecond timestamps: compare the textual form
            data[c] = [str(x) for x in col.cast(pa.string()).to_pylist()] if not pa.types.is_nested(t) else ["<nested-ns>"] * len(col)
    return cols, data

ref = None
try:
    import pyarrow as pa, pyarrow.parquet as pq, pyarrow.dataset as ds, pyarrow.compute as pc
    with warnings.catch_warnings(record=True) as w:
        pf = pq.ParquetFile(f, page_checksum_verification=True)
        md = pf.metadata
        _ = md.schema.to_arrow_schema(); _ = md.metadata; _ = md.created_by; _ = md.num_rows; _ = md.format_version
        for g in range(md.num_row_groups):
            rg = md.row_group(g)
            _ = rg.num_rows; _ = rg.total_byte_size
            try: _ = rg.sorting_columns
            except AttributeError: pass
            for c in range(rg.num_columns):
                cc = rg.column(c)
                _ = (cc.path_in_schema, cc.physical_type, cc.encodings, cc.compression, cc.num_values,
                     cc.total_compressed_size, cc.total_uncompressed_size, cc.data_page_offset,
                     cc.dictionary_page_offset, cc.has_dictionary_page, cc.has_column_index, cc.has_offset_index)
                s = cc.statistics
                if s is not None:
                    _ = (s.has_min_max, s.null_count, s.distinct_count, s.num_values, s.physical_type, s.logical_type)
                    if s.has_min_max: _ = (s.min, s.max, s.min_raw, s.max_raw)
        ref = pf.read()
        out["warnings"] += [f"pyarrow: {x.message}" for x in w]
    out["rows"] = ref.num_rows
except Exception as e:
    out["errors"].append(f"pyarrow: {type(e).__name__}: {str(e)[:300]}")

refcols = None
if ref is not None:
    refcols, refrows = rows(ref)
    # dataset equality filter on the first primitive column with a non-null value
    try:
        for name in ref.column_names:
            t = ref.schema.field(name).type
            if pa.types.is_signed_integer(t) or pa.types.is_string(t) or pa.types.is_date(t) or pa.types.is_boolean(t):
                vals = [v for v in ref.column(name).to_pylist() if v is not None]
                if not vals: continue
                probe = vals[len(vals) // 2]
                want = sum(1 for v in ref.column(name).to_pylist() if v == probe)
                got = ds.dataset(f).to_table(filter=ds.field(name) == probe).num_rows
                if got != want: out["mismatches"].append(f"pyarrow dataset filter {name} == {probe!r}: {got} rows, scan has {want}")
                break
    except Exception as e:
        out["errors"].append(f"pyarrow dataset filter: {type(e).__name__}: {str(e)[:300]}")

def compare(reader, cols, data):
    if refcols is None: return
    for c in refcols:
        if c not in data:
            out["mismatches"].append(f"{reader}: column {c} missing"); continue
        a, b = refrows[c], data[c]
        if len(a) != len(b):
            out["mismatches"].append(f"{reader}: column {c} has {len(b)} rows, pyarrow {len(a)}"); continue
        for i, (x, y) in enumerate(zip(a, b)):
            if x != y:
                out["mismatches"].append(f"{reader}: column {c} row {i}: {str(y)[:120]} vs pyarrow {str(x)[:120]}"); break

try:
    import duckdb
    con = duckdb.connect()
    t = con.execute("select * from read_parquet(?)", [f]).to_arrow_table()
    con.execute("select * from parquet_metadata(?)", [f]).fetchall()
    con.execute("select * from parquet_schema(?)", [f]).fetchall()
    compare("duckdb", *rows(t))
except Exception as e:
    out["errors"].append(f"duckdb: {type(e).__name__}: {str(e)[:300]}")

try:
    import polars as pl
    t = pl.read_parquet(f).to_arrow()
    compare("polars", *rows(t))
except BaseException as e:  # polars raises PanicException (a BaseException) on some inputs
    out["errors"].append(f"polars: {type(e).__name__}: {str(e)[:300]}")

print(json.dumps(out))
'''

def main():
    d, out_path = sys.argv[1], sys.argv[2]
    timeout = int(sys.argv[3]) if len(sys.argv) > 3 else 120
    files = sorted(x for x in os.listdir(d) if x.endswith(".parquet"))
    with open(out_path, "w") as out:
        for i, name in enumerate(files):
            path = os.path.join(d, name)
            try:
                p = subprocess.run([sys.executable, "-I", "-c", WORKER, path], capture_output=True, text=True, timeout=timeout)
                if p.returncode != 0:
                    rec = {"file": name, "errors": [f"worker exit {p.returncode}: {p.stderr.strip().splitlines()[-1] if p.stderr.strip() else ''}"], "mismatches": [], "warnings": []}
                else:
                    rec = json.loads(p.stdout.strip().splitlines()[-1])
            except subprocess.TimeoutExpired:
                rec = {"file": name, "errors": [f"timeout {timeout}s"], "mismatches": [], "warnings": []}
            out.write(json.dumps(rec) + "\n")
            out.flush()
            if (i + 1) % 100 == 0:
                print(f"{i + 1}/{len(files)}", file=sys.stderr)

if __name__ == "__main__":
    main()
