#!/usr/bin/env python3
"""Foreign-written Parquet files holding logical types at their limits, for Plank's read APIs vs pyarrow.

usage: uv run --no-project --with pyarrow --with duckdb python -I logical-limits.py <out-dir>

Each file holds one family of extreme values (nullable, with a null between them) through one writer:
  pyarrow: DECIMAL(p,s) as FLBA and as INT32/INT64 (store_decimal_as_integer) with +-(10^p-1), 0, smallest steps, p in
           1/9/10/18/19/38 and s in 0/p/p/2; DECIMAL256(76) (pyarrow-only); TIMESTAMP s/ms/us/ns with and without UTC
           adjustment at int64 min/max, year 0001/9999, pre-1970, the epoch +-1; INT96 (deprecated) at the ns range ends;
           DATE32 at int32 min/max, 0001-01-01, 9999-12-31, -1; TIME32(ms)/TIME64(us,ns) at 0, the last tick of the
           day; UUID (extension) at all-zero / all-FF; FLOAT16 extremes; INT8..UINT64 extremes; DURATION.
  duckdb : HUGEINT/UHUGEINT min/max, DECIMAL(38,0/10/38) extremes, TIMESTAMP/_S/_MS/_NS/TZ at their ranges and
           infinity, DATE extremes and +-infinity, TIME 00:00 / 23:59:59.999999 / 24:00:00, TIMETZ, UUID extremes,
           INTERVAL extremes, UTINYINT..UBIGINT max.
Files that a writer refuses are skipped (logged). A sidecar <file>.json records the writer and family.
"""
import json, os, sys, traceback

out = sys.argv[1]
os.makedirs(out, exist_ok=True)
written = []

def log(*a): print(*a, file=sys.stderr)

def pa_file(name, table, **kw):
    import pyarrow.parquet as pq
    path = os.path.join(out, f"pa-{name}.parquet")
    try:
        pq.write_table(table, path, **kw)
        written.append(path)
    except Exception as e:
        log(f"pyarrow skip {name}: {type(e).__name__}: {e}")

def pyarrow_files():
    import pyarrow as pa, decimal
    D = decimal.Decimal
    decimal.getcontext().prec = 80
    def with_null(xs): return xs[:1] + [None] + xs[1:]

    # DECIMAL
    for p, s in [(1, 0), (9, 0), (9, 9), (9, 4), (10, 2), (18, 0), (18, 18), (18, 9), (19, 4), (38, 0), (38, 38), (38, 19), (38, 10)]:
        top = D(10) ** p - 1
        q = D(10) ** -s if s else D(1)
        vals = [top * q, -top * q, D(0), q, -q, (top // 2) * q, -(top // 2) * q]
        t = pa.table({"d": pa.array(with_null(vals), pa.decimal128(p, s))})
        pa_file(f"decimal-{p}-{s}-flba", t)
        if p <= 18:
            pa_file(f"decimal-{p}-{s}-int", t, store_decimal_as_integer=True)
        pa_file(f"decimal-{p}-{s}-flba-dict", t, use_dictionary=True)
    for p, s in [(76, 0), (76, 38), (39, 2)]:
        top = D(10) ** p - 1
        q = D(10) ** -s if s else D(1)
        t = pa.table({"d": pa.array(with_null([top * q, -top * q, D(0), q]), pa.decimal256(p, s))})
        pa_file(f"decimal256-{p}-{s}", t)

    # TIMESTAMP: raw int64 per unit so any value can be stored
    i64 = 2**63 - 1
    per_unit = {
        "ms": [i64, -i64, 253402300799999, -62135596800000, -1, 0, 1],
        "us": [i64, -i64, 253402300799999999, -62135596800000000, -1, 0, 1],
        "ns": [i64, -i64, -1, 0, 1, -9223372036854775807],
    }
    for unit, vals in per_unit.items():
        for tz in (None, "UTC", "+05:30"):
            arr = pa.array(with_null(vals), pa.int64()).cast(pa.timestamp(unit, tz))
            t = pa.table({"t": arr})
            name = f"timestamp-{unit}-{'naive' if tz is None else 'utc' if tz == 'UTC' else 'offset'}"
            # parquet has no 's' unit: pyarrow coerces to ms (overflow for the extremes, so coerce safely)
            kw = {"coerce_timestamps": None} if unit != "s" else {"coerce_timestamps": "ms", "allow_truncated_timestamps": True}
            try:
                pa_file(name, t, **kw)
            except Exception as e:
                log(f"skip {name}: {e}")
        # in-range set that survives the s->ms coercion
    safe_s = [253402300799, -62135596800, -1, 0, 1]
    pa_file("timestamp-s-coerced", pa.table({"t": pa.array(with_null(safe_s), pa.int64()).cast(pa.timestamp("s"))}))
    # INT96
    ns_vals = [i64, -i64, -1, 0, 1, 253402300799000000000 // 1000 * 0 + 9214646400000000000]
    pa_file("int96-ns", pa.table({"t": pa.array(with_null(ns_vals), pa.int64()).cast(pa.timestamp("ns"))}),
            use_deprecated_int96_timestamps=True)
    pa_file("int96-us-range", pa.table({"t": pa.array(with_null([253402300799999999, -62135596800000000, 0]), pa.int64()).cast(pa.timestamp("us"))}),
            use_deprecated_int96_timestamps=True, coerce_timestamps=None)

    # DATE32
    i32 = 2**31 - 1
    pa_file("date32", pa.table({"d": pa.array(with_null([i32, -i32 - 1, 2932896, -719162, -1, 0, 1]), pa.int32()).cast(pa.date32())}))
    pa_file("date32-dict", pa.table({"d": pa.array(with_null([2932896, -719162, -1, 0]), pa.int32()).cast(pa.date32())}), use_dictionary=True)

    # TIME
    pa_file("time32-ms", pa.table({"t": pa.array(with_null([0, 86399999, 1, 43200000]), pa.int32()).cast(pa.time32("ms"))}))
    pa_file("time64-us", pa.table({"t": pa.array(with_null([0, 86399999999, 1]), pa.int64()).cast(pa.time64("us"))}))
    pa_file("time64-ns", pa.table({"t": pa.array(with_null([0, 86399999999999, 1, 999]), pa.int64()).cast(pa.time64("ns"))}))
    # out of the day (not valid per spec): Plank must refuse with CorruptParquetException or return pyarrow's value
    pa_file("time32-ms-outside", pa.table({"t": pa.array(with_null([86400000, -1, i32]), pa.int32()).cast(pa.time32("ms"))}))
    pa_file("time64-us-outside", pa.table({"t": pa.array(with_null([86400000000, -1, i64]), pa.int64()).cast(pa.time64("us"))}))

    # UUID
    try:
        u = pa.array(with_null([b"\x00" * 16, b"\xff" * 16, bytes(range(16))]), pa.binary(16))
        pa_file("uuid", pa.table({"u": pa.ExtensionArray.from_storage(pa.uuid(), u)}))
    except Exception as e:
        log(f"uuid skip: {e}")

    # FLOAT16
    import numpy as np
    pa_file("float16", pa.table({"h": pa.array(with_null(list(np.array([65504, -65504, 6e-08, -0.0, np.inf, -np.inf, np.nan], dtype=np.float16))), pa.float16())}))

    # integer annotations
    ints = {
        "int8": (pa.int8(), [127, -128, 0, -1]), "uint8": (pa.uint8(), [255, 0, 128]),
        "int16": (pa.int16(), [32767, -32768]), "uint16": (pa.uint16(), [65535, 0, 32768]),
        "int32": (pa.int32(), [i32, -i32 - 1]), "uint32": (pa.uint32(), [2**32 - 1, 0, 2**31]),
        "int64": (pa.int64(), [i64, -i64 - 1]), "uint64": (pa.uint64(), [2**64 - 1, 0, 2**63]),
    }
    for name, (ty, vals) in ints.items():
        pa_file(f"int-{name}", pa.table({"i": pa.array(with_null(vals), ty)}))
        pa_file(f"int-{name}-dict", pa.table({"i": pa.array(with_null(vals), ty)}), use_dictionary=True)

    # DURATION (stored as INT64 with no logical type; arrow schema in metadata)
    pa_file("duration-ns", pa.table({"d": pa.array(with_null([i64, -i64, 0]), pa.int64()).cast(pa.duration("ns"))}))

def duckdb_files():
    import duckdb
    con = duckdb.connect()
    cases = {
        "hugeint": "select * from (values (170141183460469231731687303715884105727::HUGEINT), (NULL), ('-170141183460469231731687303715884105728'::HUGEINT), (0::HUGEINT), (-1::HUGEINT), (18446744073709551616::HUGEINT)) t(h)",
        "uhugeint": "select * from (values (340282366920938463463374607431768211455::UHUGEINT), (NULL), (0::UHUGEINT), (18446744073709551616::UHUGEINT)) t(h)",
        "decimal-38-0": "select * from (values ('99999999999999999999999999999999999999'::DECIMAL(38,0)), (NULL), ('-99999999999999999999999999999999999999'::DECIMAL(38,0)), (0::DECIMAL(38,0)), ('79228162514264337593543950335'::DECIMAL(38,0)), ('79228162514264337593543950336'::DECIMAL(38,0))) t(d)",
        "decimal-38-10": "select * from (values ('9999999999999999999999999999.9999999999'::DECIMAL(38,10)), (NULL), ('-9999999999999999999999999999.9999999999'::DECIMAL(38,10)), ('0.0000000001'::DECIMAL(38,10)), ('-0.0000000001'::DECIMAL(38,10))) t(d)",
        "decimal-38-38": "select * from (values ('0.99999999999999999999999999999999999999'::DECIMAL(38,38)), (NULL), ('-0.99999999999999999999999999999999999999'::DECIMAL(38,38)), ('0.00000000000000000000000000000000000001'::DECIMAL(38,38))) t(d)",
        "decimal-18-3": "select * from (values ('999999999999999.999'::DECIMAL(18,3)), (NULL), ('-999999999999999.999'::DECIMAL(18,3))) t(d)",
        "decimal-4-4": "select * from (values ('0.9999'::DECIMAL(4,4)), (NULL), ('-0.9999'::DECIMAL(4,4))) t(d)",
        "timestamp": "select * from (values ('294247-01-10 04:00:54.775806'::TIMESTAMP), (NULL), ('290309-12-22 (BC) 00:00:00'::TIMESTAMP), ('0001-01-01 00:00:00'::TIMESTAMP), ('9999-12-31 23:59:59.999999'::TIMESTAMP), ('1969-12-31 23:59:59.999999'::TIMESTAMP), ('infinity'::TIMESTAMP), ('-infinity'::TIMESTAMP)) t(t)",
        "timestamp-s": "select * from (values ('0001-01-01 00:00:00'::TIMESTAMP_S), (NULL), ('9999-12-31 23:59:59'::TIMESTAMP_S), ('1969-12-31 23:59:59'::TIMESTAMP_S)) t(t)",
        "timestamp-ms": "select * from (values ('0001-01-01 00:00:00'::TIMESTAMP_MS), (NULL), ('9999-12-31 23:59:59.999'::TIMESTAMP_MS), ('1969-12-31 23:59:59.999'::TIMESTAMP_MS)) t(t)",
        "timestamp-ns": "select * from (values ('1677-09-22 00:12:43.145225'::TIMESTAMP_NS), (NULL), ('2262-04-11 23:47:16.854775'::TIMESTAMP_NS), ('1969-12-31 23:59:59.999999'::TIMESTAMP_NS)) t(t)",
        "timestamptz": "select * from (values ('0001-01-01 00:00:00+00'::TIMESTAMPTZ), (NULL), ('9999-12-31 23:59:59.999999+00'::TIMESTAMPTZ), ('1900-01-01 00:00:00+14'::TIMESTAMPTZ), ('infinity'::TIMESTAMPTZ)) t(t)",
        "date": "select * from (values ('5881580-07-10'::DATE), (NULL), ('5877642-06-25 (BC)'::DATE), ('0001-01-01'::DATE), ('9999-12-31'::DATE), ('1969-12-31'::DATE), ('infinity'::DATE), ('-infinity'::DATE)) t(d)",
        "time": "select * from (values ('00:00:00'::TIME), (NULL), ('23:59:59.999999'::TIME), ('24:00:00'::TIME), ('12:00:00.000001'::TIME)) t(t)",
        "timetz": "select * from (values ('00:00:00+15:59'::TIMETZ), (NULL), ('23:59:59.999999-15:59'::TIMETZ), ('12:00:00+00'::TIMETZ)) t(t)",
        "uuid": "select * from (values ('00000000-0000-0000-0000-000000000000'::UUID), (NULL), ('ffffffff-ffff-ffff-ffff-ffffffffffff'::UUID), ('80000000-0000-0000-0000-000000000000'::UUID), ('7fffffff-ffff-ffff-ffff-ffffffffffff'::UUID)) t(u)",
        "interval": "select * from (values (INTERVAL '2147483647 months'), (NULL), (INTERVAL '0 days'), (INTERVAL '2147483647 days'), (to_milliseconds(2147483647))) t(i)",
        "unsigned": "select * from (values (255::UTINYINT, 65535::USMALLINT, 4294967295::UINTEGER, 18446744073709551615::UBIGINT), (NULL, NULL, NULL, NULL), (0::UTINYINT, 0::USMALLINT, 0::UINTEGER, 0::UBIGINT), (128::UTINYINT, 32768::USMALLINT, 2147483648::UINTEGER, 9223372036854775808::UBIGINT)) t(a, b, c, d)",
        "signed-limits": "select * from (values (127::TINYINT, 32767::SMALLINT, 2147483647::INTEGER, 9223372036854775807::BIGINT), (NULL, NULL, NULL, NULL), ('-128'::TINYINT, '-32768'::SMALLINT, '-2147483648'::INTEGER, '-9223372036854775808'::BIGINT)) t(a, b, c, d)",
        "nested-extremes": "select [ '9999-12-31'::DATE, '0001-01-01'::DATE, NULL ] as dl, {'h': 170141183460469231731687303715884105727::HUGEINT, 'd': '-99999999999999999999999999999999999999'::DECIMAL(38,0), 't': '0001-01-01'::TIMESTAMP} as s, map(['a','b'], ['00000000-0000-0000-0000-000000000000'::UUID, NULL]) as m",
    }
    for name, sql in cases.items():
        for variant, opts in (("", ""), ("-v2", ", PARQUET_VERSION V2"), ("-zstd", ", COMPRESSION ZSTD")):
            path = os.path.join(out, f"duck-{name}{variant}.parquet")
            try:
                con.execute(f"COPY ({sql}) TO '{path}' (FORMAT PARQUET{opts})")
                written.append(path)
            except Exception as e:
                log(f"duckdb skip {name}{variant}: {type(e).__name__}: {str(e)[:200]}")

def polars_files():
    import polars as pl, datetime as dt, decimal
    D = decimal.Decimal
    frames = {
        "datetime-us": pl.DataFrame({"t": pl.Series([dt.datetime(1, 1, 1), None, dt.datetime(9999, 12, 31, 23, 59, 59, 999999), dt.datetime(1969, 12, 31, 23, 59, 59, 999999)], dtype=pl.Datetime("us"))}),
        "datetime-ms-utc": pl.DataFrame({"t": pl.Series([dt.datetime(1, 1, 1), None, dt.datetime(9999, 12, 31, 23, 59, 59, 999000)], dtype=pl.Datetime("ms", "UTC"))}),
        "datetime-ns": pl.DataFrame({"t": pl.Series([-9223372036854775807, None, 9223372036854775807, -1, -150], dtype=pl.Int64).cast(pl.Datetime("ns"))}),
        "date": pl.DataFrame({"d": pl.Series([-719162, None, 2932896, -1, 2147483647, -2147483648], dtype=pl.Int32).cast(pl.Date)}),
        "time": pl.DataFrame({"t": pl.Series([0, None, 86399999999999, 1], dtype=pl.Int64).cast(pl.Time)}),
        "duration": pl.DataFrame({"d": pl.Series([-9223372036854775807, None, 9223372036854775807], dtype=pl.Int64).cast(pl.Duration("ns"))}),
        "decimal-38-0": pl.DataFrame({"d": pl.Series([D("99999999999999999999999999999999999999"), None, D("-99999999999999999999999999999999999999"), D(0)], dtype=pl.Decimal(38, 0))}),
        "decimal-38-20": pl.DataFrame({"d": pl.Series([D("999999999999999999.99999999999999999999"), None, D("-0.00000000000000000001")], dtype=pl.Decimal(38, 20))}),
        "decimal-10-2": pl.DataFrame({"d": pl.Series([D("99999999.99"), None, D("-99999999.99")], dtype=pl.Decimal(10, 2))}),
        "ints": pl.DataFrame({"a": pl.Series([127, None, -128], dtype=pl.Int8), "b": pl.Series([255, None, 0], dtype=pl.UInt8),
                              "c": pl.Series([2**64 - 1, None, 0], dtype=pl.UInt64), "d": pl.Series([-2**63, None, 2**63 - 1], dtype=pl.Int64)}),
        "nested": pl.DataFrame({"l": [[dt.date(1, 1, 1), None, dt.date(9999, 12, 31)], None], "s": [{"t": dt.datetime(1, 1, 1), "u": 2**64 - 1}, None]}),
    }
    for name, df in frames.items():
        for variant, kw in (("", {}), ("-stats-dict", {"statistics": True, "compression": "zstd"}), ("-pyarrow", {"use_pyarrow": True})):
            path = os.path.join(out, f"pl-{name}{variant}.parquet")
            try:
                df.write_parquet(path, **kw)
                written.append(path)
            except BaseException as e:
                log(f"polars skip {name}{variant}: {type(e).__name__}: {str(e)[:200]}")

for f in (pyarrow_files, duckdb_files, polars_files):
    try:
        f()
    except Exception:
        traceback.print_exc()
print(f"wrote {len(written)} files to {out}")
