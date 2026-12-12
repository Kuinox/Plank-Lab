#!/usr/bin/env python3
"""Reverse interop: Parquet files written by OTHER writers across their option space, for Plank's readers.

usage: uv run --no-project --with pyarrow --with duckdb --with polars python -I foreign-writers.py <out-dir> [count] [rows-max]

Writes <out-dir>/<writer>-<n>-<options>.parquet. Writers and options:
  duckdb  : COPY TO parquet with ROW_GROUP_SIZE, COMPRESSION (+ COMPRESSION_LEVEL for zstd), PARQUET_VERSION V1/V2,
            DICTIONARY_SIZE_LIMIT; types incl. unsigned, HUGEINT, DECIMAL(4/18/38), UUID, ENUM, INTERVAL, TIMESTAMPTZ,
            TIMESTAMP_NS/_MS/_S, TIME, BLOB, nested STRUCT / LIST / MAP / LIST of STRUCT.
  polars  : write_parquet with compression (+level), statistics, data_page_size, row_group_size, use_pyarrow.
  pyarrow : write_table with version 1.0/2.4/2.6, data_page_version 1.0/2.0, per-column use_dictionary,
            column_encoding (PLAIN, DELTA_BINARY_PACKED, DELTA_LENGTH_BYTE_ARRAY, DELTA_BYTE_ARRAY, BYTE_STREAM_SPLIT),
            write_page_index, write_statistics, write_page_checksum, coerce_timestamps, use_compliant_nested_type,
            store_schema, sorting_columns, data_page_size, compression (+level), size statistics when supported.
"""
import os, random, sys, decimal, datetime, uuid

out = sys.argv[1]
count = int(sys.argv[2]) if len(sys.argv) > 2 else 60
rows_max = int(sys.argv[3]) if len(sys.argv) > 3 else 200
os.makedirs(out, exist_ok=True)
rnd = random.Random(int(os.environ.get("SEED", "4242")))
made = 0

def save_ok(path):
    global made
    made += 1

# ---------------------------------------------------------------- duckdb
import duckdb
con = duckdb.connect()
con.execute("CREATE TYPE mood AS ENUM ('sad', 'ok', 'happy')")
duck_cols = [
    ("i8", "(i % 250 - 120)::TINYINT"), ("u8", "(i % 250)::UTINYINT"), ("i16", "(i * 37 % 60000 - 30000)::SMALLINT"),
    ("u16", "(i * 37 % 65000)::USMALLINT"), ("i32", "(i * 7919 - 1000000)::INTEGER"), ("u32", "(i * 104729)::UINTEGER"),
    ("i64", "(i * 1000003 - 99999999999)::BIGINT"), ("u64", "(i * 1000003 + 18000000000000000000)::UBIGINT"),
    ("h", "(i::HUGEINT * 170141183460469231731687303715884105 - 3)"), ("f", "(i / 7.0)::FLOAT"), ("d", "(i / 3.0)::DOUBLE"),
    ("dec4", "(i % 100 / 7.0)::DECIMAL(4,2)"), ("dec18", "(i * 12345.678)::DECIMAL(18,3)"), ("dec38", "(i * 1e20 + 0.5)::DECIMAL(38,10)"),
    ("b", "(i % 3 = 0)"), ("s", "repeat(chr((97 + i % 26)::INTEGER), (i % 17)::INTEGER)"), ("blob", "('\\x00\\xFF' || i::VARCHAR)::BLOB"),
    ("u", "uuid()"), ("e", "(['sad','ok','happy'])[i % 3 + 1]::mood"), ("iv", "INTERVAL (i) DAY + INTERVAL (i * 7) MINUTE"),
    ("dt", "DATE '1970-01-01' + (i * 37)::INTEGER"), ("tm", "TIME '00:00:00' + INTERVAL (i * 61) SECOND"),
    ("ts", "TIMESTAMP '2000-01-01' + INTERVAL (i * 3601) SECOND"), ("tstz", "TIMESTAMPTZ '2000-01-01 00:00:00+00' + INTERVAL (i) HOUR"),
    ("tsns", "('2001-01-01'::TIMESTAMP_NS + INTERVAL (i) MICROSECOND)"), ("tsms", "('2001-01-01'::TIMESTAMP_MS + INTERVAL (i) SECOND)"),
    ("tss", "('2001-01-01'::TIMESTAMP_S + INTERVAL (i) MINUTE)"),
    ("st", "{'a': i, 'b': CASE WHEN i % 4 = 0 THEN NULL ELSE 'x' || i::VARCHAR END, 'c': [i, i + 1]}"),
    ("li", "CASE WHEN i % 5 = 0 THEN NULL WHEN i % 5 = 1 THEN [] ELSE [i, NULL, i * 2] END"),
    ("ls", "[{'k': i::VARCHAR, 'v': i * 1.5}, {'k': NULL, 'v': NULL}]"),
    ("mp", "MAP {'a': i, 'b': i * 2}"), ("ll", "[[i], [], NULL, [i, i]]"),
]
for n in range(count):
    rows = rnd.choice([0, 1, 7, rnd.randint(1, rows_max)])
    cols = rnd.sample(duck_cols, rnd.randint(1, 8))
    nulls = rnd.random() < 0.5
    exprs = ", ".join(f"CASE WHEN {'i % 7 = 3' if nulls else 'false'} THEN NULL ELSE {e} END AS {name}" for name, e in cols)
    opts = [f"ROW_GROUP_SIZE {rnd.choice([1, 2, 10, 1000, 100000])}",
            f"PARQUET_VERSION {rnd.choice(['V1', 'V2'])}"]
    comp = rnd.choice(["uncompressed", "snappy", "gzip", "zstd", "lz4", "brotli"])
    opts.append(f"COMPRESSION {comp}")
    if comp == "zstd": opts.append(f"COMPRESSION_LEVEL {rnd.choice([1, 3, 9, 19, 22])}")
    if rnd.random() < 0.3: opts.append(f"DICTIONARY_SIZE_LIMIT {rnd.choice([1, 100, 10000])}")
    path = os.path.join(out, f"duckdb-{n:04d}.parquet")
    try:
        con.execute(f"COPY (SELECT {exprs} FROM range({rows}) t(i)) TO '{path}' (FORMAT parquet, {', '.join(opts)})")
        save_ok(path)
    except Exception as e:
        print("duckdb skip:", str(e)[:120], file=sys.stderr)

# ---------------------------------------------------------------- pyarrow
import pyarrow as pa, pyarrow.parquet as pq
def pa_table(rows):
    i = list(range(rows))
    def maybe(v, k): return None if (k % 7 == 3 and rnd.random() < 0.8) else v
    cols = {
        "i32": pa.array([maybe(x * 7919 - 5, x) for x in i], pa.int32()),
        "i64": pa.array([maybe(x * 10**12 - 7, x) for x in i], pa.int64()),
        "u32": pa.array([maybe(x * 104729 % 2**32, x) for x in i], pa.uint32()),
        "f32": pa.array([maybe(x / 3, x) for x in i], pa.float32()),
        "f64": pa.array([maybe(x / 7, x) for x in i], pa.float64()),
        "s": pa.array([maybe("v" * (x % 9) + str(x % 13), x) for x in i], pa.string()),
        "bin": pa.array([maybe(bytes([x % 256]) * (x % 5), x) for x in i], pa.binary()),
        "fsb": pa.array([maybe(bytes([x % 256]) * 6, x) for x in i], pa.binary(6)),
        "dec": pa.array([maybe(decimal.Decimal(x * 3) / 100, x) for x in i], pa.decimal128(12, 2)),
        "ts": pa.array([maybe(datetime.datetime(2000, 1, 1) + datetime.timedelta(seconds=x * 977), x) for x in i], pa.timestamp("ns")),
        "date": pa.array([maybe(datetime.date(1970, 1, 1) + datetime.timedelta(days=x), x) for x in i], pa.date32()),
        "b": pa.array([maybe(x % 2 == 0, x) for x in i], pa.bool_()),
        "lst": pa.array([maybe([x, None, x + 1][: x % 4], x) for x in i], pa.list_(pa.int32())),
        "st": pa.array([maybe({"x": x, "y": str(x)}, x) for x in i], pa.struct([("x", pa.int64()), ("y", pa.string())])),
        "mp": pa.array([maybe([(str(x), x)], x) for x in i], pa.map_(pa.string(), pa.int64())),
    }
    return pa.table(cols)

encodings = {"i32": ["PLAIN", "DELTA_BINARY_PACKED", "BYTE_STREAM_SPLIT"], "i64": ["PLAIN", "DELTA_BINARY_PACKED", "BYTE_STREAM_SPLIT"],
             "u32": ["PLAIN", "DELTA_BINARY_PACKED"], "f32": ["PLAIN", "BYTE_STREAM_SPLIT"], "f64": ["PLAIN", "BYTE_STREAM_SPLIT"],
             "s": ["PLAIN", "DELTA_LENGTH_BYTE_ARRAY", "DELTA_BYTE_ARRAY"], "bin": ["PLAIN", "DELTA_LENGTH_BYTE_ARRAY", "DELTA_BYTE_ARRAY"],
             "fsb": ["PLAIN", "BYTE_STREAM_SPLIT", "DELTA_BYTE_ARRAY"], "dec": ["PLAIN", "BYTE_STREAM_SPLIT"], "b": ["PLAIN", "RLE"],
             "date": ["PLAIN", "DELTA_BINARY_PACKED", "BYTE_STREAM_SPLIT"], "ts": ["PLAIN", "DELTA_BINARY_PACKED", "BYTE_STREAM_SPLIT"]}
for n in range(count):
    rows = rnd.choice([0, 1, 9, rnd.randint(1, rows_max)])
    t = pa_table(rows)
    keep = rnd.sample(t.column_names, rnd.randint(1, 7))
    t = t.select(keep)
    flat = [c for c in keep if c in encodings]
    dict_cols = [c for c in flat if rnd.random() < 0.4]
    col_enc = {c: rnd.choice(encodings[c]) for c in flat if c not in dict_cols and rnd.random() < 0.7}
    kw = dict(version=rnd.choice(["1.0", "2.4", "2.6"]), data_page_version=rnd.choice(["1.0", "2.0"]),
              use_dictionary=dict_cols if col_enc else rnd.choice([True, False, dict_cols]),
              write_statistics=rnd.choice([True, False, flat[:1]]), write_page_index=rnd.random() < 0.6,
              write_page_checksum=rnd.random() < 0.5, compression=rnd.choice(["NONE", "SNAPPY", "GZIP", "ZSTD", "LZ4", "BROTLI"]),
              data_page_size=rnd.choice([64, 1024, 1 << 20]), row_group_size=rnd.choice([1, 3, 50, 100000]),
              use_compliant_nested_type=rnd.random() < 0.5, store_schema=rnd.random() < 0.5)
    if col_enc: kw["column_encoding"] = col_enc
    if rnd.random() < 0.3: kw["coerce_timestamps"] = rnd.choice(["ms", "us"]); kw["allow_truncated_timestamps"] = True
    if flat and rnd.random() < 0.3: kw["sorting_columns"] = [pq.SortingColumn(t.column_names.index(flat[0]), descending=rnd.random() < 0.5)]
    path = os.path.join(out, f"pyarrow-{n:04d}.parquet")
    for extra in ({"write_size_statistics": True} if rnd.random() < 0.5 else {}, {}):
        try:
            pq.write_table(t, path, **kw, **({} if not extra else {"size_statistics_level": "page"}))
            save_ok(path)
            break
        except TypeError:
            continue
        except Exception as e:
            print("pyarrow skip:", str(e)[:120], file=sys.stderr)
            break

# ---------------------------------------------------------------- polars
import polars as pl
for n in range(count):
    rows = rnd.choice([0, 1, rnd.randint(1, rows_max)])
    df = pl.DataFrame({
        "i": [x * 31 - 7 if x % 6 else None for x in range(rows)],
        "u": pl.Series([x for x in range(rows)], dtype=pl.UInt16),
        "f": [x / 9 for x in range(rows)],
        "s": [f"s{x % 11}" if x % 5 else None for x in range(rows)],
        "cat": pl.Series([["a", "b", "c"][x % 3] for x in range(rows)], dtype=pl.Categorical),
        "dt": pl.Series([datetime.datetime(2020, 1, 1) + datetime.timedelta(minutes=x) for x in range(rows)], dtype=pl.Datetime("us")),
        "lst": [[x, x + 1] if x % 3 else [] for x in range(rows)],
        "st": [{"a": x, "b": str(x)} for x in range(rows)],
        "dec": pl.Series([decimal.Decimal(x) / 10 for x in range(rows)], dtype=pl.Decimal(10, 1)),
    })
    df = df.select(rnd.sample(df.columns, rnd.randint(1, 6)))
    comp = rnd.choice(["uncompressed", "snappy", "gzip", "lz4", "zstd", "brotli"])
    kw = dict(compression=comp, statistics=rnd.choice([True, False, "full"]),
              data_page_size=rnd.choice([None, 64, 4096]), row_group_size=rnd.choice([None, 1, 10]),
              use_pyarrow=rnd.random() < 0.3)
    if kw["use_pyarrow"] and kw["statistics"] == "full": kw["statistics"] = True
    if comp in ("gzip", "zstd", "brotli") and rnd.random() < 0.5: kw["compression_level"] = {"gzip": 9, "zstd": 19, "brotli": 11}[comp]
    path = os.path.join(out, f"polars-{n:04d}.parquet")
    try:
        df.write_parquet(path, **kw)
        save_ok(path)
    except Exception as e:
        print("polars skip:", str(e)[:120], file=sys.stderr)

print(f"wrote {made} files to {out}", file=sys.stderr)
