#!/usr/bin/env python3
"""Compare logical-limits-check output (Plank, one JSON line per file/column/API) with pyarrow.

usage: uv run --no-project --with pyarrow python -I logical-limits-compare.py <dir> <plank.jsonl>

For each flat column and each API Plank answered with values, the expected values are derived from pyarrow's raw
physical/logical value by the Parquet specification:
  long/int      the physical integer (unsigned annotations compared modulo 2^32 / 2^64)
  DateTime      TIMESTAMP / INT96 -> ticks since the epoch, raw * 10^7 / units_per_second; nanoseconds truncate toward
                zero (Plank's documented rule; pyarrow floors); must refuse when outside 0001-01-01..9999-12-31
  DateTimeOffset same, UTC-adjusted timestamps only
  DateOnly      DATE days since the epoch (refuse outside DateOnly's range)
  TimeOnly      TIME -> ticks (refuse outside [0, 1 day))
  decimal       DECIMAL value (normalised)
  Guid          UUID bytes (big-endian hex)
  ulong/uint    unsigned annotations: the unsigned value
Refusals: binding diagnostics (InvalidOperationException naming the column/type) and NotSupportedException are
documented; CorruptParquetException is expected only for values outside the CLR range; anything else is reported.
Prints one line per disagreement and a summary.
"""
import json, sys, os, decimal, collections

d, plank_path = sys.argv[1], sys.argv[2]
import pyarrow as pa, pyarrow.parquet as pq, pyarrow.compute

TICKS_MIN, TICKS_MAX = -621355968000000000, 2534023007999999999   # DateTime.MinValue/MaxValue - epoch, in ticks
DAY_TICKS = 864000000000
DATE_MIN, DATE_MAX = -719162, 2932896
UPS = {"s": 1, "ms": 1000, "us": 1000000, "ns": 1000000000}

def raw_ints(col):
    t = col.type
    if pa.types.is_timestamp(t) or pa.types.is_time(t) or pa.types.is_duration(t):
        if pa.types.is_time32(t):
            return col.cast(pa.int32()).cast(pa.int64()).to_pylist(), t.unit
        return col.cast(pa.int64()).to_pylist(), t.unit
    if pa.types.is_date32(t):
        return col.cast(pa.int32()).to_pylist(), "day"
    return None, None

def expect(api, col, phys_ints, unit, leafinfo):
    """Returns list of expected canonical values (None for null), or ('refuse', reason)."""
    t = col.type
    if phys_ints is not None and api not in ("decimal", "Guid"):
        vals = phys_ints
    else:
        try:
            vals = col.to_pylist() if not isinstance(t, pa.ExtensionType) else col.storage.to_pylist()
        except (OverflowError, ValueError):
            vals = None  # only the integer forms above are usable for this column
    if api in ("long", "int"):
        if phys_ints is not None:
            return [None if v is None else str(v) for v in phys_ints]
        if pa.types.is_integer(t):
            bits = 64 if api == "long" else 32
            return [None if v is None else str(v - (1 << bits) if v >= (1 << (bits - 1)) else v) for v in vals]
        return "skip"
    if api in ("ulong", "uint"):
        if pa.types.is_unsigned_integer(t):
            return [None if v is None else str(v) for v in vals]
        return "skip"
    if api in ("DateTime", "DateTimeOffset"):
        if not pa.types.is_timestamp(t):
            return "skip"
        if api == "DateTimeOffset" and t.tz is None:
            return "skip"
        out = []
        for v in phys_ints:
            if v is None:
                out.append(None); continue
            # Plank truncates nanoseconds toward zero (documented in ColumnChunkReader.Timestamps.cs: "Preserve truncation
            # toward zero, including negative sub-tick timestamps"); pyarrow/pandas floor. Expected: Plank's rule,
            # counted separately as a rounding observation.
            ticks = -((-v) // 100) if unit == "ns" and v < 0 and v % 100 else (v * 10_000_000) // UPS[unit]
            if unit == "ns" and v < 0 and v % 100:
                stats["ns-truncated-toward-zero"] += 1
            if ticks < TICKS_MIN or ticks > TICKS_MAX:
                return ("refuse", f"raw {v} {unit} outside DateTime")
            out.append(str(ticks))
        return out
    if api == "DateOnly":
        if not pa.types.is_date32(t):
            return "skip"
        if any(v is not None and not (DATE_MIN <= v <= DATE_MAX) for v in phys_ints):
            return ("refuse", "outside DateOnly")
        return [None if v is None else str(v) for v in phys_ints]
    if api == "TimeOnly":
        if not pa.types.is_time(t):
            return "skip"
        out = []
        for v in phys_ints:
            if v is None:
                out.append(None); continue
            ticks = (v * 10_000_000) // UPS[unit]
            if not (0 <= ticks < DAY_TICKS):
                return ("refuse", f"raw {v} {unit} outside a day")
            out.append(str(ticks))
        return out
    if api == "decimal":
        if not pa.types.is_decimal(t):
            return "skip"
        return [None if v is None else v for v in vals]
    if api == "Guid":
        if isinstance(t, pa.ExtensionType) or pa.types.is_fixed_size_binary(t):
            return [None if v is None else bytes(v).hex() for v in vals]
        return "skip"
    return "skip"

def norm_dec(s):
    x = decimal.Decimal(s)
    return format(x.normalize(), "f") if x != 0 else "0"

plank = collections.defaultdict(dict)
for line in open(plank_path):
    r = json.loads(line)
    plank[(r["file"], r["column"])][r["api"]] = r

stats = collections.Counter()
for (fname, column), apis in sorted(plank.items()):
    if column == "-":
        continue
    path = os.path.join(d, fname)
    # pyarrow reads INT96 as nanoseconds by default, which overflows int64 past 2262: read the year-9999 file in us
    try:
        pf = pq.ParquetFile(path, coerce_int96_timestamp_unit="us" if "int96-us" in fname else None)
    except Exception as e:
        stats["pyarrow-cannot-open"] += 1
        for api, r in apis.items():
            if r["values"] is not None:
                print(f"PYARROW-REFUSES\t{fname}\t{column}\t{api}\tPlank returned values; pyarrow: {str(e)[:120]}")
        continue
    nested = column not in pf.schema_arrow.names
    try:
        if nested:
            # nested leaf: walk the path (list -> flatten, struct -> field, map -> keys/items); Plank's NestedColumn<T>
            # returns present values only, so nulls are dropped on both sides
            parts = column.split(".")
            col = pf.read(columns=[parts[0]]).column(0).combine_chunks()
            for part in parts[1:]:
                t = col.type
                if pa.types.is_map(t):
                    col = col.keys if part == "key" else col.items if part == "value" else col
                elif pa.types.is_list(t) or pa.types.is_large_list(t):
                    col = col.flatten() if part in ("list", "element", "item", "array") and not (pa.types.is_list(col.type) and part != "list") else col
                    if part == "list": col = col
                elif pa.types.is_struct(t):
                    if part in [t.field(i).name for i in range(t.num_fields)]:
                        col = col.field(part) if col.null_count == 0 else pa.compute.struct_field(col, part)
            if pa.types.is_list(col.type):
                col = col.flatten()
            col = col.drop_null()
            stats["nested-compared"] += 1
        else:
            col = pf.read(columns=[column]).column(0).combine_chunks()
    except Exception as e:
        stats["pyarrow-error"] += 1
        # pyarrow cannot read it: Plank values are unchecked, refusals are fine
        for api, r in apis.items():
            if r["values"] is not None:
                print(f"PYARROW-REFUSES\t{fname}\t{column}\t{api}\tPlank returned values; pyarrow: {str(e)[:120]}")
        continue
    phys, unit = raw_ints(col)
    for api, r in apis.items():
        exp = expect(api, col, phys, unit, None)
        if exp == "skip":
            continue
        if isinstance(exp, tuple):
            if r["values"] is not None:
                print(f"RETURNED-OUT-OF-RANGE\t{fname}\t{column}\t{api}\t{exp[1]}: Plank returned {r['values'][:6]}")
                stats["bad"] += 1
            elif r["error"] not in ("CorruptParquetException", "NotSupportedException", "OverflowException"):
                print(f"REFUSAL-TYPE\t{fname}\t{column}\t{api}\t{r['error']}: {r['message'][:150]}")
                stats["bad"] += 1
            else:
                stats[f"refused-ok:{api}:{r['error']}"] += 1
            continue
        if r["values"] is None:
            msg = r["message"] or ""
            if r["error"] == "NotSupportedException" or (r["error"] == "InvalidOperationException" and "Column '" in msg):
                stats[f"refused-binding:{api}:{r['error']}"] += 1
            else:
                print(f"REFUSED-VALID\t{fname}\t{column}\t{api}\t{r['error']}: {msg[:160]}")
                stats["refused-valid"] += 1
            continue
        got = r["values"]
        if api in ("DateTime", "DateTimeOffset"):
            got = [None if v is None else v.split(":")[0] for v in got]
        if api == "decimal":
            got = [None if v is None else norm_dec(v) for v in got]
            exp = [None if v is None else norm_dec(str(v)) for v in exp]
        if len(got) != len(exp):
            print(f"COUNT\t{fname}\t{column}\t{api}\tPlank {len(got)} values, pyarrow {len(exp)}")
            stats["bad"] += 1
            continue
        diffs = [(i, g, e) for i, (g, e) in enumerate(zip(got, exp)) if g != e]
        if diffs:
            i, g, e = diffs[0]
            print(f"VALUE\t{fname}\t{column}\t{api}\trow {i}: Plank {g} vs pyarrow {e} ({len(diffs)} rows differ)")
            stats["bad"] += 1
        else:
            stats[f"equal:{api}"] += 1
            stats["values"] += sum(1 for v in got if v is not None)
for k, v in sorted(stats.items()):
    print(f"# {k}: {v}")
