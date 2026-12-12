#!/usr/bin/env python3
"""pyarrow pruning cross-check on Plank-written files (PTY1 keeps them with PLANK_PTY1_KEEP=<dir>).

Usage: uv run --no-project --with pyarrow python -I pty1-pyarrow.py <dir> [<max-files>]

For each file (one column 'v'): the probes are the min/max of every row group's statistics as pyarrow decodes them, their
integer / floating neighbours, a sample of actual values, NaN and +-0 for floating columns. For every probe and comparison
(==, !=, <, <=, >, >=) plus is_null / is_valid, a filtered dataset read (pyarrow prunes row groups on Plank's statistics,
and pages where it supports the page index) must return exactly the rows of the same Arrow expression applied to the fully
read table. Fewer rows means pyarrow skipped data because of Plank's metadata (min/max/null_count/page index): a finding.
Expressions pyarrow cannot evaluate for a type are skipped (counted). Prints one MISMATCH line per finding and a summary.
"""
import math, os, sys, traceback
import pyarrow as pa
import pyarrow.compute as pc
import pyarrow.dataset as ds
import pyarrow.parquet as pq

root = sys.argv[1]
limit = int(sys.argv[2]) if len(sys.argv) > 2 else 10**9
files = sorted(f for f in os.listdir(root) if f.endswith('.parquet'))[:limit]
stats = dict(files=0, probes=0, skipped=0, mismatches=0, unreadable=0)


def neighbours(s, typ):
    """s is a pyarrow scalar of the column type; returns it and its +-1 / nextafter neighbours where defined."""
    out = [s]
    try:
        if pa.types.is_integer(typ) or pa.types.is_date32(typ) or pa.types.is_time(typ) or pa.types.is_timestamp(typ):
            storage = pa.int64() if typ.bit_width == 64 else pa.int32()
            raw = s.cast(storage).as_py()
            for d in (-1, 1):
                try:
                    out.append(pa.scalar(raw + d, type=storage).cast(typ))
                except Exception:  # noqa: BLE001
                    pass
        elif pa.types.is_floating(typ) and not pa.types.is_float16(typ):
            v = s.as_py()
            if v is not None and math.isfinite(v):
                out += [pa.scalar(math.nextafter(v, -math.inf), type=typ), pa.scalar(math.nextafter(v, math.inf), type=typ)]
    except Exception:  # noqa: BLE001
        pass
    return out


def keyof(s, typ):
    try:
        v = s.as_py()
        return 'nan' if isinstance(v, float) and math.isnan(v) else repr(v)
    except Exception:  # noqa: BLE001  (temporal values outside Python's range)
        try:
            return 'raw:' + repr(s.cast(pa.int64() if typ.bit_width == 64 else pa.int32()).as_py())
        except Exception:  # noqa: BLE001
            return f'#{id(s)}'


def stat_scalar(st, which, typ):
    try:
        v = st.min if which == 'min' else st.max
    except Exception:  # noqa: BLE001  (nanosecond temporal bounds do not convert to Python objects)
        v = None
    if pa.types.is_float16(typ) and isinstance(v, (bytes, bytearray)) and len(v) == 2:
        # pyarrow hands FLOAT16 bounds back as their 2 little-endian bytes
        import struct
        return pa.array([struct.unpack('<e', v)[0]], pa.float32()).cast(pa.float16())[0]
    try:
        if v is None:
            raise ValueError('no Python value')
        return pa.scalar(v, type=typ)
    except Exception:  # noqa: BLE001
        raw = st.min_raw if which == 'min' else st.max_raw
        if isinstance(raw, int):
            storage = pa.int64() if typ.bit_width == 64 else pa.int32()
            return pa.scalar(raw, type=storage).cast(typ)
        raise


for name in files:
    path = os.path.join(root, name)
    try:
        pf = pq.ParquetFile(path)
        table = pf.read()
    except Exception as e:  # noqa: BLE001
        stats['unreadable'] += 1
        print(f"UNREADABLE\t{name}\t{type(e).__name__}: {str(e)[:200]}")
        continue
    stats['files'] += 1
    col = table.column('v')
    typ = col.type
    probes = []
    for g in range(pf.metadata.num_row_groups):
        try:
            st = pf.metadata.row_group(g).column(0).statistics
            if st is not None and st.has_min_max:
                for which in ('min', 'max'):
                    probes += neighbours(stat_scalar(st, which, typ), typ)
        except Exception as e:  # noqa: BLE001  (e.g. a STRING bound cut mid code point: known finding)
            print(f"STATS-UNDECODABLE\t{name}\trg{g}\t{type(e).__name__}: {str(e)[:150]}")
    present = pc.drop_null(col)
    step = max(1, len(present) // 5)
    probes += [present[i] for i in range(0, len(present), step)][:5]
    if pa.types.is_floating(typ) and not pa.types.is_float16(typ):
        probes += [pa.scalar(x, type=typ) for x in (float('nan'), 0.0, -0.0)]
    seen = set()
    exprs = [('is_null', pc.field('v').is_null()), ('is_valid', pc.field('v').is_valid())]
    for s in probes:
        key = keyof(s, typ)
        if key in seen:
            continue
        seen.add(key)
        f = pc.field('v')
        exprs += [(f'== {key}', f == s), (f'!= {key}', f != s), (f'< {key}', f < s), (f'<= {key}', f <= s),
                  (f'> {key}', f > s), (f'>= {key}', f >= s)]
    dataset = ds.dataset(path, format='parquet')
    for label, expr in exprs:
        stats['probes'] += 1
        try:
            want = table.filter(expr).num_rows
            got = dataset.to_table(filter=expr).num_rows
        except (pa.ArrowNotImplementedError, pa.ArrowInvalid, pa.ArrowTypeError, TypeError):
            stats['skipped'] += 1
            k = 'skip:' + str(typ).split('[')[0].split('(')[0]
            stats[k] = stats.get(k, 0) + 1
            continue
        except Exception as e:  # noqa: BLE001
            print(f"ERROR\t{name}\t{label}\t{type(e).__name__}: {str(e)[:200]}")
            continue
        if got != want:
            has_nan = pa.types.is_floating(typ) and pc.any(pc.is_nan(col)).as_py()
            if label.startswith('!=') and has_nan:
                # Arrow prunes a row group whose min == max == probe for "!=" although NaN rows (excluded from min/max
                # by the specification) match; it does the same on files Arrow writes itself. Not a Plank defect.
                stats['arrow_ne_nan'] = stats.get('arrow_ne_nan', 0) + 1
                print(f"ARROW-NE-NAN\t{name}\tfilter v {label}: {got} vs {want}")
                continue
            stats['mismatches'] += 1
            print(f"MISMATCH\t{name}\t{typ}\tfilter v {label}: dataset read returned {got} rows, in-memory filter {want}")

print("PTY1-PYARROW " + " ".join(f"{k}={v}" for k, v in stats.items()) + f" pyarrow={pa.__version__}")
