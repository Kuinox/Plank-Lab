# python3 check.py <dir>  (needs pyarrow; each step in a child process because case 1 aborts the interpreter)
import subprocess, sys
d = sys.argv[1] if len(sys.argv) > 1 else "."
steps = [
    ("flba5000.parquet", "pq.read_table(f).num_rows"),
    ("flba5000.parquet", "pq.ParquetFile(f).metadata.row_group(0).column(0).statistics"),
    ("string-utf8-cut.parquet", "pq.read_table(f).num_rows"),
    ("string-utf8-cut.parquet", "pq.ParquetFile(f).metadata.row_group(0).column(0).statistics.min"),
]
for name, expr in steps:
    code = f"import pyarrow.parquet as pq; f={d + '/' + name!r}; print(repr({expr})[:60])"
    p = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True)
    out = (p.stdout + p.stderr).strip().splitlines()
    print(f"{name}: {expr}\n  exit {p.returncode}: {out[-1] if out else ''}")
