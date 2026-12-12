# #291 truncated bounds break Arrow readers: FLBA bounds shorter than the type length (process abort), STRING cut mid-codepoint

#291 truncates binary min/max (chunk statistics and column index) to 4096 bytes and marks them inexact. It does so
for every bytewise-ordered binary column, including FIXED_LEN_BYTE_ARRAY and UTF-8 STRING:

| File (`dotnet run -c Release -- <dir>`; `python3 check.py <dir>` with pyarrow 26) | Plank writes | pyarrow |
|---|---|---|
| `flba5000.parquet`: FIXED_LEN_BYTE_ARRAY(5000), 2 rows | min/max of 4096 bytes (exact=false) | `read_table` works; **any access to the column-chunk metadata (`metadata.row_group(0).column(0)`, `.statistics`, dataset filters) aborts the process**: `terminate called after throwing parquet::ParquetException: Unexpected end of stream`, exit -6 |
| `string-utf8-cut.parquet`: STRING `'a'*4095 + '€€€'` | min of 4096 bytes ending inside the first `€` (invalid UTF-8) | `.statistics.min` raises `UnicodeDecodeError` |

A PLAIN-encoded FIXED_LEN_BYTE_ARRAY value is exactly type_length bytes, and Arrow decodes FLBA statistics that way, so
a shorter bound is not a valid FLBA statistic: Arrow-based tools (pyarrow, pandas, DuckDB/Spark through Arrow) that
look at metadata crash on Plank's files. parquet-java's truncator cuts UTF-8 strings at code-point boundaries.
Fix direction: do not truncate FIXED_LEN_BYTE_ARRAY bounds (or omit them / write them only when <= 4096), and cut
STRING bounds at a UTF-8 code-point boundary (for max: increment the last whole code point).
Found by the TRN1 route (`Plank.Fuzzing/TruncationCases.cs`) through the Arrow full-value oracle and its UTF-8 counter.

Other readers (round-2 probe, the same shapes plus a BYTE_ARRAY all-0xFF / 0xFF-carry case):

| File | Plank (own reader) | ParquetSharp 24 (Arrow C++) | Parquet.Net 6.0.3 |
|---|---|---|---|
| FLBA(5000) | chunk + every column-index bound 4096 B, exact=false | `ParquetException: Unexpected end of stream` on `.Statistics` (managed; pyarrow aborts the process) | statistics min/max null |
| STRING cut mid code point | min 4096 B exact=false; column-index bounds exact=false | reads | **min decoded with U+FFFD**, which sorts after the real code point, so its min is *greater* than the column's real min (wrong side for pruning) |
| BYTE_ARRAY all 0xFF / 0xFF carry | max kept whole when no byte can be incremented (exact=true); carry gives a correct 4000-byte upper bound | reads | reads |

Plank's own pruning over these bounds is correct (TRN1: 11,924 equality/range probes, no matching row lost).
