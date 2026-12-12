# Nanosecond timestamps before 1970: INT64 NANOS truncates, INT96 floors

Plank master b822735. A timestamp before the epoch with a sub-tick (< 100 ns) part is converted to `DateTime` with two
different rules depending on the physical encoding:

- INT64 `TIMESTAMP(NANOS)`: `raw / 100` (truncation toward zero; `ColumnChunkReader.Timestamps.cs`, `NanosTimestamp.ToTicks`,
  commented "Preserve truncation toward zero, including negative sub-tick timestamps");
- INT96: julian day ticks + (non-negative nanoseconds of the day) / 100, i.e. a floor.

So the same instant reads one tick apart: -1 ns is the epoch itself from INT64 NANOS (an instant before 1970 comes back
*at* 1970) and 1969-12-31 23:59:59.9999999 from INT96. pyarrow 26 reads both files as the same instants and floors when
it converts to coarser units. `dotnet run -c Release` (both files embedded, written by pyarrow from the same values):

```
                raw ns   INT64 NANOS -> ticks         INT96 -> ticks
                    -1                      0                     -1   <- differ
                   -99                      0                     -1   <- differ
                  -101                     -1                     -2   <- differ
                  -150                     -1                     -2   <- differ
  -9223372036854775807     -92233720368547758     -92233720368547759   <- differ
BUG: 5 instants read differently from INT64 NANOS and INT96
```

Expected: one rule for both encodings; floor keeps an instant before the epoch before it and matches INT96 and pyarrow.
Low severity (one tick, only before 1970 with a sub-100 ns part). Found by `fuzz/tools/logical-limits.py` +
`logical-limits-check` + `logical-limits-compare.py` (delta).
