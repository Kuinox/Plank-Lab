# Appending to the latest row group decodes out-of-range values with other errors than the reader (#298 sibling)

`ParquetAppendOptions.AppendToLatestRowGroup` reads the latest row group back through `LatestRowGroupValues`, which
has its own converters (`DecodeTime`, `ConvertInt32`, `DecodeTimestampValue`) instead of the reader's validated ones.
For out-of-range physical values (a corrupt file, or one written by another tool) the two disagree:

| Column / raw value | Reader (`Column<T>`) | Appender |
|---|---|---|
| TIME(MILLIS) -1, 86400000; TIME(MICROS) -5 | CorruptParquetException | ArgumentOutOfRangeException (TimeOnly ticks) |
| DATE int.MaxValue | CorruptParquetException | OverflowException |
| TIMESTAMP(MILLIS) long.MaxValue | CorruptParquetException | ArgumentOutOfRangeException (FromUnixTimeMilliseconds) |
| INT(8,false) 300, INT(16,false) 70000 | accepted | OverflowException (`checked((byte)value)`) |
| TIMESTAMP(MICROS) near long.MaxValue | CorruptParquetException | OverflowException (`checked(value * 10)`) |
| TIME(NANOS) negative or >= one day (e.g. -2147483648, 86400000000000) | CorruptParquetException | **accepted**: the raw value is retained and written into the new file, which the reader then rejects |

`dotnet run -c Release` prints the table (b822735: 7/7 disagree). #298 fixed the reader's TIME(NANOS) range check;
the appender's copy of the decoders got none of the reader's range checks (TIME(NANOS) values are retained raw, so their
range is never checked at all). Expected: CorruptParquetException like the reader (or reuse the reader's decoders).
Low severity (wrong exception type on corrupt input, no data change). Found by the round-2 sibling audit (delta).

Fuzz route: RGL1 case "append-latest range" (`Plank.Fuzzing/AppendLatestRangeCases.cs`) draws the type and boundary raw
values and compares the two verdicts; it counts disagreements (`appendRangeDisagreements`) and reports them as faults
with `PLANK_RGL1_STRICT_APPEND_RANGE=1` (300 RGL1 inputs: 18 disagreements in 54 runs, every row above).
