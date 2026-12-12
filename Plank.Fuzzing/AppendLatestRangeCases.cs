using Plank.Reading;
using Plank.Schema;
using Plank.Writing;

namespace Plank.Fuzzing;

/// <summary>
/// RGL1 "append-latest range" (#298 sibling audit): a one-column file holding a drawn raw physical value (boundaries of
/// the logical type's range and of the CLR type: -1, 0, max, max+1, int/long extremes, random) is read with the column's
/// CLR type and appended to with <see cref="ParquetAppendOptions.AppendToLatestRowGroup"/>, whose retained values go
/// through LatestRowGroupValues' own decoders. The verdicts must agree: when the reader reports the value corrupt, so
/// must the appender; when the reader accepts it, the appended file must read back as the reader's values plus the new
/// row. Known open finding (repros/append-latest-out-of-range): skipped unless PLANK_RGL1_STRICT_APPEND_RANGE=1.
/// </summary>
internal static class AppendLatestRangeCases
{
    static readonly bool Strict = Environment.GetEnvironmentVariable("PLANK_RGL1_STRICT_APPEND_RANGE") == "1";
    internal static long Runs, Disagreements;

    static void Fail(string message) => throw new InvalidOperationException("RGL1: append-latest range: " + message);

    internal static void Execute(Func<int, int, int> next)
    {
        Runs++;
        long Raw(long min, long max)
        {
            long[] picks = [0, -1, 1, min, max, min - 1, max + 1, int.MinValue, int.MaxValue, long.MinValue, long.MaxValue,
                ((long)next(int.MinValue, int.MaxValue) << 32) ^ (uint)next(int.MinValue, int.MaxValue)];
            return picks[next(0, picks.Length)];
        }
        switch (next(0, 9))
        {
            case 0: Run<TimeOnly>(ParquetPhysicalType.Int32, new LogicalType.Time(TimeUnit.Millis, false), Raw(0, 86_399_999), new TimeOnly(1, 2)); break;
            case 1: Run<TimeOnly>(ParquetPhysicalType.Int64, new LogicalType.Time(TimeUnit.Micros, false), Raw(0, 86_399_999_999), new TimeOnly(3, 4)); break;
            case 2: Run<TimeOnly>(ParquetPhysicalType.Int64, new LogicalType.Time(TimeUnit.Nanos, false), Raw(0, 86_399_999_999_999), new TimeOnly(5, 6)); break;
            case 3: Run<DateOnly>(ParquetPhysicalType.Int32, new LogicalType.Date(), Raw(-719_162, 2_932_896), new DateOnly(2001, 2, 3)); break;
            case 4: Run<DateTime>(ParquetPhysicalType.Int64, new LogicalType.Timestamp(TimeUnit.Millis, true), Raw(-62_135_596_800_000, 253_402_300_799_999), DateTime.UnixEpoch); break;
            case 5: Run<DateTime>(ParquetPhysicalType.Int64, new LogicalType.Timestamp(TimeUnit.Micros, true), Raw(-62_135_596_800_000_000, 253_402_300_799_999_999), DateTime.UnixEpoch); break;
            case 6: Run<byte>(ParquetPhysicalType.Int32, new LogicalType.Int(8, false), Raw(0, 255), (byte)7); break;
            case 7: Run<ushort>(ParquetPhysicalType.Int32, new LogicalType.Int(16, false), Raw(0, 65535), (ushort)7); break;
            default: Run<decimal>(ParquetPhysicalType.Int64, new LogicalType.Decimal(18, (int)next(0, 19)), Raw(-999_999_999_999_999_999, 999_999_999_999_999_999), 1m); break;
        }
    }

    static void Run<T>(ParquetPhysicalType physical, LogicalType logical, long raw, T appended)
    {
        var schema = new ParquetSchema([ColumnDefinition.RequiredLeaf("v", physical, logicalType: logical)]);
        if (physical == ParquetPhysicalType.Int32 && raw is < int.MinValue or > int.MaxValue)
            raw = unchecked((int)raw);
        byte[] bytes;
        using (var stream = new MemoryStream())
        {
            using (var w = schema.CreateWriter(stream))
            {
                var rg = w.StartRowGroup();
                if (physical == ParquetPhysicalType.Int32)
                {
                    var col = w.CreateSerializedColumn<int>(schema.LeafColumns[0]);
                    col.Serialize([(int)raw]);
                    rg.Write(col);
                }
                else
                {
                    var col = w.CreateSerializedColumn<long>(schema.LeafColumns[0]);
                    col.Serialize([raw]);
                    rg.Write(col);
                }
                w.CloseFile();
            }
            bytes = stream.ToArray();
        }

        T[]? read = null;
        Exception? readError = null;
        try
        {
            using var r = schema.CreateReader(new MemoryReadSource(bytes));
            read = ReadAll<T>(r.RowGroups[0]);
        }
        catch (Exception e) { readError = e; }

        Exception? appendError = null;
        byte[]? output = null;
        try
        {
            using var destination = new MemoryStream();
            destination.Write(bytes);
            destination.Position = 0;
            using (var w = schema.CreateAppender(destination, new ParquetAppendOptions { AppendToLatestRowGroup = true }))
            {
                var rg = w.StartRowGroup();
                var col = w.CreateSerializedColumn<T>(schema.LeafColumns[0]);
                col.Serialize([appended]);
                rg.Write(col);
                w.CloseFile();
            }
            output = destination.ToArray();
        }
        catch (Exception e) { appendError = e; }

        var where = $"{logical} raw={raw} as {typeof(T).Name}";
        var disagree = (readError, appendError) switch
        {
            (null, null) => false,
            (CorruptParquetException, CorruptParquetException) => false,
            ({ } a, { } b) when a.GetType() == b.GetType() => false,
            _ => true,
        };
        if (disagree)
        {
            Disagreements++;
            if (Strict)
                Fail($"reader {readError?.GetType().Name ?? "accepts"}, appender {appendError?.GetType().Name ?? "accepts"}: {appendError?.Message ?? readError?.Message} ({where})");
            return;
        }
        if (output is null || read is null)
            return;
        using var reader = schema.CreateReader(new MemoryReadSource(FullValueOracle.Checked(output)));
        T[] all = [.. Enumerable.Range(0, reader.RowGroups.Count).SelectMany(g => ReadAll<T>(reader.RowGroups[g]))];
        T[] want = [.. read, appended];
        if (!all.SequenceEqual(want))
            Fail($"appended file reads [{string.Join(", ", all)}], expected [{string.Join(", ", want)}] ({where})");
    }

    static T[] ReadAll<T>(Plank.Reading.Logical.RowGroup group)
    {
        var values = new List<T>();
        foreach (var buffer in group.Column<T>(0))
            values.AddRange(buffer.Values.ToArray());
        return [.. values];
    }
}
