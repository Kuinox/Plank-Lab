// Plank writer at the CLR limits of each logical type (DateTime/DateTimeOffset Min/Max per unit, pre-1970 sub-unit
// ticks, the nanosecond range, TIME, DATE, DECIMAL 9..38, UUID): write, read back, keep the files for pyarrow.
// usage: dotnet run -c Release -- <out-dir>
using System.Collections.Immutable;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Schema;
using Plank.Writing;

// Plank writer at the CLR limits of each logical type: write, then read back; print outcome + file for pyarrow.
var outDir = args[0];
Directory.CreateDirectory(outDir);
void Case<T>(string name, ParquetPhysicalType phys, LogicalType? logical, T[] values, int typeLength = 0, Func<T, T>? expect = null) where T : struct
{
    var schema = new ParquetSchema([ColumnDefinition.OptionalLeaf("v", phys, new ColumnOptions(ParquetRepetition.Optional, typeLength: (uint)typeLength), logical)]);
    string outcome;
    try
    {
        using var stream = new MemoryStream();
        using (var writer = schema.CreateWriter(stream))
        {
            var group = writer.StartRowGroup();
            var column = group.CreateSerializedColumn<T?>(schema.LeafColumns[0]);
            column.Serialize(values.Select(v => (T?)v).Append(null).ToArray());
            group.Write(column);
            writer.CloseFile();
        }
        var bytes = stream.ToArray();
        File.WriteAllBytes(Path.Combine(outDir, name + ".parquet"), bytes);
        using var reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(bytes));
        var back = new List<T?>();
        foreach (var b in reader.RowGroups[0].Column<T?>(0)) foreach (var v in b.Values) back.Add(v);
        var want = values.Select(v => expect is null ? v : expect(v)).ToArray();
        var same = back.Count == values.Length + 1 && back[^1] is null && back.Take(values.Length).Select(v => v!.Value).SequenceEqual(want);
        outcome = same ? "roundtrip-equal" : $"ROUNDTRIP-DIFFERS: expected [{string.Join(", ", want.Select(x => F(x)))}] read [{string.Join(", ", back.Select(v => v is { } x ? F(x) : "null"))}]";
    }
    catch (Exception e) { outcome = $"refused {e.GetType().Name}: {e.Message}"; }
    Console.WriteLine($"{name}\t{outcome}");
}
static string F(object? v) => v switch { DateTime d => d.Ticks + ":" + d.Kind, DateTimeOffset o => o.UtcTicks + "", TimeOnly t => t.Ticks + "", _ => v?.ToString() ?? "null" };
var min = DateTime.SpecifyKind(DateTime.MinValue, DateTimeKind.Utc);
var max = DateTime.SpecifyKind(DateTime.MaxValue, DateTimeKind.Utc);
var pre = DateTime.UnixEpoch.AddTicks(-1);
foreach (var unit in new[] { TimeUnit.Millis, TimeUnit.Micros, TimeUnit.Nanos })
{
    long per = unit switch { TimeUnit.Millis => 10_000, TimeUnit.Micros => 10, _ => 1 };
    long Floor(long ticks) => ticks - (((ticks % per) + per) % per);
    foreach (var utc in new[] { true, false })
    {
        var kind = utc ? DateTimeKind.Utc : DateTimeKind.Unspecified;
        DateTime K(DateTime d) => DateTime.SpecifyKind(d, kind);
        Func<DateTime, DateTime> e = d => new DateTime(Floor(d.Ticks), kind);
        Case($"ts-{unit}-{(utc ? "utc" : "local")}-minmax", ParquetPhysicalType.Int64, new LogicalType.Timestamp(unit, utc), [K(min), K(max)], expect: e);
        Case($"ts-{unit}-{(utc ? "utc" : "local")}-pre1970", ParquetPhysicalType.Int64, new LogicalType.Timestamp(unit, utc), [K(pre), K(DateTime.UnixEpoch.AddTicks(-9999)), K(DateTime.UnixEpoch.AddTicks(-10001)), K(new DateTime(1, 1, 1, 0, 0, 0, 1))], expect: e);
        Case($"ts-{unit}-{(utc ? "utc" : "local")}-ns-range", ParquetPhysicalType.Int64, new LogicalType.Timestamp(unit, utc), [K(new DateTime(1677, 9, 21, 0, 12, 44)), K(new DateTime(2262, 4, 11, 23, 47, 16)), K(DateTime.UnixEpoch.AddTicks(-1))], expect: e);
        if (utc)
            Case($"dto-{unit}-minmax", ParquetPhysicalType.Int64, new LogicalType.Timestamp(unit, utc), [DateTimeOffset.MinValue, DateTimeOffset.MaxValue, new DateTimeOffset(pre), new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.FromHours(14))],
                expect: o => new DateTimeOffset(Floor(o.UtcTicks), TimeSpan.Zero));
    }
    Case($"time-{unit}", unit == TimeUnit.Millis ? ParquetPhysicalType.Int32 : ParquetPhysicalType.Int64, new LogicalType.Time(unit, false), [TimeOnly.MinValue, TimeOnly.MaxValue, new TimeOnly(1)], expect: t => new TimeOnly(Floor(t.Ticks)));
}
Case("int96-minmax", ParquetPhysicalType.Int96, null, [min, max, pre]);
Case("date-minmax", ParquetPhysicalType.Int32, new LogicalType.Date(), [DateOnly.MinValue, DateOnly.MaxValue, DateOnly.FromDayNumber(719161)]);
foreach (var (p, s) in new[] { (9, 0), (9, 4), (18, 2), (28, 0), (29, 0), (29, 28), (38, 10), (38, 0) })
{
    var physical = p <= 9 ? ParquetPhysicalType.Int32 : p <= 18 ? ParquetPhysicalType.Int64 : ParquetPhysicalType.FixedLenByteArray;
    var top = p > 28 ? decimal.MaxValue : (decimal)Math.Pow(10, p) - 1;
    top = decimal.Round(top / (decimal)Math.Pow(10, s), s, MidpointRounding.ToZero);
    var step = s == 0 ? 1m : 1m / (decimal)Math.Pow(10, s);
    Case($"decimal-{p}-{s}", physical, new LogicalType.Decimal(p, s), [top, -top, step, -step, 0m], physical == ParquetPhysicalType.FixedLenByteArray ? 16 : 0);
}
Case("uuid", ParquetPhysicalType.FixedLenByteArray, new LogicalType.Uuid(), [Guid.Empty, Guid.AllBitsSet, Guid.Parse("00112233-4455-6677-8899-aabbccddeeff")], 16);
