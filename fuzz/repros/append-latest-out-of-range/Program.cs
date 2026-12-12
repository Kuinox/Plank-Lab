// Sibling of #298 in the appender: LatestRowGroupValues (ParquetAppendOptions.AppendToLatestRowGroup) decodes the
// retained values of the latest row group with its own converters. For out-of-range physical values it must agree
// with the reader, which reports CorruptParquetException.
using Plank;
using Plank.Reading;
using Plank.Schema;
using Plank.Writing;

var failures = 0;
failures += Case<TimeOnly, int>("TIME(MILLIS) -1", ParquetPhysicalType.Int32, new LogicalType.Time(TimeUnit.Millis, false), -1, new TimeOnly(1, 0));
failures += Case<TimeOnly, int>("TIME(MILLIS) 86400000", ParquetPhysicalType.Int32, new LogicalType.Time(TimeUnit.Millis, false), 86_400_000, new TimeOnly(1, 0));
failures += Case<TimeOnly, long>("TIME(MICROS) -5", ParquetPhysicalType.Int64, new LogicalType.Time(TimeUnit.Micros, false), -5L, new TimeOnly(1, 0));
failures += Case<DateOnly, int>("DATE int.MaxValue", ParquetPhysicalType.Int32, new LogicalType.Date(), int.MaxValue, new DateOnly(2020, 1, 1));
failures += Case<byte, int>("INT(8,false) 300", ParquetPhysicalType.Int32, new LogicalType.Int(8, false), 300, (byte)1);
failures += Case<ushort, int>("INT(16,false) 70000", ParquetPhysicalType.Int32, new LogicalType.Int(16, false), 70000, (ushort)1);
failures += Case<DateTime, long>("TIMESTAMP(MILLIS) long.MaxValue", ParquetPhysicalType.Int64, new LogicalType.Timestamp(TimeUnit.Millis, true), long.MaxValue, DateTime.UnixEpoch);
Console.WriteLine(failures == 0 ? "reader and appender agree" : $"{failures} case(s) where the appender disagrees with the reader");
return failures == 0 ? 0 : 1;

static int Case<TClr, TRaw>(string name, ParquetPhysicalType physical, LogicalType logical, TRaw raw, TClr appended)
{
    // The out-of-range raw value is written through the annotated column's physical type.
    var annotated = new ParquetSchema([ColumnDefinition.RequiredLeaf("v", physical, logicalType: logical)]);
    var bytes = WriteRaw(annotated, raw);
    string reader, appender;
    try
    {
        using var r = annotated.CreateReader(new MemoryReadSource(bytes));
        foreach (var b in r.RowGroups[0].Column<TClr>(0)) _ = b.Values.ToArray();
        reader = "accepted";
    }
    catch (Exception e) { reader = e.GetType().Name; }
    try
    {
        using var destination = new MemoryStream();
        destination.Write(bytes);
        destination.Position = 0;
        using (var w = annotated.CreateAppender(destination, new ParquetAppendOptions { AppendToLatestRowGroup = true }))
        {
            var rg = w.StartRowGroup();
            var col = w.CreateSerializedColumn<TClr>(annotated.LeafColumns[0]);
            col.Serialize([appended]);
            rg.Write(col);
            w.CloseFile();
        }
        appender = "accepted";
    }
    catch (Exception e) { appender = e.GetType().Name + ": " + e.Message.Split('\n')[0]; }
    var agree = appender.StartsWith(reader, StringComparison.Ordinal);
    Console.WriteLine($"{(agree ? "ok " : "BUG")} {name,-34} reader: {reader,-28} appender: {appender}");
    return agree ? 0 : 1;
}

static byte[] WriteRaw<TRaw>(ParquetSchema schema, TRaw raw)
{
    using var stream = new MemoryStream();
    using (var w = schema.CreateWriter(stream))
    {
        var rg = w.StartRowGroup();
        var col = w.CreateSerializedColumn<TRaw>(schema.LeafColumns[0]);
        col.Serialize([raw]);
        rg.Write(col);
        w.CloseFile();
    }
    return stream.ToArray();
}
