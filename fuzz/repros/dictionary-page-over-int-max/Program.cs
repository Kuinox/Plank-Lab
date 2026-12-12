using Plank.Reading;
using Plank.Schema;
using Plank.Writing;
// Dictionary pages past Int32.MaxValue: the default strategy keeps a dictionary while < 85% of values are distinct,
// with no byte-size limit. 1M rows over `distinct` values of `size` bytes each.
var dir = args[0]; var distinct = int.Parse(args[1]); var size = int.Parse(args[2]); var rows = int.Parse(args[3]);
var schema = new ParquetSchema([ColumnDefinition.RequiredLeaf("v", ParquetPhysicalType.ByteArray, new ColumnOptions(encodings: [EncodingKind.RleDictionary]))]);
var pool = new byte[distinct][];
for (var i = 0; i < distinct; i++) { pool[i] = new byte[size]; BitConverter.TryWriteBytes(pool[i], i); pool[i][size - 1] = (byte)i; }
var values = new byte[rows][];
for (var i = 0; i < rows; i++) values[i] = pool[(i / 4) % distinct];
var path = Path.Combine(dir, $"dict-{distinct}x{size}.parquet");
try
{
    using (var s = File.Create(path))
    using (var w = schema.CreateWriter(s, new ParquetWriterOptions { TargetRowGroupSizeBytes = ulong.MaxValue / 2 }))
    {
        var rg = w.StartRowGroup();
        var col = w.CreateSerializedColumn<byte[]>(schema.LeafColumns[0]);
        col.Serialize(values);
        rg.Write(col);
        w.CloseFile();
    }
    Console.WriteLine($"wrote {new FileInfo(path).Length} bytes");
    using var physical = new Plank.Reading.Physical.ParquetFileReader();
    physical.Reset(new FileReadSource(path));
    using (var cursor = physical.OpenPages(0, 0))
        while (cursor.MoveNext())
            Console.WriteLine($"  page {cursor.CurrentHeader.Type} {cursor.CurrentHeader.Encoding} compressed {cursor.CurrentHeader.CompressedPageSize} values {cursor.CurrentHeader.ValueCount}");
    var n = 0; var bad = 0;
    using (var r = schema.CreateReader(new FileReadSource(path)))
        foreach (var b in r.RowGroups[0].Column<byte>(0))
            for (var i = 0; i < b.Count; i++) { if (!b.GetValue(i).SequenceEqual(values[n])) bad++; n++; }
    Console.WriteLine($"read back {n}/{rows}, mismatches {bad}");
}
catch (Exception e) { Console.WriteLine($"{e.GetType().FullName}: {e.Message}\n{e.StackTrace?.Split('\n').FirstOrDefault(l => l.Contains("Plank."))}"); }
