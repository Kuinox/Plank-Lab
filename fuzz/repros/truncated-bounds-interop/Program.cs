// Plank #291 truncates binary min/max statistics (chunk statistics and column index) to 4096 bytes. Two interop
// problems with the files it writes:
//  1. FIXED_LEN_BYTE_ARRAY(5000): the bounds are cut to 4096 bytes, shorter than the type length. Arrow decodes FLBA
//     statistics as exactly type_length bytes and aborts the process (C++ std::terminate) on any access to the chunk
//     metadata: pyarrow metadata.row_group(0).column(0), .statistics, and dataset filters.
//  2. STRING: the cut can split a multi-byte UTF-8 sequence; pyarrow's .statistics raises UnicodeDecodeError.
// `dotnet run -c Release -- <dir>` writes both files; `python3 check.py <dir>` shows pyarrow's behaviour.
using System.Text;
using Plank.Schema;
using Plank.Writing;

var dir = args.Length > 0 ? args[0] : ".";
Directory.CreateDirectory(dir);

var flba = new ParquetSchema([ColumnDefinition.RequiredLeaf("v", ParquetPhysicalType.FixedLenByteArray, new ColumnOptions(typeLength: 5000))]);
var a = new byte[5000]; Array.Fill(a, (byte)1);
var b = new byte[5000]; Array.Fill(b, (byte)2);
Write(flba, Path.Combine(dir, "flba5000.parquet"), w => { var c = w.CreateSerializedColumn<byte[]>(flba.LeafColumns[0]); c.Serialize([a, b]); return c; });

var text = new ParquetSchema([ColumnDefinition.RequiredLeaf("v", ParquetPhysicalType.ByteArray, logicalType: new LogicalType.String())]);
var s = new string('a', 4095) + "€€€";  // '€' is 3 UTF-8 bytes: the 4096-byte cut falls inside the first one
Write(text, Path.Combine(dir, "string-utf8-cut.parquet"), w => { var c = w.CreateSerializedColumn<string>(text.LeafColumns[0]); c.Serialize([s]); return c; });

using (var r = flba.CreateReader(new Plank.Reading.MemoryReadSource(File.ReadAllBytes(Path.Combine(dir, "flba5000.parquet")))))
{
    var st = r.RowGroups[0].GetColumnMetadata(0).Statistics;
    Console.WriteLine($"flba5000: type length 5000, Plank wrote min {st.Minimum.Length} bytes (exact={st.IsMinimumExact}), max {st.Maximum.Length} bytes (exact={st.IsMaximumExact})");
}
using (var r = text.CreateReader(new Plank.Reading.MemoryReadSource(File.ReadAllBytes(Path.Combine(dir, "string-utf8-cut.parquet")))))
{
    var st = r.RowGroups[0].GetColumnMetadata(0).Statistics;
    var valid = true;
    try { _ = new UTF8Encoding(false, true).GetString(st.Minimum); } catch (DecoderFallbackException) { valid = false; }
    Console.WriteLine($"string-utf8-cut: min {st.Minimum.Length} bytes, valid UTF-8: {valid}");
}

static void Write(ParquetSchema schema, string path, Func<ParquetWriter, object> column)
{
    using var stream = File.Create(path);
    using var w = schema.CreateWriter(stream);
    var rg = w.StartRowGroup();
    switch (column(w))
    {
        case SerializedColumn<byte[]> c: rg.Write(c); break;
        case SerializedColumn<string> c: rg.Write(c); break;
    }
    w.CloseFile();
}
