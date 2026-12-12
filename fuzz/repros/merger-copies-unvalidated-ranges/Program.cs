using Plank;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Writing;

// Plank master b822735 (agent sweep, MHI1). ParquetFileMerger (copy and in-place) and the appender copy column chunks and
// bloom filters by the ranges the input footer declares, without validating them. For a file Plank's own reader rejects
// (or whose bloom filter it rejects) the operation succeeds and writes an output that is just as broken - and for a
// bloom_offset pointing into the data pages, the output carries data-page bytes as its bloom filter.
foreach (var name in args.Length > 0 ? args : ["bloom-into-data.parquet", "total-size.parquet"])
{
    var path = Path.Combine(AppContext.BaseDirectory, "../../../", name);
    var input = File.ReadAllBytes(File.Exists(path) ? path : name);
    Console.WriteLine($"== {name}");
    Console.WriteLine("  input values:  " + Read(input, bloom: false));
    Console.WriteLine("  input bloom:   " + Read(input, bloom: true));
    var schema = new Plank.Schema.ParquetSchema([
        Plank.Schema.ColumnDefinition.RequiredLeaf("a", Plank.Schema.ParquetPhysicalType.Int64),
        Plank.Schema.ColumnDefinition.OptionalLeaf("b", Plank.Schema.ParquetPhysicalType.Int64)]);
    byte[] output;
    try
    {
        var destination = new MemoryDestination();
        var merger = schema.CreateMerger(new MemoryReadSource(input), destination);
        merger.CloseFile();
        output = destination.Bytes.ToArray();
        Console.WriteLine($"  merger:        accepted, {output.Length} bytes written");
    }
    catch (Exception e)
    {
        Console.WriteLine($"  merger:        {e.GetType().Name}: {e.Message}");
        continue;
    }
    Console.WriteLine("  output values: " + Read(output, bloom: false));
    Console.WriteLine("  output bloom:  " + Read(output, bloom: true));
}

static string Read(byte[] file, bool bloom)
{
    try
    {
        using var reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(file));
        var rows = 0L;
        for (var g = 0; g < reader.RowGroups.Count; g++)
            foreach (var leaf in reader.Schema.LeafColumns)
            {
                var meta = reader.RowGroups[g].GetColumnMetadata(leaf);
                if (bloom)
                {
                    if (meta.HasBloomFilter) { using var f = meta.OpenBloomFilter(); rows += f.BitsetSizeBytes; }
                    continue;
                }
                foreach (var b in reader.RowGroups[g].Column<long?>(leaf)) rows += b.Values.Length;
            }
        return bloom ? $"ok ({rows} bitset bytes)" : $"ok ({rows} values)";
    }
    catch (Exception e)
    {
        return $"{e.GetType().Name}: {e.Message}";
    }
}

sealed class MemoryDestination : IParquetWriteSource
{
    public MemoryStream Bytes { get; } = new();
    public ulong Length => (ulong)Bytes.Length;
    public void Open(ReadOnlySpan<byte> path, FileMode mode) { }
    public void Close() { }
    public void Write(ulong offset, ReadOnlySpan<byte> source) { Bytes.Position = (long)offset; Bytes.Write(source); }
    public void SetLength(ulong length) => Bytes.SetLength((long)length);
    public void Flush() { }
    public void Dispose() { }
}
