// Plank #292 follow-up: PageMetadataReader.ScanPageLocations (the page-location scan behind
// ParquetColumnChunkMetadata.OpenPages() and the page pruner when a chunk has no offset index) still does
// 32-bit arithmetic on the now 64-bit chunk length.
//
// Every file built here is valid Parquet: one REQUIRED INT64 column "a", UNCOMPRESSED, PLAIN, a few real values,
// and gigabytes of filler that a virtual IParquetReadSource serves on demand (headers at their offsets, zeros
// elsewhere), so nothing large is allocated. With an argument, each file is also written out as a sparse file so an
// independent reader (pyarrow) can open it: `dotnet run -- /tmp/out` then `python3 check.py /tmp/out/*.parquet`.
//
// Case A, chunk > 4 GiB: (uint)(chunkLength - offset - headerLength) truncates, so a page is "larger than the
//   remaining chunk" whenever the remaining length modulo 2^32 is smaller than the page -> CorruptParquetException.
// Case B, one data page whose header + payload exceeds Int32.MaxValue (the format bounds compressed_page_size, an
//   i32, not the header): `var pageSize = HeaderLength + (int)CompressedPageSize` wraps negative ->
//   checked((uint)pageSize) throws OverflowException.
// Case C, the same for a non-data (INDEX_PAGE) page: nothing checks the wrapped size, the scan offset jumps backwards
//   by ~2^32 and the next header is read at a wrong (negative) offset.
// The page cursor (the fixed sibling, ParquetPageCursor.ReadPage) computes the same quantities in long and reads
// the pages of all three files; so does Arrow.
using System.Buffers.Binary;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Reading.Physical;

var outDir = args.Length > 0 ? args[0] : null;
var failures = 0;
failures += Run("A-chunk-over-4GiB", BuildA());
failures += Run("B-data-page-over-int-max", BuildB());
failures += Run("C-index-page-over-int-max", BuildC());
Console.WriteLine(failures == 0 ? "all cases read correctly (bug fixed)" : $"{failures} case(s) reproduce the bug");
return failures == 0 ? 0 : 1;

int Run(string name, VirtualFile file)
{
    Console.WriteLine($"== {name}: chunk [{file.ChunkStart}, +{file.ChunkLength}] = {file.ChunkLength} bytes, file {file.Length} bytes, {file.Rows} rows");
    if (outDir is not null)
    {
        Directory.CreateDirectory(outDir);
        file.WriteSparse(Path.Combine(outDir, name + ".parquet"));
    }

    // The physical cursor (fixed in #292) walks every page.
    try
    {
        using var physical = new ParquetFileReader();
        physical.Reset(file);
        var pages = 0;
        using var cursor = physical.OpenPages(0, 0);
        while (cursor.MoveNext())
            pages++;
        Console.WriteLine($"   ParquetPageCursor: {pages} pages, OK");
    }
    catch (Exception e)
    {
        // A > 2 GiB page payload cannot be buffered (separate, minor finding: ArgumentOutOfRangeException).
        Console.WriteLine($"   ParquetPageCursor: {e.GetType().FullName}: {e.Message}");
    }

    // The page-location scan (no offset index in the file).
    try
    {
        using var reader = new ParquetReader();
        reader.Reset(file);
        using var pages = reader.RowGroups[0].GetColumnMetadata(0).OpenPages();
        Console.WriteLine($"   OpenPages(): {pages.Count} data pages, OK");
        return 0;
    }
    catch (Exception e)
    {
        Console.WriteLine($"   OpenPages(): {e.GetType().FullName}: {e.Message}");
        Console.WriteLine("   " + e.StackTrace?.Split('\n').FirstOrDefault(l => l.Contains("Plank."))?.Trim());
        return 1;
    }
}

// [data page: 3 values][INDEX_PAGE filler: 4096 x 1 MiB = 2^32 bytes][data page: 2 values]
VirtualFile BuildA()
{
    var f = new VirtualFile();
    f.DataPage([1, 2, 3]);
    for (var i = 0; i < 4096; i++)
        f.IndexPage(1 << 20);
    f.DataPage([4, 5]);
    return f.Finish();
}

// [data page: 1 value][data page: 268435455 zero values, header + payload > Int32.MaxValue]
VirtualFile BuildB()
{
    var f = new VirtualFile();
    f.DataPage([7]);
    f.ZeroDataPage(int.MaxValue / 8);
    return f.Finish();
}

// [data page: 1 value][INDEX_PAGE with compressed_page_size = Int32.MaxValue][data page: 1 value]
VirtualFile BuildC()
{
    var f = new VirtualFile();
    f.DataPage([7]);
    f.IndexPageWithPayload(int.MaxValue);
    f.DataPage([8]);
    return f.Finish();
}

sealed class VirtualFile : IParquetReadSource
{
    readonly List<(long Offset, long Length, byte[] Bytes)> _segments = [];
    long _position;
    public long ChunkStart = 4, ChunkLength, Rows;
    public ulong Length => (ulong)_position;

    public VirtualFile() => Add("PAR1"u8.ToArray(), 4);

    void Add(byte[] bytes, long length)
    {
        _segments.Add((_position, length, bytes));
        _position += length;
    }

    public void DataPage(long[] values)
    {
        var payload = new byte[values.Length * 8];
        for (var i = 0; i < values.Length; i++)
            BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(i * 8), values[i]);
        var header = Header(0, payload.Length, values.Length);
        Add([.. header, .. payload], header.Length + payload.Length);
        Rows += values.Length;
    }

    public void ZeroDataPage(int count)
    {
        var header = Header(0, checked(count * 8), count);
        Add(header, header.Length + (long)count * 8);
        Rows += count;
    }

    public void IndexPageWithPayload(int compressed)
    {
        var header = Header(1, compressed, 0);
        Add(header, header.Length + (long)compressed);
    }

    // An INDEX_PAGE of exactly `total` bytes.
    public void IndexPage(long total)
    {
        var compressed = (int)total - 8;
        while (true)
        {
            var header = Header(1, compressed, 0);
            var diff = (int)(total - header.Length - compressed);
            if (diff == 0)
            {
                Add(header, total);
                return;
            }
            compressed += diff;
        }
    }

    // PageHeader{type, uncompressed_page_size, compressed_page_size, data_page_header | index_page_header}
    static byte[] Header(int type, int size, int valueCount)
    {
        var t = new Compact();
        t.I32(1, type).I32(2, size).I32(3, size);
        if (type == 0)
            t.Begin(5).I32(1, valueCount).I32(2, 0).I32(3, 3).I32(4, 3).End();
        else
            t.Begin(6).End();
        return t.Stop();
    }

    public VirtualFile Finish()
    {
        ChunkLength = _position - ChunkStart;
        var t = new Compact();
        t.I32(1, 1);
        t.ListHeader(2, 12, 2);
        t.Element().Bin(4, "schema"u8).I32(5, 1).End();
        t.Element().I32(1, 2).I32(3, 0).Bin(4, "a"u8).End();
        t.I64(3, Rows);
        t.ListHeader(4, 12, 1);
        t.Element();
        t.ListHeader(1, 12, 1);
        t.Element().I64(2, ChunkStart);
        t.Begin(3).I32(1, 2);
        t.ListHeader(2, 5, 2); t.Raw(0); t.Raw(6); // encodings PLAIN, RLE
        t.ListHeader(3, 8, 1); t.Raw(1); t.Raw((byte)'a'); // path_in_schema ["a"]
        t.I32(4, 0).I64(5, Rows).I64(6, ChunkLength).I64(7, ChunkLength).I64(9, ChunkStart);
        t.End(); // ColumnMetaData
        t.End(); // ColumnChunk
        t.I64(2, ChunkLength).I64(3, Rows);
        t.End(); // RowGroup
        var footer = t.Stop();
        Add(footer, footer.Length);
        var tail = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(tail, footer.Length);
        "PAR1"u8.CopyTo(tail.AsSpan(4));
        Add(tail, 8);
        return this;
    }

    public void ReadExactly(ulong offset, Span<byte> destination)
    {
        if (offset > Length || (ulong)destination.Length > Length - offset)
            throw new EndOfStreamException($"read [{offset}, +{destination.Length}) beyond {Length}");
        var position = (long)offset;
        foreach (var (start, length, bytes) in _segments)
        {
            if (destination.IsEmpty)
                break;
            if (position >= start + length)
                continue;
            var within = position - start;
            var take = (int)Math.Min(destination.Length, length - within);
            var explicitBytes = (int)Math.Clamp(bytes.Length - within, 0, take);
            if (explicitBytes > 0)
                bytes.AsSpan((int)within, explicitBytes).CopyTo(destination);
            destination[explicitBytes..take].Clear();
            destination = destination[take..];
            position += take;
        }
    }

    public void WriteSparse(string path)
    {
        using var stream = new FileStream(path, FileMode.Create);
        foreach (var (start, _, bytes) in _segments)
        {
            stream.Position = start;
            stream.Write(bytes);
        }
        stream.SetLength(_position);
    }

    public void Dispose() { }
}

// Minimal Thrift compact-protocol writer.
sealed class Compact
{
    readonly List<byte> _b = [];
    readonly Stack<int> _fields = new();
    int _field;
    public Compact Raw(byte b) { _b.Add(b); return this; }
    void Varint(ulong v) { while (v >= 0x80) { _b.Add((byte)(v | 0x80)); v >>= 7; } _b.Add((byte)v); }
    void Field(int id, byte type) { _b.Add((byte)(((id - _field) << 4) | type)); _field = id; }
    public Compact I32(int id, long v) { Field(id, 5); Varint((ulong)((v << 1) ^ (v >> 63))); return this; }
    public Compact I64(int id, long v) { Field(id, 6); Varint((ulong)((v << 1) ^ (v >> 63))); return this; }
    public Compact Bin(int id, ReadOnlySpan<byte> v) { Field(id, 8); Varint((ulong)v.Length); _b.AddRange(v.ToArray()); return this; }
    public Compact Begin(int id) { Field(id, 12); _fields.Push(_field); _field = 0; return this; }
    public Compact Element() { _fields.Push(_field); _field = 0; return this; }
    public Compact End() { _b.Add(0); _field = _fields.Pop(); return this; }
    public Compact ListHeader(int id, byte type, int count) { Field(id, 9); _b.Add((byte)((count << 4) | type)); return this; }
    public byte[] Stop() { _b.Add(0); return [.. _b]; }
}
