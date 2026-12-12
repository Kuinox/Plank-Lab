// The unpruned logical column reader (ColumnBufferEnumerable / NestedColumnBufferEnumerable) throws
// NotSupportedException "Page type 'IndexPage' ... cannot be decoded" on a chunk containing an INDEX_PAGE, a page type
// the format defines and readers skip. Plank's own page scan (OpenPages), its pruned reader, its physical cursor and
// Arrow all skip it. File: [data page 1,2,3][INDEX_PAGE, 16 bytes][data page 4,5], REQUIRED INT64 "a".
using System.Buffers.Binary;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Reading.Physical;

var file = new VirtualFile();
file.DataPage([1, 2, 3]);
file.IndexPage(16);
file.DataPage([4, 5]);
file.Finish();
if (args.Length > 0)
    file.WriteSparse(args[0]);

using (var reader = new ParquetReader())
{
    reader.Reset(file);
    using var pages = reader.RowGroups[0].GetColumnMetadata(0).OpenPages();
    Console.WriteLine($"OpenPages(): {pages.Count} data pages");
}
using (var reader = new ParquetReader())
{
    reader.Reset(file, (in ParquetDataPageMetadata _) => true);
    var values = new List<long>();
    foreach (var buffer in reader.RowGroups[0].Column<long>(0))
        values.AddRange(buffer.Values.ToArray());
    Console.WriteLine($"Column<long> with a keep-all page pruner: [{string.Join(", ", values)}]");
}
try
{
    using var reader = new ParquetReader();
    reader.Reset(file);
    var values = new List<long>();
    foreach (var buffer in reader.RowGroups[0].Column<long>(0))
        values.AddRange(buffer.Values.ToArray());
    Console.WriteLine($"Column<long>: [{string.Join(", ", values)}] (fixed)");
    return 0;
}
catch (Exception e)
{
    Console.WriteLine($"Column<long>: {e.GetType().FullName}: {e.Message}");
    return 1;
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
