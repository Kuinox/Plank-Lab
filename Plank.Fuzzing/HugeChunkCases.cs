using System.Buffers.Binary;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Reading.Physical;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xCB "HCK1": column chunks whose byte offsets and sizes straddle 2^31 / 2^32 / 2^33 (Plank #292 made the
/// chunk arithmetic 64-bit). No real multi-GiB file is written: <see cref="VirtualSource"/> serves a hand-built file
/// whose filler pages (INDEX_PAGE, skipped by every reader) are generated on demand and whose payloads are zeros, so
/// a 5 GiB chunk costs a few KiB of memory. The fuzzer picks the boundary, the distance to it, the filler page size,
/// where the real data pages sit (before / after / between the filler), a dictionary page, the offset index (whose
/// gaps then contain the filler), the column index, a second column chunk placed after the huge one (file offsets
/// above 4 GiB), and the read paths. Every generated file is valid, so the oracle is exact: every read path must
/// succeed and return the generated values and page layout; any exception is a finding.
/// </summary>
internal static class HugeChunkCases
{
    internal const byte Marker = 0xCB;
    internal static ReadOnlySpan<byte> Magic => "HCK1"u8;

    static long _runs, _bytesServed;
    static readonly int Timeout = int.TryParse(Environment.GetEnvironmentVariable("PLANK_HCK1_TIMEOUT"), out var t) ? t : 300;

    static HugeChunkCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"HCK1 runs={_runs} virtualBytesServed={_bytesServed} indexPageRefusals={_indexPageRefusals} oversizePageRefusals={_oversizePageRefusals} merges={_merges} appends={_appends} outputsChecked={_outputsChecked} rowReads={_rowReads} bloomChecks={_bloomChecks}");
    }

    sealed class Cur(ReadOnlySpan<byte> data)
    {
        readonly byte[] _d = data.ToArray();
        int _i;
        public byte Byte() => _d.Length == 0 ? (byte)0 : _d[_i++ % _d.Length];
        public int Int(int min, int maxExclusive)
        {
            uint v = Byte();
            v |= (uint)Byte() << 8;
            v |= (uint)Byte() << 16;
            v |= (uint)Byte() << 24;
            return min + (int)(v % (uint)(maxExclusive - min));
        }
        public long Long() => (long)(((ulong)(uint)Int(int.MinValue, int.MaxValue) << 32) | (uint)Int(int.MinValue, int.MaxValue));
        public T Pick<T>(params T[] choices) => choices[Int(0, choices.Length)];
        public bool Bool() => Int(0, 2) == 0;
    }

    static void Fail(string message) => throw new InvalidOperationException("HCK1: " + message);

    // ---- Thrift compact writer ---------------------------------------------------------------------

    internal sealed class Thrift
    {
        readonly List<byte> _b = [];
        readonly Stack<short> _last = new();
        short _field;
        public byte[] ToArray() => [.. _b];
        public int Length => _b.Count;
        void Varint(ulong v) { while (v >= 0x80) { _b.Add((byte)(v | 0x80)); v >>= 7; } _b.Add((byte)v); }
        void ZigZag(long v) => Varint((ulong)((v << 1) ^ (v >> 63)));
        void Header(short id, byte type)
        {
            var delta = id - _field;
            if (delta is > 0 and <= 15) _b.Add((byte)((delta << 4) | type));
            else { _b.Add(type); ZigZag(id); }
            _field = id;
        }
        public Thrift I32(short id, long v) { Header(id, 5); ZigZag(v); return this; }
        public Thrift I64(short id, long v) { Header(id, 6); ZigZag(v); return this; }
        public Thrift Bin(short id, ReadOnlySpan<byte> v) { Header(id, 8); Varint((ulong)v.Length); _b.AddRange(v.ToArray()); return this; }
        public Thrift Begin(short id) { Header(id, 12); _last.Push(_field); _field = 0; return this; }
        public Thrift BeginElement() { _last.Push(_field); _field = 0; return this; }
        public Thrift End() { _b.Add(0); _field = _last.Pop(); return this; }
        public Thrift List(short id, byte elementType, int count)
        {
            Header(id, 9);
            if (count < 15) _b.Add((byte)((count << 4) | elementType));
            else { _b.Add((byte)(0xF0 | elementType)); Varint((ulong)count); }
            return this;
        }
        public Thrift ListI32(short id, params int[] v) { List(id, 5, v.Length); foreach (var x in v) ZigZag(x); return this; }
        public Thrift ListI64(short id, IReadOnlyList<long> v) { List(id, 6, v.Count); foreach (var x in v) ZigZag(x); return this; }
        public Thrift ListBool(short id, IReadOnlyList<bool> v) { List(id, 1, v.Count); foreach (var x in v) _b.Add(x ? (byte)1 : (byte)2); return this; }
        public Thrift ListBin(short id, IReadOnlyList<byte[]> v)
        {
            List(id, 8, v.Count);
            foreach (var x in v) { Varint((ulong)x.Length); _b.AddRange(x); }
            return this;
        }
    }

    enum PageKind { Index, Dictionary, Data }

    /// <param name="padding">0, or 1-10: a page Statistics struct holding only distinct_count, whose varint is
    /// <paramref name="padding"/> bytes long, adding padding + 3 bytes to the header.</param>
    static byte[] PageHeaderBytes(PageKind kind, int uncompressed, int compressed, int valueCount, bool dictionaryEncoded,
        int padding = 0)
    {
        var t = new Thrift();
        t.BeginElement();
        t.I32(1, kind switch { PageKind.Data => 0, PageKind.Index => 1, _ => 2 });
        t.I32(2, uncompressed).I32(3, compressed);
        switch (kind)
        {
            case PageKind.Data:
                t.Begin(5).I32(1, valueCount).I32(2, dictionaryEncoded ? 8 : 0).I32(3, 3).I32(4, 3);
                if (padding > 0)
                    t.Begin(5).I64(4, padding == 1 ? 0 : 1L << (7 * (padding - 1) - 1)).End();
                t.End();
                break;
            case PageKind.Index:
                t.Begin(6).End();
                break;
            default:
                t.Begin(7).I32(1, valueCount).I32(2, 0).End();
                break;
        }
        t.End();
        return t.ToArray();
    }

    /// <summary>A page whose bytes are a header, an explicit payload prefix and then zeros up to its total size.</summary>
    sealed record Segment(long Offset, long Length, byte[] Bytes);

    sealed class VirtualSource(List<Segment> segments, long length) : IParquetReadSource
    {
        public ulong Length => (ulong)length;
        public long Served;

        public void ReadExactly(ulong offset, Span<byte> destination)
        {
            if (offset > (ulong)length || (ulong)destination.Length > (ulong)length - offset)
                throw new EndOfStreamException($"virtual read [{offset}, +{destination.Length}) beyond {length}");
            Served += destination.Length;
            var position = (long)offset;
            var lo = 0;
            var hi = segments.Count - 1;
            while (lo < hi)
            {
                var mid = (lo + hi + 1) / 2;
                if (segments[mid].Offset <= position) lo = mid; else hi = mid - 1;
            }
            var index = lo;
            while (!destination.IsEmpty)
            {
                var segment = segments[index];
                var within = position - segment.Offset;
                var take = (int)Math.Min(destination.Length, segment.Length - within);
                if (take <= 0)
                {
                    index++;
                    continue;
                }
                var explicitBytes = (int)Math.Clamp(segment.Bytes.Length - within, 0, take);
                if (explicitBytes > 0)
                    segment.Bytes.AsSpan((int)within, explicitBytes).CopyTo(destination);
                destination[explicitBytes..take].Clear();
                destination = destination[take..];
                position += take;
                index++;
            }
        }

        public void Dispose() { }
    }

    sealed class ExpectedPage
    {
        public PageKind Kind;
        public long Offset;
        public long TotalLength;
        public int HeaderLength;
        public long[] Values = [];
        public long Zeros; // filler data pages: this many zero values (PLAIN, payload all zeros)
        public long FirstRow;
        public long RowCount => Kind == PageKind.Data ? Values.Length + Zeros : 0;
    }

    /// <summary>Streams expected values page by page so multi-GiB zero filler needs no memory.</summary>
    sealed class ExpectedStream(IEnumerable<ExpectedPage> pages)
    {
        readonly IEnumerator<ExpectedPage> _pages = pages.GetEnumerator();
        ExpectedPage? _page;
        long _within;
        public long Consumed;

        public string? Consume(ReadOnlySpan<long> actual)
        {
            while (!actual.IsEmpty)
            {
                while (_page is null || _within >= _page.RowCount)
                {
                    if (!_pages.MoveNext())
                        return $"{actual.Length} values beyond the expected {Consumed}";
                    _page = _pages.Current;
                    _within = 0;
                }
                var take = (int)Math.Min(actual.Length, _page.RowCount - _within);
                if (_page.Zeros > 0)
                {
                    var bad = actual[..take].IndexOfAnyExcept(0L);
                    if (bad >= 0)
                        return $"value {Consumed + bad} is {actual[bad]}, expected 0 (zero filler page at {_page.Offset})";
                }
                else
                {
                    var want = _page.Values.AsSpan((int)_within, take);
                    for (var i = 0; i < take; i++)
                        if (actual[i] != want[i])
                            return $"value {Consumed + i} is {actual[i]}, expected {want[i]} (page at {_page.Offset})";
                }
                _within += take;
                Consumed += take;
                actual = actual[take..];
            }
            return null;
        }

        public string? Finish()
        {
            while (_page is null || _within >= _page.RowCount)
            {
                if (!_pages.MoveNext())
                    return null;
                _page = _pages.Current;
                _within = 0;
            }
            return $"only {Consumed} values read, more expected (page at {_page.Offset})";
        }
    }

    sealed class ExpectedChunk
    {
        public readonly List<ExpectedPage> Pages = [];
        public long Start;
        public long Length;
        public long[] Dictionary = [];
        public bool DictionaryEncoded;
        public long ValueCount => Pages.Sum(p => p.RowCount);
        public IEnumerable<ExpectedPage> DataPages => Pages.Where(p => p.Kind == PageKind.Data);
        public bool HasIndexPages => Pages.Any(p => p.Kind == PageKind.Index);
        /// <summary>Written by Plank (appender): only its values are known, not its page layout.</summary>
        public bool ValuesOnly;
        /// <summary>Hand-written split-block bloom filter (offset, length) or null.</summary>
        public (long Offset, int Length)? Bloom;
        public IEnumerable<long> PresentValues => Pages.Where(p => p.Kind == PageKind.Data)
            .SelectMany(p => p.Zeros > 0 ? new long[] { 0 } : p.Values);

        public ExpectedChunk MovedTo(long start)
        {
            var delta = start - Start;
            var moved = new ExpectedChunk
            {
                Start = start, Length = Length, Dictionary = Dictionary, DictionaryEncoded = DictionaryEncoded,
                ValuesOnly = ValuesOnly, Bloom = Bloom,
            };
            foreach (var p in Pages)
                moved.Pages.Add(new ExpectedPage
                {
                    Kind = p.Kind, Offset = p.Offset + delta, TotalLength = p.TotalLength, HeaderLength = p.HeaderLength,
                    Values = p.Values, Zeros = p.Zeros, FirstRow = p.FirstRow,
                });
            return moved;
        }
    }

    /// <summary>
    /// A write destination that keeps only the non-zero bytes written (zero runs are implicit), so merging or appending
    /// a multi-GiB virtual file costs memory proportional to its headers. Readable as a source.
    /// </summary>
    sealed class SparseStore : Plank.Writing.IParquetReadWriteSource
    {
        readonly SortedList<long, byte[]> _runs = new();
        long _length;
        public long Written;
        public ulong Length => (ulong)_length;
        public void Open(ReadOnlySpan<byte> path, FileMode mode) { }
        public void Close() { }
        public void Flush() { }
        public void Dispose() { }

        void Clear(long start, long end)
        {
            // Trim or drop every run overlapping [start, end).
            var keys = _runs.Keys;
            var lo = 0;
            var hi = keys.Count - 1;
            var first = keys.Count;
            while (lo <= hi)
            {
                var mid = (lo + hi) / 2;
                if (keys[mid] + _runs.Values[mid].Length > start) { first = mid; hi = mid - 1; }
                else lo = mid + 1;
            }
            // Runs do not overlap each other, so their ends are increasing with their starts.
            var pending = new List<(long, byte[])>();
            var index = first;
            while (index < keys.Count && keys[index] < end)
            {
                var runStart = keys[index];
                var run = _runs.Values[index];
                _runs.RemoveAt(index);
                if (runStart < start)
                    pending.Add((runStart, run[..(int)(start - runStart)]));
                if (runStart + run.Length > end)
                    pending.Add((end, run[(int)(end - runStart)..]));
            }
            foreach (var (k, v) in pending)
                _runs.Add(k, v);
        }

        public void Write(ulong offset, ReadOnlySpan<byte> source)
        {
            var start = (long)offset;
            Written += source.Length;
            Clear(start, start + source.Length);
            var first = source.IndexOfAnyExcept((byte)0);
            if (first >= 0)
            {
                var last = source.LastIndexOfAnyExcept((byte)0);
                _runs.Add(start + first, source[first..(last + 1)].ToArray());
            }
            _length = Math.Max(_length, start + source.Length);
        }

        public void SetLength(ulong length)
        {
            Clear((long)length, long.MaxValue);
            _length = (long)length;
        }

        public void ReadExactly(ulong offset, Span<byte> destination)
        {
            if (offset > (ulong)_length || (ulong)destination.Length > (ulong)_length - offset)
                throw new EndOfStreamException($"sparse read [{offset}, +{destination.Length}) beyond {_length}");
            destination.Clear();
            var start = (long)offset;
            var end = start + destination.Length;
            var keys = _runs.Keys;
            var lo = 0;
            var hi = keys.Count - 1;
            var index = keys.Count;
            while (lo <= hi)
            {
                var mid = (lo + hi) / 2;
                if (keys[mid] + _runs.Values[mid].Length > start) { index = mid; hi = mid - 1; }
                else lo = mid + 1;
            }
            for (; index < keys.Count && keys[index] < end; index++)
            {
                var runStart = keys[index];
                var run = _runs.Values[index];
                var from = Math.Max(start, runStart);
                var to = Math.Min(end, runStart + run.Length);
                run.AsSpan((int)(from - runStart), (int)(to - from)).CopyTo(destination[(int)(from - start)..]);
            }
        }
    }

    sealed class Builder
    {
        public readonly List<Segment> Segments = [];
        public long Position;

        public void Add(byte[] bytes, long totalLength)
        {
            Segments.Add(new Segment(Position, totalLength, bytes));
            Position += totalLength;
        }
    }

    static int PlainSize(long[] values) => values.Length * 8;

    static byte[] PlainPayload(long[] values)
    {
        var payload = new byte[values.Length * 8];
        for (var i = 0; i < values.Length; i++)
            BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(i * 8), values[i]);
        return payload;
    }

    static byte[] DictionaryPayload(long[] values, long[] dictionary)
    {
        // Bit width 8, one RLE run per value: (1 << 1) then the index byte.
        var payload = new List<byte> { 8 };
        foreach (var v in values)
        {
            payload.Add(2);
            payload.Add((byte)Array.IndexOf(dictionary, v));
        }
        return [.. payload];
    }

    static void AddDataPage(Builder b, ExpectedChunk chunk, long[] values, ref long row)
    {
        var payload = chunk.DictionaryEncoded ? DictionaryPayload(values, chunk.Dictionary) : PlainPayload(values);
        var header = PageHeaderBytes(PageKind.Data, payload.Length, payload.Length, values.Length, chunk.DictionaryEncoded);
        chunk.Pages.Add(new ExpectedPage
        {
            Kind = PageKind.Data, Offset = b.Position, TotalLength = header.Length + payload.Length,
            HeaderLength = header.Length, Values = values, FirstRow = row,
        });
        row += values.Length;
        b.Add([.. header, .. payload], header.Length + payload.Length);
    }

    /// <summary>Adds INDEX_PAGE filler of exactly <paramref name="total"/> bytes in pages of at most
    /// <paramref name="pageTotal"/> bytes (each &lt;= Int32.MaxValue).</summary>
    static void AddFiller(Builder b, ExpectedChunk chunk, long total, long pageTotal, bool zeroDataPages, ref long row)
    {
        const int minimum = 64;
        while (total > 0)
        {
            var size = Math.Min(total, pageTotal);
            if (total - size is > 0 and < minimum)
                size = total - minimum; // keep room for a last page
            if (size < minimum)
                size = total;
            // header(c) + c jumps where c's varints grow, so a few sizes cannot be encoded exactly:
            // shrink the page and let the next one absorb the difference.
            byte[]? header;
            long zeros = 0;
            while ((header = zeroDataPages ? SolveZeroDataHeader(size, out zeros) : SolveIndexHeader(size)) is null)
                size -= minimum;
            chunk.Pages.Add(new ExpectedPage
            {
                Kind = zeroDataPages ? PageKind.Data : PageKind.Index, Offset = b.Position, TotalLength = size,
                HeaderLength = header.Length, Zeros = zeros, FirstRow = row,
            });
            row += zeros;
            b.Add(header, size);
            total -= size;
        }
    }

    /// <summary>A PLAIN INT64 data page of exactly <paramref name="size"/> bytes holding zeros only; the header is
    /// padded through a page Statistics distinct_count when 8 does not divide the rest.</summary>
    static byte[]? SolveZeroDataHeader(long size, out long zeros)
    {
        zeros = 0;
        var n = Math.Max(1, (size - 24) / 8);
        for (var attempt = 0; attempt < 6 && n > 0; attempt++, n--)
        {
            if (n * 8 > int.MaxValue)
                continue;
            var plain = PageHeaderBytes(PageKind.Data, (int)(n * 8), (int)(n * 8), (int)n, false);
            var rest = size - plain.Length - n * 8;
            byte[] header;
            if (rest == 0)
                header = plain;
            else if (rest is >= 4 and <= 13)
                header = PageHeaderBytes(PageKind.Data, (int)(n * 8), (int)(n * 8), (int)n, false, padding: (int)rest - 3);
            else
                continue;
            if (header.Length + n * 8 != size)
                continue;
            zeros = n;
            return header;
        }
        return null;
    }

    static byte[]? SolveIndexHeader(long size)
    {
        var compressed = Math.Max(0, size - 8);
        for (var attempt = 0; attempt < 8; attempt++)
        {
            if (compressed is < 0 or > int.MaxValue)
                return null;
            var header = PageHeaderBytes(PageKind.Index, (int)compressed, (int)compressed, 0, false);
            var diff = size - header.Length - compressed;
            if (diff == 0)
                return header;
            compressed += diff;
        }
        return null;
    }

    static long DataPageLength(ExpectedChunk chunk, long[] values)
    {
        var payload = chunk.DictionaryEncoded ? DictionaryPayload(values, chunk.Dictionary) : PlainPayload(values);
        return PageHeaderBytes(PageKind.Data, payload.Length, payload.Length, values.Length, chunk.DictionaryEncoded).Length + payload.Length;
    }

    static long[] DrawValues(Cur c, int count, long[]? dictionary)
    {
        var values = new long[count];
        for (var i = 0; i < count; i++)
            values[i] = dictionary is null ? c.Long() >> c.Int(0, 64) : dictionary[c.Int(0, dictionary.Length)];
        return values;
    }

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var c = new Cur(data);
        var boundary = c.Pick(1L << 31, 1L << 32, (1L << 32) + (1L << 31), 1L << 33, (1L << 31) * 5);
        var deltaChoice = c.Int(0, 6);
        // Pages: compressed_page_size is an i32, so header + payload may exceed Int32.MaxValue by the header length.
        var pageTotal = c.Pick(1L << 16, 1L << 20, 1L << 24, (1L << 28) + 3, int.MaxValue, (long)int.MaxValue + c.Int(1, 24),
            (long)c.Int(1 << 12, int.MaxValue));
        var layout = c.Int(0, 4); // 0: data, filler; 1: filler, data; 2: data, filler, data; 3: two fillers
        var dictionary = c.Int(0, 3) == 0;
        var offsetIndex = c.Bool();
        var columnIndex = offsetIndex && c.Bool();
        // A PageLocation stores header + payload as an i32: pages above Int32.MaxValue only exist without an offset index.
        if (offsetIndex)
            pageTotal = Math.Min(pageTotal, int.MaxValue);
        // Zero filler: PLAIN data pages of zeros (every read path, rows beyond 2^31); otherwise INDEX_PAGE filler,
        // which readers skip (page scan, offset-index gap validation, physical cursor).
        var zeroFiller = c.Bool();
        var secondColumn = !zeroFiller && c.Bool();
        var secondRowGroup = c.Int(0, 3) == 0;
        var prefixPad = c.Int(0, 4) == 0 ? (long)c.Int(0, 1 << 20) : 0;

        var b = new Builder();
        b.Add("PAR1"u8.ToArray(), 4);
        if (prefixPad > 0)
            b.Add([], prefixPad); // unreferenced bytes between the magic and the first chunk (allowed)

        var rowGroups = new List<(ExpectedChunk[] Chunks, long Rows)>();
        for (var g = 0; g < (secondRowGroup ? 2 : 1); g++)
        {
            var a = BuildHugeChunk(c, b, c.Int(1, 40), boundary, deltaChoice, pageTotal, layout, dictionary && g == 0, zeroFiller);
            var rows = a.ValueCount;
            var chunks = new List<ExpectedChunk> { a };
            if (secondColumn)
                chunks.Add(BuildSmallChunk(c, b, rows));
            rowGroups.Add(([.. chunks], rows));
        }

        // Page indexes after the chunks, as writers place them.
        var indexes = new Dictionary<(int, int), (long ColumnIndexOffset, int ColumnIndexLength, long OffsetIndexOffset, int OffsetIndexLength)>();
        if (offsetIndex)
        {
            for (var g = 0; g < rowGroups.Count; g++)
            for (var col = 0; col < rowGroups[g].Chunks.Length; col++)
            {
                var chunk = rowGroups[g].Chunks[col];
                long ciOffset = 0;
                var ciLength = 0;
                if (columnIndex)
                {
                    var ci = new Thrift().BeginElement();
                    var dataPages = chunk.DataPages.ToList();
                    ci.ListBool(1, dataPages.Select(_ => false).ToList());
                    ci.ListBin(2, dataPages.Select(p => BitConverter.GetBytes(p.Zeros > 0 ? 0 : p.Values.Min())).ToList());
                    ci.ListBin(3, dataPages.Select(p => BitConverter.GetBytes(p.Zeros > 0 ? 0 : p.Values.Max())).ToList());
                    ci.I32(4, 0);
                    ci.ListI64(5, dataPages.Select(_ => 0L).ToList());
                    var bytes = ci.End().ToArray();
                    ciOffset = b.Position;
                    ciLength = bytes.Length;
                    b.Add(bytes, bytes.Length);
                }
                var oi = new Thrift().BeginElement();
                var locations = chunk.DataPages.ToList();
                oi.List(1, 12, locations.Count);
                foreach (var p in locations)
                    oi.BeginElement().I64(1, p.Offset).I32(2, p.TotalLength).I64(3, p.FirstRow).End();
                var oiBytes = oi.End().ToArray();
                indexes[(g, col)] = (ciOffset, ciLength, b.Position, oiBytes.Length);
                b.Add(oiBytes, oiBytes.Length);
            }
        }

        // Split-block bloom filters (spec: xxHash64 of the PLAIN value, 8 salted bits per 32-byte block), after the
        // page indexes, so past 4 GiB in huge files.
        if (c.Int(0, 3) == 0)
            foreach (var (chunks, _) in rowGroups)
                foreach (var chunk in chunks)
                {
                    var blocks = 1 << c.Int(0, 8);
                    var bitset = new byte[blocks * 32];
                    foreach (var v in chunk.PresentValues.Distinct())
                        BloomInsert(bitset, v);
                    var header = new Thrift().BeginElement().I32(1, bitset.Length)
                        .Begin(2).Begin(1).End().End().Begin(3).Begin(1).End().End().Begin(4).Begin(1).End().End().End().ToArray();
                    chunk.Bloom = (b.Position, header.Length + bitset.Length);
                    b.Add([.. header, .. bitset], header.Length + bitset.Length);
                }

        var columnCount = secondColumn ? 2 : 1;
        var footer = new Thrift().BeginElement();
        footer.I32(1, 1);
        footer.List(2, 12, 1 + columnCount);
        footer.BeginElement().Bin(4, "schema"u8).I32(5, columnCount).End();
        footer.BeginElement().I32(1, 2).I32(3, 0).Bin(4, "a"u8).End();
        if (secondColumn)
            footer.BeginElement().I32(1, 2).I32(3, 0).Bin(4, "b"u8).End();
        footer.I64(3, rowGroups.Sum(r => r.Rows));
        footer.List(4, 12, rowGroups.Count);
        for (var g = 0; g < rowGroups.Count; g++)
        {
            footer.BeginElement();
            footer.List(1, 12, columnCount);
            for (var col = 0; col < columnCount; col++)
            {
                var chunk = rowGroups[g].Chunks[col];
                var firstData = chunk.DataPages.First().Offset;
                footer.BeginElement().I64(2, chunk.Start);
                footer.Begin(3).I32(1, 2);
                if (chunk.DictionaryEncoded) footer.ListI32(2, 0, 8, 3); else footer.ListI32(2, 0, 3);
                footer.ListBin(3, [col == 0 ? "a"u8.ToArray() : "b"u8.ToArray()]);
                footer.I32(4, 0).I64(5, chunk.ValueCount).I64(6, chunk.Length).I64(7, chunk.Length).I64(9, firstData);
                if (chunk.DictionaryEncoded)
                    footer.I64(11, chunk.Start);
                if (chunk.Bloom is { } bloom)
                    footer.I64(14, bloom.Offset).I32(15, bloom.Length);
                footer.End();
                if (indexes.TryGetValue((g, col), out var ix))
                {
                    footer.I64(4, ix.OffsetIndexOffset).I32(5, ix.OffsetIndexLength);
                    if (ix.ColumnIndexLength > 0)
                        footer.I64(6, ix.ColumnIndexOffset).I32(7, ix.ColumnIndexLength);
                }
                footer.End();
            }
            footer.I64(2, rowGroups[g].Chunks.Sum(k => k.Length)).I64(3, rowGroups[g].Rows);
            footer.End();
        }
        var footerBytes = footer.End().ToArray();
        b.Add(footerBytes, footerBytes.Length);
        var tail = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(tail, footerBytes.Length);
        "PAR1"u8.CopyTo(tail.AsSpan(4));
        b.Add(tail, 8);

        var source = new VirtualSource(b.Segments, b.Position);
        var where = $"boundary={boundary} delta={deltaChoice} pageTotal={pageTotal} layout={layout} dict={dictionary} zeroFiller={zeroFiller} " +
                    $"oi={offsetIndex} ci={columnIndex} cols={columnCount} groups={rowGroups.Count} " +
                    $"chunk0=[{rowGroups[0].Chunks[0].Start}, +{rowGroups[0].Chunks[0].Length}] file={b.Position}";
        try
        {
            // A wrapped page size can send a page scan backwards forever: a hang is a finding.
            Exception? failure = null;
            var worker = new Thread(() =>
            {
                try { Check(c, source, rowGroups, where); }
                catch (Exception e) { failure = e; }
                // The merger and the appender copy the chunks and relocate their offsets (past 4 GiB with a second copy);
                // the output must read back like the input. A different failure than the input's is reported first.
                try { MergeOrAppend(c, source, rowGroups, where); }
                catch (Exception e) when (failure is null || !SameKind(failure, e)) { failure = e; }
                catch (Exception) { }
            }, 64 << 20) { IsBackground = true, Name = "HCK1" };
            worker.Start();
            if (!worker.Join(TimeSpan.FromSeconds(Timeout)))
                Fail($"no result after {Timeout}s (hang?) ({where})");
            if (failure is not null)
                System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
        }
        finally
        {
            _bytesServed += source.Served;
        }
    }

    static bool SameKind(Exception a, Exception b)
    {
        static string Kind(string m)
        {
            // "HCK1: OpenPages rg0 c0 threw X: message (where)" -> "OpenPages threw X: message"
            var cut = m.IndexOf(" (boundary=", StringComparison.Ordinal);
            m = cut >= 0 ? m[..cut] : m;
            return System.Text.RegularExpressions.Regex.Replace(m, @" rg\d+ c\d+", "");
        }
        return Kind(a.Message) == Kind(b.Message);
    }

    static long _merges, _appends;

    static void MergeOrAppend(Cur c, IParquetReadSource source, List<(ExpectedChunk[] Chunks, long Rows)> rowGroups, string where)
    {
        var mode = c.Int(0, 4);
        if (mode == 0)
            return;
        var columns = rowGroups[0].Chunks.Length;
        var schema = new Plank.Schema.ParquetSchema([
            .. Enumerable.Range(0, columns).Select(i => Plank.Schema.ColumnDefinition.RequiredLeaf(i == 0 ? "a" : "b",
                Plank.Schema.ParquetPhysicalType.Int64)),
        ]);
        var store = new SparseStore();
        List<(ExpectedChunk[] Chunks, long Rows)> expected;
        string step;
        try
        {
            if (mode < 3)
            {
                _merges++;
                step = $"merged x{mode}";
                var merger = schema.CreateMerger(source, store);
                for (var copy = 1; copy < mode; copy++)
                    merger.AppendFile(source);
                merger.CloseFile();
                expected = [.. Enumerable.Range(0, mode).SelectMany(_ => rowGroups)];
            }
            else
            {
                _appends++;
                step = "appended";
                var added = Enumerable.Range(0, columns).Select(_ => DrawValues(c, c.Int(1, 50), null)).ToArray();
                var rows = added[0].Length;
                for (var i = 1; i < added.Length; i++)
                    added[i] = added[i].Length >= rows ? added[i][..rows] : [.. added[i], .. new long[rows - added[i].Length]];
                using (var writer = schema.CreateAppender(source, store))
                {
                    var rowGroup = writer.StartRowGroup();
                    for (var i = 0; i < columns; i++)
                    {
                        var column = writer.CreateSerializedColumn<long>(schema.LeafColumns[i]);
                        column.Serialize(added[i]);
                        rowGroup.Write(column);
                    }
                    writer.CloseFile();
                }
                var appended = added.Select(v =>
                {
                    var chunk = new ExpectedChunk { ValuesOnly = true };
                    chunk.Pages.Add(new ExpectedPage { Kind = PageKind.Data, Values = v });
                    return chunk;
                }).ToArray();
                expected = [.. rowGroups, (appended, rows)];
            }
        }
        catch (Exception e) when (!e.Message.StartsWith("HCK1", StringComparison.Ordinal))
        {
            Fail($"{(mode < 3 ? "merge" : "append")} threw {e.GetType().Name}: {e.Message} ({where})");
            return;
        }

        // Relocate the expectations to where the output placed each chunk.
        using (var physical = new ParquetFileReader())
        {
            physical.Reset(store);
            var metadata = physical.Metadata;
            if (metadata.RowGroupCount != expected.Count)
                Fail($"{step}: {metadata.RowGroupCount} row groups, expected {expected.Count} ({where})");
            for (var g = 0; g < expected.Count; g++)
                expected[g] = (expected[g].Chunks.Select((k, col) => k.ValuesOnly ? k
                    : k.MovedTo((long)metadata.ColumnChunk(g, col).ChunkOffset)).ToArray(), expected[g].Rows);
        }
        Check(c, store, expected, where + " " + step);
        _outputsChecked++;
    }

    static long _outputsChecked, _rowReads, _bloomChecks;

    static readonly uint[] Salt = [0x47b6137b, 0x44974d91, 0x8824ad5b, 0xa2b7289d, 0x705495c7, 0x2df1424b, 0x9efc4947, 0x5c6bfb31];

    static void BloomInsert(byte[] bitset, long value)
    {
        var hash = System.IO.Hashing.XxHash64.HashToUInt64(BitConverter.GetBytes(value));
        var blocks = (ulong)(bitset.Length / 32);
        var block = (int)(((hash >> 32) * blocks) >> 32);
        var key = (uint)hash;
        for (var i = 0; i < 8; i++)
        {
            var bit = (key * Salt[i]) >> 27;
            var at = block * 32 + i * 4;
            var word = BinaryPrimitives.ReadUInt32LittleEndian(bitset.AsSpan(at)) | (1u << (int)bit);
            BinaryPrimitives.WriteUInt32LittleEndian(bitset.AsSpan(at), word);
        }
    }

    /// <summary>Every present value must be reported as possibly contained by Plank's bloom filter reader.</summary>
    static void CheckBloom(IParquetReadSource source, List<(ExpectedChunk[] Chunks, long Rows)> rowGroups, string where)
    {
        using var physical = new ParquetFileReader();
        physical.Reset(source);
        for (var g = 0; g < rowGroups.Count; g++)
        for (var col = 0; col < rowGroups[g].Chunks.Length; col++)
        {
            var chunk = rowGroups[g].Chunks[col];
            if (chunk.Bloom is null)
                continue;
            try
            {
                using var bloom = physical.OpenBloomFilter(g, col);
                foreach (var v in chunk.PresentValues.Distinct())
                {
                    _bloomChecks++;
                    if (!bloom.MightContain(v))
                        Fail($"bloom rg{g} c{col}: present value {v} reported absent ({where})");
                }
            }
            catch (Exception e) when (!e.Message.StartsWith("HCK1", StringComparison.Ordinal))
            {
                Fail($"bloom rg{g} c{col} threw {e.GetType().Name}: {e.Message} ({where})");
            }
        }
    }

    /// <summary>The generated row reader (page cursor + read-ahead workers) over every row group.</summary>
    static void CheckRows(Cur c, IParquetReadSource source, List<(ExpectedChunk[] Chunks, long Rows)> rowGroups, string where)
    {
        var columns = rowGroups[0].Chunks.Length;
        var streams = Enumerable.Range(0, columns)
            .Select(col => new ExpectedStream(rowGroups.SelectMany(g => g.Chunks[col].DataPages))).ToArray();
        var options = new Plank.RowApi.RowReaderOptions
        {
            MaxReadAheadRowGroups = c.Int(0, 2), // documented maximum: 1
            Execution = new ParquetExecutionOptions { WorkerCount = c.Int(1, 4) },
        };
        var buffers = Enumerable.Range(0, columns).Select(_ => new long[4096]).ToArray();
        var filled = 0;
        string? problem = null;
        void Flush()
        {
            for (var col = 0; col < columns && problem is null; col++)
                problem = streams[col].Consume(buffers[col].AsSpan(0, filled));
            filled = 0;
        }
        try
        {
            if (columns == 1)
            {
                using var reader = HckRowA.CreateRowReader(source, options: options);
                while (problem is null && reader.MoveNext())
                {
                    buffers[0][filled++] = reader.Current.A;
                    if (filled == 4096) Flush();
                }
            }
            else
            {
                using var reader = HckRowAB.CreateRowReader(source, options: options);
                while (problem is null && reader.MoveNext())
                {
                    var row = reader.Current;
                    buffers[0][filled] = row.A;
                    buffers[1][filled++] = row.B;
                    if (filled == 4096) Flush();
                }
            }
            if (problem is null) Flush();
            for (var col = 0; col < columns && problem is null; col++)
                problem = streams[col].Finish();
        }
        catch (NotSupportedException e) when (KnownIndexPageRefusal && rowGroups.Any(g => g.Chunks.Any(k => k.HasIndexPages)) &&
                                              e.Message.StartsWith("Page type 'IndexPage'", StringComparison.Ordinal))
        {
            _indexPageRefusals++;
            return;
        }
        catch (Exception e) when (IntendedRefusal(e, rowGroups.SelectMany(static g => g.Chunks)))
        {
            return;
        }
        catch (Exception e) when (!e.Message.StartsWith("HCK1", StringComparison.Ordinal))
        {
            Fail($"row reader threw {e.GetType().Name}: {e.Message} ({where})");
        }
        _rowReads++;
        if (problem is not null)
            Fail($"row reader: {problem} ({where})");
    }

    static ExpectedChunk BuildHugeChunk(Cur c, Builder b, long rows, long boundary, int deltaChoice, long pageTotal,
        int layout, bool dictionaryEncoded, bool zeroFiller)
    {
        var chunk = new ExpectedChunk { Start = b.Position, DictionaryEncoded = dictionaryEncoded };
        if (dictionaryEncoded)
        {
            chunk.Dictionary = Enumerable.Range(0, c.Int(1, 20)).Select(i => (long)i * 7919 - 3).ToArray();
            var payload = PlainPayload(chunk.Dictionary);
            var header = PageHeaderBytes(PageKind.Dictionary, payload.Length, payload.Length, chunk.Dictionary.Length, false);
            chunk.Pages.Add(new ExpectedPage { Kind = PageKind.Dictionary, Offset = b.Position, TotalLength = header.Length + payload.Length, HeaderLength = header.Length });
            b.Add([.. header, .. payload], header.Length + payload.Length);
        }

        // Split the rows into 1-4 data pages, placed around the filler.
        var pageCount = (int)Math.Min(rows, c.Int(1, 5));
        var split = new List<long[]>();
        var left = rows;
        for (var i = 0; i < pageCount; i++)
        {
            var n = i == pageCount - 1 ? left : Math.Max(1, Math.Min(left - (pageCount - 1 - i), c.Int(1, (int)left + 1)));
            split.Add(DrawValues(c, (int)n, dictionaryEncoded ? chunk.Dictionary : null));
            left -= n;
        }
        // Estimate the data page sizes to aim the chunk length at the boundary.
        var dataBytes = split.Sum(v => DataPageLength(chunk, v));
        var dictionaryBytes = b.Position - chunk.Start;
        var target = deltaChoice switch
        {
            0 => boundary,
            1 => boundary - 1,
            2 => boundary + 1,
            3 => boundary - pageTotal / 2,
            4 => boundary + c.Int(0, 1 << 16),
            _ => boundary - c.Int(0, 1 << 16),
        };
        // When the target is aimed at the chunk start offset instead (chunk offset straddling the boundary),
        // the filler before data pages moves the data pages' file offsets across it.
        var fillerTotal = Math.Max(64, target - dictionaryBytes - dataBytes - (c.Bool() ? chunk.Start : 0));

        // A chunk starts at its dictionary page, else at its first data page: INDEX_PAGE filler may only lead
        // after a dictionary page.
        if (!zeroFiller && !dictionaryEncoded && layout is 1 or 3)
            layout = layout == 1 ? 2 : 0;
        var row = 0L;
        switch (layout)
        {
            case 0:
                foreach (var v in split) AddDataPage(b, chunk, v, ref row);
                AddFiller(b, chunk, fillerTotal, pageTotal, zeroFiller, ref row);
                break;
            case 1:
                AddFiller(b, chunk, fillerTotal, pageTotal, zeroFiller, ref row);
                foreach (var v in split) AddDataPage(b, chunk, v, ref row);
                break;
            case 2:
                AddDataPage(b, chunk, split[0], ref row);
                AddFiller(b, chunk, fillerTotal, pageTotal, zeroFiller, ref row);
                foreach (var v in split.Skip(1)) AddDataPage(b, chunk, v, ref row);
                break;
            default:
                var first = fillerTotal / 2;
                AddFiller(b, chunk, Math.Max(64, first), pageTotal, zeroFiller, ref row);
                AddDataPage(b, chunk, split[0], ref row);
                AddFiller(b, chunk, Math.Max(64, fillerTotal - first), pageTotal, zeroFiller, ref row);
                foreach (var v in split.Skip(1)) AddDataPage(b, chunk, v, ref row);
                break;
        }
        chunk.Length = b.Position - chunk.Start;
        return chunk;
    }

    static ExpectedChunk BuildSmallChunk(Cur c, Builder b, long rows)
    {
        var chunk = new ExpectedChunk { Start = b.Position };
        var row = 0L;
        AddDataPage(b, chunk, DrawValues(c, (int)rows, null), ref row);
        chunk.Length = b.Position - chunk.Start;
        return chunk;
    }

    static void Check(Cur c, IParquetReadSource source, List<(ExpectedChunk[] Chunks, long Rows)> rowGroups, string where)
    {
        // Every read path runs even when an earlier one fails (a known finding must not hide the others);
        // the first failure is reported once all have run.
        Exception? first = null;
        void Step(Action step)
        {
            try { step(); }
            catch (Exception e)
            {
                if (first is null) first = e;
                else Console.Error.WriteLine($"HCK1-ALSO\t{e.GetType().Name}\t{e.Message.Replace('\n', ' ')}");
            }
        }
        // 1. Page metadata (offset index, or the page-location scan without one).
        Step(() =>
        {
        using (var reader = new ParquetReader())
        {
            reader.Reset(source);
            for (var g = 0; g < rowGroups.Count; g++)
            for (var col = 0; col < rowGroups[g].Chunks.Length; col++)
            {
                if (rowGroups[g].Chunks[col].ValuesOnly)
                    continue;
                var expected = rowGroups[g].Chunks[col].DataPages.ToList();
                ParquetDataPageMetadataCollection pages;
                try
                {
                    pages = reader.RowGroups[g].GetColumnMetadata(col).OpenPages();
                }
                catch (Exception e)
                {
                    Fail($"OpenPages rg{g} c{col} threw {e.GetType().Name}: {e.Message} ({where})");
                    return;
                }
                using (pages)
                {
                    if (pages.Count != expected.Count)
                        Fail($"OpenPages rg{g} c{col}: {pages.Count} pages, expected {expected.Count} ({where})");
                    var i = 0;
                    foreach (var page in pages)
                    {
                        var e = expected[i++];
                        if (page.Offset != (ulong)e.Offset || page.CompressedSize != (uint)e.TotalLength ||
                            page.RowCount is { } rc && rc != (ulong)e.RowCount ||
                            page.FirstRowIndex is { } fr && fr != (ulong)e.FirstRow)
                            Fail($"OpenPages rg{g} c{col} page {i - 1}: offset {page.Offset} size {page.CompressedSize} rows {page.RowCount} first {page.FirstRowIndex}, " +
                                 $"expected {e.Offset} {e.TotalLength} {e.RowCount} {e.FirstRow} ({where})");
                    }
                }
            }
        }
        });

        // 2. Logical values through the unpruned page cursor.
        Step(() =>
        {
        using (var reader = new ParquetReader())
        {
            reader.Reset(source);
            CheckValues(reader, rowGroups, null, where + " unpruned");
        }
        });

        // 3. A page pruner selecting a drawn subset of data pages of column a.
        var keepMask = c.Int(0, 1 << 16);
        Step(() =>
        {
        using (var reader = new ParquetReader())
        {
            var mask = keepMask;
            reader.Reset(source, (in ParquetDataPageMetadata page) => page.PageOrdinal >= 16 || (mask >> page.PageOrdinal & 1) != 0);
            CheckValues(reader, rowGroups, keepMask, where + $" pruned mask={keepMask:x}");
        }
        });

        Step(() =>
        {
        CheckBloom(source, rowGroups, where);
        });

        // 4. The generated row reader, on a third of the inputs (one row at a time: slow for GiB of filler).
        Step(() =>
        {
        if (c.Int(0, 3) == 0)
            CheckRows(c, source, rowGroups, where);
        });

        // 5. Physical page cursor: every page, in order, with its header and payload.
        Step(() =>
        {
        using (var physical = new ParquetFileReader())
        {
            physical.Reset(source);
            for (var g = 0; g < rowGroups.Count; g++)
            for (var col = 0; col < rowGroups[g].Chunks.Length; col++)
            {
                if (rowGroups[g].Chunks[col].ValuesOnly)
                    continue;
                var expected = rowGroups[g].Chunks[col].Pages;
                var i = 0;
                try
                {
                    using var cursor = physical.OpenPages(g, col);
                    while (cursor.MoveNext())
                    {
                        if (i >= expected.Count)
                            Fail($"cursor rg{g} c{col}: more than {expected.Count} pages ({where})");
                        var e = expected[i++];
                        var header = cursor.CurrentHeader;
                        var kind = header.Type switch
                        {
                            PageHeaderType.IndexPage => PageKind.Index,
                            PageHeaderType.DictionaryPage => PageKind.Dictionary,
                            _ => PageKind.Data,
                        };
                        if (kind != e.Kind || header.HeaderLength + (long)header.CompressedPageSize != e.TotalLength)
                            Fail($"cursor rg{g} c{col} page {i - 1}: {header.Type} {header.HeaderLength}+{header.CompressedPageSize}, expected {e.Kind} {e.TotalLength} ({where})");
                        if (kind == PageKind.Data)
                        {
                            var payload = cursor.CurrentPayload;
                            var chunk = rowGroups[g].Chunks[col];
                            var bad = e.Zeros > 0
                                ? payload.Length != e.Zeros * 8 || payload.IndexOfAnyExcept((byte)0) >= 0
                                : !payload.SequenceEqual(chunk.DictionaryEncoded ? DictionaryPayload(e.Values, chunk.Dictionary) : PlainPayload(e.Values));
                            if (bad)
                                Fail($"cursor rg{g} c{col} page {i - 1}: payload differs ({where})");
                        }
                    }
                }
                catch (InvalidOperationException e) when (e.Message.StartsWith("HCK1", StringComparison.Ordinal))
                {
                    throw;
                }
                catch (Exception e) when (IntendedRefusal(e, [rowGroups[g].Chunks[col]]))
                {
                    continue;
                }
                catch (Exception e)
                {
                    Fail($"cursor rg{g} c{col} threw {e.GetType().Name}: {e.Message} ({where})");
                }
                if (i != expected.Count)
                    Fail($"cursor rg{g} c{col}: {i} pages, expected {expected.Count} ({where})");
            }
        }
        });
        if (first is not null)
            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(first).Throw();
    }

    static long _indexPageRefusals, _oversizePageRefusals;

    // Plank #315 (finding: oversize page buffer): a page whose payload exceeds the default buffer pool's largest rent
    // (2147479488 bytes) is refused with NotSupportedException instead of the pool's ArgumentOutOfRangeException. Legal
    // pages of 2147479489..2147483647 bytes (HCK1 zero-filler pages near Int32.MaxValue) are refused that way by design.
    static bool OversizePageRefusal(Exception e)
        => e is NotSupportedException && e.Message.Contains("exceeds the default buffer pool limit", StringComparison.Ordinal);

    // Plank #311: a page whose header + payload exceeds Int32.MaxValue (legal: only compressed_page_size is an i32) is
    // refused with NotSupportedException; accepted only when the chunk really holds such a page.
    static bool HugePageRefusal(Exception e, IEnumerable<ExpectedChunk> chunks)
        => e is NotSupportedException && e.Message.StartsWith("Pages larger than Int32.MaxValue are not supported", StringComparison.Ordinal)
            && chunks.Any(static k => k.Pages.Any(static p => p.TotalLength > int.MaxValue));

    static bool IntendedRefusal(Exception e, IEnumerable<ExpectedChunk> chunks)
    {
        if (!OversizePageRefusal(e) && !HugePageRefusal(e, chunks))
            return false;
        Interlocked.Increment(ref _oversizePageRefusals);
        return true;
    }

    static void CheckValues(ParquetReader reader, List<(ExpectedChunk[] Chunks, long Rows)> rowGroups, int? keepMask, string where)
    {
        for (var g = 0; g < rowGroups.Count; g++)
        for (var col = 0; col < rowGroups[g].Chunks.Length; col++)
        {
            var chunk = rowGroups[g].Chunks[col];
            if (chunk.ValuesOnly && keepMask is not null)
                continue;
            var expected = new ExpectedStream(keepMask is { } mask
                ? chunk.DataPages.Where((_, ordinal) => ordinal >= 16 || (mask >> ordinal & 1) != 0)
                : chunk.DataPages);
            string? problem = null;
            try
            {
                foreach (var buffer in reader.RowGroups[g].Column<long>(col))
                    if ((problem ??= expected.Consume(buffer.Values)) is not null)
                        break;
                problem ??= expected.Finish();
            }
            catch (NotSupportedException e) when (keepMask is null && chunk.HasIndexPages && KnownIndexPageRefusal &&
                                                  e.Message.StartsWith("Page type 'IndexPage'", StringComparison.Ordinal))
            {
                // Finding HCK1-INDEXPAGE (fuzz/FINDINGS.md): the unpruned logical reader refuses INDEX_PAGE, which the
                // page scan, the pruned reader, the physical cursor and Arrow all skip.
                _indexPageRefusals++;
                continue;
            }
            catch (Exception e) when (IntendedRefusal(e, [chunk]))
            {
                continue;
            }
            catch (Exception e)
            {
                Fail($"values rg{g} c{col} threw {e.GetType().Name}: {e.Message} ({where})");
            }
            if (problem is not null)
                Fail($"values rg{g} c{col}: {problem} ({where})");
        }
    }

    static readonly bool KnownIndexPageRefusal = Environment.GetEnvironmentVariable("PLANK_HCK1_STRICT_INDEX_PAGES") != "1";
}

/// <summary>Row types matching HCK1's hand-built files (REQUIRED INT64 "a", optionally "b").</summary>
[Plank.Schema.ParquetSchema]
public sealed partial class HckRowA
{
    [Plank.Schema.ParquetColumn("a")]
    public long A { get; set; }
}

[Plank.Schema.ParquetSchema]
public sealed partial class HckRowAB
{
    [Plank.Schema.ParquetColumn("a")]
    public long A { get; set; }

    [Plank.Schema.ParquetColumn("b")]
    public long B { get; set; }
}
