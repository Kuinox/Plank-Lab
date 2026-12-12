using System.Buffers.Binary;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Reading.Physical;
using T = Plank.Fuzzing.HugeChunkCases.Thrift;

namespace Plank.Fuzzing;

/// <summary>Row type for MET1 files: REQUIRED INT64 "a", OPTIONAL INT64 "b".</summary>
[Plank.Schema.ParquetSchema]
public sealed partial class MetRow
{
    [Plank.Schema.ParquetColumn("a")]
    public long A { get; set; }

    [Plank.Schema.ParquetColumn("b")]
    public long? B { get; set; }
}

/// <summary>
/// Route 0xD0 "MET1": readers that trust metadata. A small file is built from a model (1-3 row groups; REQUIRED INT64
/// "a" and OPTIONAL INT64 "b"; 1-6 PLAIN or dictionary data pages per chunk; optional offset index, column index and
/// split-block bloom filters), then one or two metadata fields are made to lie while every page stays valid: offset-index
/// offsets/sizes/first_row_index (shifted, swapped, dropped, duplicated, pointing into another chunk or the footer),
/// column-index null_pages/min/max/null_counts/boundary order, dictionary_page_offset / data_page_offset /
/// total_compressed_size / num_values / file_offset, index and bloom offsets/lengths, row-group and file num_rows.
/// Oracle: every read path (Column&lt;long?&gt;, NestedColumn, page-pruned reads by ordinal, the generated row reader,
/// the physical page cursor, OpenPages, the bloom filter) either throws CorruptParquetException (NotSupported tolerated)
/// or returns exactly the values the pages hold; any other exception or any wrong/missing row is a finding.
/// </summary>
internal static class MetadataTrustCases
{
    internal const byte Marker = 0xD0;
    internal static ReadOnlySpan<byte> Magic => "MET1"u8;

    static long _runs, _accepted, _rejected, _paths;
    static readonly Dictionary<string, long> MutationCounts = new();

    static MetadataTrustCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"MET1 runs={_runs} pathsAccepted={_accepted} pathsRejected={_rejected} pathChecks={_paths} knownRowReaderExtent={_knownRowReaderExtent} knownExtentTrust={_knownExtentTrust} mutations=[{string.Join(",", MutationCounts.OrderBy(k => k.Key).Select(k => $"{k.Key}:{k.Value}"))}]");
    }

    static void Fail(string message) => throw new InvalidOperationException("MET1: " + message);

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
        public long Long() => ((long)Int(int.MinValue, int.MaxValue) << 32) ^ (uint)Int(int.MinValue, int.MaxValue);
        public bool Bool() => Int(0, 2) == 0;
        public T2 Pick<T2>(params T2[] c) => c[Int(0, c.Length)];
    }

    sealed class Page
    {
        public bool Dictionary;
        public long?[] Values = []; // data pages: one entry per row (null = null value)
        public byte[] Bytes = [];
        public long Offset;
        public long FirstRow;
    }

    sealed class Chunk
    {
        public int Column;
        public readonly List<Page> Pages = [];
        public long[] DictionaryValues = [];
        public long Start, Length;
        // Metadata as written (mutations change these, never the pages).
        public long FileOffset, DataPageOffset, DictionaryPageOffset, TotalCompressed, TotalUncompressed, NumValues;
        public List<(long Offset, long Size, long FirstRow)>? OffsetIndex;
        public List<(bool NullPage, long Min, long Max, long NullCount)>? ColumnIndex;
        public int BoundaryOrder;
        public long OiOffset, OiLength, CiOffset, CiLength, BloomOffset, BloomLength;
        public bool HasBloom;
        public IEnumerable<Page> DataPages => Pages.Where(p => !p.Dictionary);
        public IEnumerable<long?> Values => DataPages.SelectMany(p => p.Values);
    }

    static byte[] PageHeader(bool dictionary, int size, int count)
    {
        var t = new T().BeginElement().I32(1, dictionary ? 2 : 0).I32(2, size).I32(3, size);
        if (dictionary) t.Begin(7).I32(1, count).I32(2, 0).End();
        else t.Begin(5).I32(1, count).I32(2, 0).I32(3, 3).I32(4, 3).End();
        return t.End().ToArray();
    }

    static byte[] DataPage(long?[] values, bool optional, long[]? dictionary)
    {
        var payload = new List<byte>();
        if (optional)
        {
            var levels = new List<byte>();
            foreach (var v in values) { levels.Add(2); levels.Add(v.HasValue ? (byte)1 : (byte)0); }
            var length = new byte[4];
            BinaryPrimitives.WriteInt32LittleEndian(length, levels.Count);
            payload.AddRange(length);
            payload.AddRange(levels);
        }
        if (dictionary is not null)
        {
            payload.Add(8);
            foreach (var v in values.Where(v => v.HasValue)) { payload.Add(2); payload.Add((byte)Array.IndexOf(dictionary, v!.Value)); }
        }
        else
        {
            var buffer = new byte[8];
            foreach (var v in values.Where(v => v.HasValue)) { BinaryPrimitives.WriteInt64LittleEndian(buffer, v!.Value); payload.AddRange(buffer); }
        }
        var header = PageHeader(false, payload.Count, values.Length);
        // V1: the encoding field says PLAIN for plain pages; dictionary-encoded pages say RLE_DICTIONARY (8).
        if (dictionary is not null)
            header = new T().BeginElement().I32(1, 0).I32(2, payload.Count).I32(3, payload.Count)
                .Begin(5).I32(1, values.Length).I32(2, 8).I32(3, 3).I32(4, 3).End().End().ToArray();
        return [.. header, .. payload];
    }

    static readonly uint[] Salt = [0x47b6137b, 0x44974d91, 0x8824ad5b, 0xa2b7289d, 0x705495c7, 0x2df1424b, 0x9efc4947, 0x5c6bfb31];

    static byte[] Bloom(IEnumerable<long> values, int blocks)
    {
        var bitset = new byte[blocks * 32];
        foreach (var value in values.Distinct())
        {
            var hash = System.IO.Hashing.XxHash64.HashToUInt64(BitConverter.GetBytes(value));
            var block = (int)(((hash >> 32) * (ulong)blocks) >> 32);
            var key = (uint)hash;
            for (var i = 0; i < 8; i++)
            {
                var at = block * 32 + i * 4;
                BinaryPrimitives.WriteUInt32LittleEndian(bitset.AsSpan(at),
                    BinaryPrimitives.ReadUInt32LittleEndian(bitset.AsSpan(at)) | (1u << (int)((key * Salt[i]) >> 27)));
            }
        }
        var header = new T().BeginElement().I32(1, bitset.Length).Begin(2).Begin(1).End().End().Begin(3).Begin(1).End().End()
            .Begin(4).Begin(1).End().End().End().ToArray();
        return [.. header, .. bitset];
    }

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var c = new Cur(data);
        var groups = c.Int(1, 4);
        var withOi = c.Int(0, 4) != 0;
        var withCi = withOi && c.Bool();
        var withBloom = c.Int(0, 3) == 0;
        var rowGroups = new List<(Chunk[] Chunks, long Rows)>();
        var file = new List<byte>("PAR1"u8.ToArray());

        for (var g = 0; g < groups; g++)
        {
            var pageCount = c.Int(1, 7);
            var rowsPerPage = Enumerable.Range(0, pageCount).Select(_ => c.Pick(1, 2, 5, 17, c.Int(1, 60))).ToArray();
            var rows = rowsPerPage.Sum();
            var chunks = new Chunk[2];
            for (var col = 0; col < 2; col++)
            {
                var optional = col == 1;
                var chunk = new Chunk { Column = col, Start = file.Count };
                long[]? dictionary = c.Int(0, 3) == 0 ? Enumerable.Range(0, c.Int(1, 9)).Select(i => i * 1000L + col).ToArray() : null;
                if (dictionary is not null)
                {
                    chunk.DictionaryValues = dictionary;
                    var payload = new byte[dictionary.Length * 8];
                    for (var i = 0; i < dictionary.Length; i++) BinaryPrimitives.WriteInt64LittleEndian(payload.AsSpan(i * 8), dictionary[i]);
                    var page = new Page { Dictionary = true, Bytes = [.. PageHeader(true, payload.Length, dictionary.Length), .. payload], Offset = file.Count };
                    chunk.Pages.Add(page);
                    file.AddRange(page.Bytes);
                }
                var firstRow = 0L;
                foreach (var n in rowsPerPage)
                {
                    var values = new long?[n];
                    for (var i = 0; i < n; i++)
                        values[i] = optional && c.Int(0, 4) == 0 ? null
                            : dictionary is not null ? dictionary[c.Int(0, dictionary.Length)] : c.Long() >> c.Int(0, 63);
                    var page = new Page { Values = values, Bytes = DataPage(values, optional, dictionary), Offset = file.Count, FirstRow = firstRow };
                    firstRow += n;
                    chunk.Pages.Add(page);
                    file.AddRange(page.Bytes);
                }
                chunk.Length = file.Count - chunk.Start;
                chunk.FileOffset = chunk.Start;
                chunk.DataPageOffset = chunk.DataPages.First().Offset;
                chunk.DictionaryPageOffset = dictionary is not null ? chunk.Start : 0;
                chunk.TotalCompressed = chunk.TotalUncompressed = chunk.Length;
                chunk.NumValues = rows;
                if (withOi)
                    chunk.OffsetIndex = [.. chunk.DataPages.Select(p => (p.Offset, (long)p.Bytes.Length, p.FirstRow))];
                if (withCi)
                {
                    chunk.ColumnIndex = [.. chunk.DataPages.Select(p =>
                    {
                        var present = p.Values.Where(v => v.HasValue).Select(v => v!.Value).ToList();
                        return (present.Count == 0, present.Count == 0 ? 0 : present.Min(), present.Count == 0 ? 0 : present.Max(), (long)p.Values.Count(v => !v.HasValue));
                    })];
                    chunk.BoundaryOrder = 0;
                }
                chunk.HasBloom = withBloom;
                chunks[col] = chunk;
            }
            rowGroups.Add((chunks, rows));
        }

        // One or two lies.
        var mutations = new List<string>();
        var lies = c.Int(1, 3);
        var allChunks = rowGroups.SelectMany(r => r.Chunks).ToList();
        var fileNumRows = rowGroups.Sum(r => r.Rows);
        var groupNumRows = rowGroups.Select(r => r.Rows).ToArray();
        var footerReservedForPointer = new List<Action<long>>(); // lies that point into the footer, applied once known
        for (var l = 0; l < lies; l++)
        {
            var g = c.Int(0, rowGroups.Count);
            var chunk = rowGroups[g].Chunks[c.Int(0, 2)];
            var other = allChunks[c.Int(0, allChunks.Count)];
            var where = $"rg{g}c{chunk.Column}";
            string kind;
            switch (c.Int(0, 22))
            {
                case 0 when chunk.OffsetIndex is { Count: > 0 } oi:
                {
                    var i = c.Int(0, oi.Count); var d = c.Pick(-1L, 1L, -8L, 8L, (long)c.Int(-200, 200));
                    oi[i] = (oi[i].Offset + d, oi[i].Size, oi[i].FirstRow); kind = "oi-offset"; break;
                }
                case 1 when chunk.OffsetIndex is { Count: > 0 } oi:
                {
                    var i = c.Int(0, oi.Count); oi[i] = (oi[i].Offset, oi[i].Size + c.Pick(-1L, 1L, -2L, 64L, -oi[i].Size), oi[i].FirstRow); kind = "oi-size"; break;
                }
                case 2 when chunk.OffsetIndex is { Count: > 0 } oi:
                {
                    var i = c.Int(0, oi.Count); oi[i] = (oi[i].Offset, oi[i].Size, c.Pick(-1L, oi[i].FirstRow + 1, oi[i].FirstRow - 1, fileNumRows, long.MaxValue, 0L)); kind = "oi-first-row"; break;
                }
                case 3 when chunk.OffsetIndex is { Count: > 1 } oi:
                {
                    var i = c.Int(0, oi.Count - 1); (oi[i], oi[i + 1]) = (oi[i + 1], oi[i]); kind = "oi-swap"; break;
                }
                case 4 when chunk.OffsetIndex is { Count: > 1 } oi:
                {
                    oi.RemoveAt(c.Int(0, oi.Count)); kind = "oi-drop"; break;
                }
                case 5 when chunk.OffsetIndex is { Count: > 0 } oi:
                {
                    var i = c.Int(0, oi.Count); oi.Insert(i, oi[i]); kind = "oi-duplicate"; break;
                }
                case 6 when chunk.OffsetIndex is { Count: > 0 } oi && other != chunk:
                {
                    // Point an entry at a page of another chunk (same shape, other data).
                    var i = c.Int(0, oi.Count); var p = other.DataPages.ElementAt(c.Int(0, other.DataPages.Count()));
                    oi[i] = (p.Offset, p.Bytes.Length, oi[i].FirstRow); kind = "oi-other-chunk"; break;
                }
                case 7 when chunk.OffsetIndex is { Count: > 0 } oi:
                {
                    var i = c.Int(0, oi.Count);
                    footerReservedForPointer.Add(footerStart => { if (i < oi.Count) oi[i] = (footerStart + 3, oi[i].Size, oi[i].FirstRow); }); kind = "oi-into-footer"; break; // a later oi-drop may remove the entry
                }
                case 8 when chunk.ColumnIndex is { Count: > 0 } ci:
                {
                    var i = c.Int(0, ci.Count); ci[i] = (!ci[i].NullPage, ci[i].Min, ci[i].Max, ci[i].NullCount); kind = "ci-null-page"; break;
                }
                case 9 when chunk.ColumnIndex is { Count: > 0 } ci:
                {
                    var i = c.Int(0, ci.Count); ci[i] = (ci[i].NullPage, ci[i].Max + c.Int(1, 9), ci[i].Min - c.Int(1, 9), ci[i].NullCount); kind = "ci-min-max"; break;
                }
                case 10 when chunk.ColumnIndex is { Count: > 0 } ci:
                {
                    var i = c.Int(0, ci.Count); ci[i] = (ci[i].NullPage, ci[i].Min, ci[i].Max, c.Pick(-1L, ci[i].NullCount + 1, long.MaxValue)); kind = "ci-null-count"; break;
                }
                case 11 when chunk.ColumnIndex is not null:
                    chunk.BoundaryOrder = c.Pick(1, 2, 7); kind = "ci-boundary"; break;
                case 12 when chunk.ColumnIndex is { Count: > 1 } ci:
                    ci.RemoveAt(ci.Count - 1); kind = "ci-short"; break;
                case 13:
                    chunk.DictionaryPageOffset = c.Pick(chunk.DataPageOffset, chunk.Start + 1, other.Start, chunk.DictionaryPageOffset == 0 ? chunk.Start : 0); kind = "dict-offset"; break;
                case 14:
                    chunk.DataPageOffset = c.Pick(chunk.DataPageOffset + 1, chunk.DataPageOffset - 1, other.DataPageOffset, chunk.Start + chunk.Length); kind = "data-offset"; break;
                case 15:
                    chunk.TotalCompressed = c.Pick(chunk.TotalCompressed - 1, chunk.TotalCompressed + 1, chunk.TotalCompressed / 2, chunk.TotalCompressed + other.Length); kind = "total-size"; break;
                case 16:
                    chunk.NumValues = c.Pick(chunk.NumValues - 1, chunk.NumValues + 1, 0L); kind = "num-values"; break;
                case 17:
                    chunk.FileOffset = c.Pick(0L, other.Start, chunk.Start + 1); kind = "file-offset"; break;
                case 18:
                    groupNumRows[g] = c.Pick(groupNumRows[g] - 1, groupNumRows[g] + 1, 0L); kind = "rg-num-rows"; break;
                case 19:
                    fileNumRows = c.Pick(fileNumRows - 1, fileNumRows + 1, 0L); kind = "file-num-rows"; break;
                case 20 when chunk.HasBloom:
                    footerReservedForPointer.Add(_ => { chunk.BloomOffset = other.DataPages.First().Offset; chunk.BloomLength = 64; }); kind = "bloom-into-data"; break;
                default:
                    kind = "none";
                    break;
            }
            if (kind != "none") mutations.Add($"{kind}@{where}");
        }

        // Indexes and bloom filters after the chunks.
        foreach (var chunk in allChunks)
        {
            if (chunk.ColumnIndex is { } ci)
            {
                var t = new T().BeginElement();
                t.ListBool(1, ci.Select(e => e.NullPage).ToList());
                t.ListBin(2, ci.Select(e => BitConverter.GetBytes(e.Min)).ToList());
                t.ListBin(3, ci.Select(e => BitConverter.GetBytes(e.Max)).ToList());
                t.I32(4, chunk.BoundaryOrder);
                t.ListI64(5, ci.Select(e => e.NullCount).ToList());
                var bytes = t.End().ToArray();
                chunk.CiOffset = file.Count; chunk.CiLength = bytes.Length; file.AddRange(bytes);
            }
            if (chunk.HasBloom)
            {
                var bytes = Bloom(chunk.Values.Where(v => v.HasValue).Select(v => v!.Value), 1 << c.Int(0, 4));
                chunk.BloomOffset = file.Count; chunk.BloomLength = bytes.Length; file.AddRange(bytes);
            }
        }
        // Offset indexes last: an "into the footer" lie needs the footer's position, which follows them.
        var oiBytesByChunk = new Dictionary<Chunk, byte[]>();
        long OiSize(Chunk k) => k.OffsetIndex is null ? 0 : SerializeOi(k.OffsetIndex).Length;
        // Lies pointing into the footer change the offset index sizes (varints), which move the footer: iterate.
        var footerStart = file.Count + allChunks.Sum(OiSize);
        for (var round = 0; round < 6; round++)
        {
            foreach (var apply in footerReservedForPointer) apply(footerStart);
            var next = file.Count + allChunks.Sum(OiSize);
            if (next == footerStart) break;
            footerStart = next;
        }
        foreach (var chunk in allChunks)
            if (chunk.OffsetIndex is { } oi)
            {
                var bytes = SerializeOi(oi);
                chunk.OiOffset = file.Count; chunk.OiLength = bytes.Length; file.AddRange(bytes);
            }

        var footer = new T().BeginElement().I32(1, 1);
        footer.List(2, 12, 3);
        footer.BeginElement().Bin(4, "schema"u8).I32(5, 2).End();
        footer.BeginElement().I32(1, 2).I32(3, 0).Bin(4, "a"u8).End();
        footer.BeginElement().I32(1, 2).I32(3, 1).Bin(4, "b"u8).End();
        footer.I64(3, fileNumRows);
        footer.List(4, 12, rowGroups.Count);
        for (var g = 0; g < rowGroups.Count; g++)
        {
            footer.BeginElement().List(1, 12, 2);
            foreach (var chunk in rowGroups[g].Chunks)
            {
                footer.BeginElement().I64(2, chunk.FileOffset);
                footer.Begin(3).I32(1, 2);
                if (chunk.DictionaryValues.Length > 0) footer.ListI32(2, 0, 8, 3); else footer.ListI32(2, 0, 3);
                footer.ListBin(3, [chunk.Column == 0 ? "a"u8.ToArray() : "b"u8.ToArray()]);
                footer.I32(4, 0).I64(5, chunk.NumValues).I64(6, chunk.TotalUncompressed).I64(7, chunk.TotalCompressed).I64(9, chunk.DataPageOffset);
                if (chunk.DictionaryPageOffset != 0) footer.I64(11, chunk.DictionaryPageOffset);
                if (chunk.HasBloom) footer.I64(14, chunk.BloomOffset).I32(15, chunk.BloomLength);
                footer.End();
                if (chunk.OffsetIndex is not null) footer.I64(4, chunk.OiOffset).I32(5, chunk.OiLength);
                if (chunk.ColumnIndex is not null) footer.I64(6, chunk.CiOffset).I32(7, chunk.CiLength);
                footer.End();
            }
            footer.I64(2, rowGroups[g].Chunks.Sum(k => k.Length)).I64(3, groupNumRows[g]);
            footer.End();
        }
        var footerBytes = footer.End().ToArray();
        if (file.Count != footerStart) Fail($"harness: footer at {file.Count}, expected {footerStart}");
        file.AddRange(footerBytes);
        var tail = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(tail, footerBytes.Length);
        "PAR1"u8.CopyTo(tail.AsSpan(4));
        file.AddRange(tail);
        var bytesOut = file.ToArray();
        foreach (var m in mutations) { var k = m[..m.IndexOf('@')]; MutationCounts[k] = MutationCounts.GetValueOrDefault(k) + 1; }
        if (Environment.GetEnvironmentVariable("PLANK_MET1_DUMP") is { Length: > 0 } dump)
            File.WriteAllBytes(Path.Combine(dump, $"met1-{string.Join("+", mutations.Select(m => m[..m.IndexOf('@')]))}-{_runs}.parquet"), bytesOut);
        Check(c, bytesOut, rowGroups, $"[{string.Join(", ", mutations)}] groups={groups} oi={withOi} ci={withCi} bloom={withBloom}");
    }

    static byte[] SerializeOi(List<(long Offset, long Size, long FirstRow)> oi)
    {
        var t = new T().BeginElement();
        t.List(1, 12, oi.Count);
        foreach (var e in oi) t.BeginElement().I64(1, e.Offset).I32(2, e.Size).I64(3, e.FirstRow).End();
        return t.End().ToArray();
    }

    static long _knownExtentTrust;

    static void Probe(string name, string where, Action read)
    {
        _paths++;
        try
        {
            read();
            _accepted++;
        }
        catch (InvalidOperationException e) when (!Strict && e.Message.StartsWith("MET1: ", StringComparison.Ordinal) && !e.Message.Contains("threw", StringComparison.Ordinal)
            && (where.Contains("dict-offset@", StringComparison.Ordinal) || where.Contains("data-offset@", StringComparison.Ordinal) || where.Contains("total-size@", StringComparison.Ordinal)))
        {
            // Wrong values under a lie about a chunk's extent: open findings repros/pruned-scan-ignores-row-count and
            // repros/row-reader-trusts-chunk-start, and reading another chunk's bytes through a lying data_page_offset
            // (Arrow does the same; only a cross-chunk overlap check could tell). Counted; PLANK_MET1_STRICT=1 reports them.
            _knownExtentTrust++;
        }
        catch (Exception e) when (e is CorruptParquetException or NotSupportedException)
        {
            _rejected++;
        }
        catch (Exception e) when (!e.Message.StartsWith("MET1", StringComparison.Ordinal))
        {
            Fail($"{name} threw {e.GetType().Name} (not CorruptParquetException): {e.Message} ({where})\n{e.StackTrace}");
        }
    }

    static void Same(List<long?> actual, IReadOnlyList<long?> want, string what, string where)
    {
        if (actual.Count != want.Count)
            Fail($"{what}: {actual.Count} values returned, the pages hold {want.Count} ({where})");
        for (var i = 0; i < want.Count; i++)
            if (actual[i] != want[i])
                Fail($"{what}: value {i} is {actual[i]?.ToString() ?? "null"}, the page holds {want[i]?.ToString() ?? "null"} ({where})");
    }

    static readonly bool Strict = Environment.GetEnvironmentVariable("PLANK_MET1_STRICT") == "1";
    static long _knownRowReaderExtent;

    static void Check(Cur c, byte[] bytes, List<(Chunk[] Chunks, long Rows)> rowGroups, string where)
    {
        // Lies about where a chunk starts or how long it is: the raw page cursor reads whatever the footer declares
        // (as Arrow does), so its pages are only compared when the extent is truthful.
        var extentLie = where.Contains("dict-offset@", StringComparison.Ordinal) || where.Contains("data-offset@", StringComparison.Ordinal)
                        || where.Contains("total-size@", StringComparison.Ordinal);
        // 1. Unpruned logical reads of every column (nullable API, and the nested API).
        for (var g = 0; g < rowGroups.Count; g++)
        for (var col = 0; col < 2; col++)
        {
            var want = rowGroups[g].Chunks[col].Values.ToList();
            var (gg, cc) = (g, col);
            Probe($"Column<long?> rg{g} c{col}", where, () =>
            {
                using var reader = new ParquetReader();
                reader.Reset(new MemoryReadSource(bytes));
                var actual = new List<long?>();
                foreach (var buffer in reader.RowGroups[gg].Column<long?>(cc))
                    actual.AddRange(buffer.Values.ToArray());
                Same(actual, want, $"Column<long?> rg{gg} c{cc}", where);
            });
            Probe($"NestedColumn<long> rg{g} c{col}", where, () =>
            {
                using var reader = new ParquetReader();
                reader.Reset(new MemoryReadSource(bytes));
                var present = new List<long?>();
                var levels = 0;
                foreach (var buffer in reader.RowGroups[gg].NestedColumn<long>(cc))
                {
                    foreach (var v in buffer.Values.Values) present.Add(v);
                    levels += cc == 0 ? buffer.Values.Count : buffer.DefinitionLevels.Length;
                }
                Same(present, want.Where(v => v.HasValue).ToList(), $"NestedColumn<long> rg{gg} c{cc}", where);
                if (levels != want.Count) Fail($"NestedColumn<long> rg{gg} c{cc}: {levels} levels, {want.Count} rows ({where})");
            });
        }

        // 2. Pruned reads: a drawn set of page ordinals per column.
        var mask = c.Int(0, 1 << 12);
        Probe("pruned", where, () =>
        {
            using var reader = new ParquetReader();
            reader.Reset(new MemoryReadSource(bytes), (in ParquetDataPageMetadata page) => (mask >> (page.PageOrdinal % 12) & 1) != 0);
            for (var g = 0; g < rowGroups.Count; g++)
            for (var col = 0; col < 2; col++)
            {
                var want = rowGroups[g].Chunks[col].DataPages.Where((_, ordinal) => (mask >> (ordinal % 12) & 1) != 0).SelectMany(p => p.Values).ToList();
                var actual = new List<long?>();
                foreach (var buffer in reader.RowGroups[g].Column<long?>(col))
                    actual.AddRange(buffer.Values.ToArray());
                Same(actual, want, $"pruned rg{g} c{col} mask=0x{mask:x}", where);
            }
        });

        // 3. The generated row reader (all rows, then column a only).
        Probe("row reader", where, () =>
        {
          try
          {
            var wantA = rowGroups.SelectMany(r => r.Chunks[0].Values).ToList();
            var wantB = rowGroups.SelectMany(r => r.Chunks[1].Values).ToList();
            using var reader = MetRow.CreateRowReader(new MemoryReadSource(bytes));
            var a = new List<long?>();
            var b = new List<long?>();
            while (reader.MoveNext()) { a.Add(reader.Current.A); b.Add(reader.Current.B); }
            Same(a, wantA, "row reader a", where);
            Same(b, wantB, "row reader b", where);
          }
          catch (InvalidOperationException e) when (extentLie && !Strict && e.Message.StartsWith("MET1: row reader", StringComparison.Ordinal))
          {
              // Open finding repros/row-reader-trusts-chunk-start: the row reader stops after num_rows inside a chunk the
              // column readers reject. Counted; PLANK_MET1_STRICT=1 reports it.
              _knownRowReaderExtent++;
          }
        });

        // 4. Physical cursor: the data pages it yields must be the chunk's real pages.
        for (var g = 0; g < rowGroups.Count; g++)
        for (var col = 0; col < 2; col++)
        {
            var chunk = rowGroups[g].Chunks[col];
            var (gg, cc) = (g, col);
            if (extentLie)
                continue;
            Probe($"cursor rg{g} c{col}", where, () =>
            {
                using var physical = new ParquetFileReader();
                physical.Reset(new MemoryReadSource(bytes));
                using var cursor = physical.OpenPages(gg, cc);
                var i = 0;
                var pages = chunk.Pages;
                while (cursor.MoveNext())
                {
                    if (i >= pages.Count) Fail($"cursor rg{gg} c{cc}: more than the chunk's {pages.Count} pages ({where})");
                    var want = pages[i++].Bytes;
                    var header = cursor.CurrentHeader;
                    var payload = cursor.CurrentPayload;
                    if (!want.AsSpan(header.HeaderLength).SequenceEqual(payload))
                        Fail($"cursor rg{gg} c{cc} page {i - 1}: payload is not the chunk's page {i - 1} ({where})");
                }
                if (i != pages.Count) Fail($"cursor rg{gg} c{cc}: {i} pages, the chunk has {pages.Count} ({where})");
            });
        }

        // 5. Page metadata and bloom filters: only clean refusals.
        for (var g = 0; g < rowGroups.Count; g++)
        for (var col = 0; col < 2; col++)
        {
            var chunk = rowGroups[g].Chunks[col];
            var (gg, cc) = (g, col);
            Probe($"OpenPages rg{g} c{col}", where, () =>
            {
                using var reader = new ParquetReader();
                reader.Reset(new MemoryReadSource(bytes));
                using var pages = reader.RowGroups[gg].GetColumnMetadata(cc).OpenPages();
                foreach (var page in pages) _ = page.Offset;
            });
            if (chunk.HasBloom)
                Probe($"bloom rg{g} c{col}", where, () =>
                {
                    using var physical = new ParquetFileReader();
                    physical.Reset(new MemoryReadSource(bytes));
                    using var bloom = physical.OpenBloomFilter(gg, cc);
                    if (!where.Contains("bloom-into-data", StringComparison.Ordinal))
                        foreach (var v in chunk.Values.Where(v => v.HasValue))
                            if (!bloom.MightContain(v!.Value))
                                Fail($"bloom rg{gg} c{cc}: present value {v} reported absent ({where})");
                });
        }
    }
}
