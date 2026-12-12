using System.Buffers.Binary;
using Plank.Reading;
using Plank.Schema;
using T = Plank.Fuzzing.HugeChunkCases.Thrift;

namespace Plank.Fuzzing;

/// <summary>
/// BSA1 "spec pages" (#301): ALP pages that Plank's own writer never produces, encoded here from the specification:
/// every vector size 2^3..2^15, every bit width 0..64 (0..32 for FLOAT, including widths wider than the deltas need),
/// arbitrary frame of reference (wrapping), exponent/factor pairs, 0..n exceptions, value counts around vector
/// boundaries, 1-3 pages, REQUIRED or OPTIONAL. The file is valid, so Plank must read exactly what
/// <see cref="ReferenceAlp"/> decodes, through Column&lt;T&gt;, Column&lt;T?&gt; and NestedColumn&lt;T&gt;.
/// </summary>
internal static class AlpSpecPages
{
    internal static long Files, Values, Mutants, MutantRejects, MutantAccepts;

    static void Fail(string message) => throw new InvalidOperationException("BSA1: ALP spec pages: " + message);

    sealed class Bits
    {
        readonly List<byte> _b = [];
        long _bit;
        public void Write(ulong value, int width)
        {
            for (var i = 0; i < width; i++, _bit++)
            {
                if ((_bit & 7) == 0) _b.Add(0);
                if ((value >> i & 1) != 0) _b[^1] |= (byte)(1 << (int)(_bit & 7));
            }
        }
        public byte[] ToArray() => [.. _b];
    }

    static byte[] EncodePage(Func<int, int, int> next, Func<long> nextLong, bool isDouble, int count, int logVector, out string what)
    {
        var vectorSize = 1 << logVector;
        var vectors = (count + vectorSize - 1) / vectorSize;
        var bodies = new List<byte[]>();
        var widths = new List<int>();
        for (var v = 0; v < vectors; v++)
        {
            var n = Math.Min(vectorSize, count - v * vectorSize);
            var maxE = isDouble ? 18 : 10;
            var e = next(0, maxE + 1);
            var f = next(0, e + 1);
            var maxWidth = isDouble ? 64 : 32;
            int[] widthPicks = [0, 1, 7, 8, 9, 31, 32, maxWidth - 1, maxWidth, next(0, maxWidth + 1)];
            var width = Math.Min(maxWidth, widthPicks[next(0, widthPicks.Length)]);
            widths.Add(width);
            var exceptions = n == 0 ? 0 : new[] { 0, 0, 1, n, next(0, n + 1) }[next(0, 5)];
            var body = new List<byte> { (byte)e, (byte)f, (byte)exceptions, (byte)(exceptions >> 8) };
            var reference = isDouble ? nextLong() : next(int.MinValue, int.MaxValue);
            var buffer = new byte[8];
            BinaryPrimitives.WriteInt64LittleEndian(buffer, reference);
            body.AddRange(buffer.AsSpan(0, isDouble ? 8 : 4).ToArray());
            body.Add((byte)width);
            var bits = new Bits();
            for (var i = 0; i < n; i++)
            {
                var delta = width == 0 ? 0UL : (ulong)nextLong() & (width == 64 ? ulong.MaxValue : (1UL << width) - 1);
                if (next(0, 4) == 0 && width > 0) delta = width == 64 ? ulong.MaxValue : (1UL << width) - 1; // all ones
                bits.Write(delta, width);
            }
            body.AddRange(bits.ToArray());
            var positions = Enumerable.Range(0, n).OrderBy(_ => next(0, int.MaxValue)).Take(exceptions).Order().ToArray();
            foreach (var p in positions) { body.Add((byte)p); body.Add((byte)(p >> 8)); }
            foreach (var _ in positions)
            {
                var raw = nextLong();
                BinaryPrimitives.WriteInt64LittleEndian(buffer, raw);
                body.AddRange(buffer.AsSpan(0, isDouble ? 8 : 4).ToArray());
            }
            bodies.Add([.. body]);
        }
        var page = new List<byte> { 0, 0, (byte)logVector };
        var header = new byte[4];
        BinaryPrimitives.WriteInt32LittleEndian(header, count);
        page.AddRange(header);
        uint offset = (uint)(vectors * 4);
        foreach (var body in bodies)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(header, offset);
            page.AddRange(header);
            offset += (uint)body.Length;
        }
        foreach (var body in bodies) page.AddRange(body);
        what = $"log2v={logVector} n={count} widths=[{string.Join(",", widths.Distinct())}]";
        return [.. page];
    }

    static byte[] Mutate(byte[] page, Func<int, int, int> next, Func<long> nextLong, bool isDouble, out string what)
    {
        var bytes = page.ToList();
        var vectors = page.Length >= 7 ? Math.Max(0, (BinaryPrimitives.ReadInt32LittleEndian(page.AsSpan(3)) + (1 << Math.Clamp((int)page[2], 3, 15)) - 1) >> Math.Clamp((int)page[2], 3, 15)) : 0;
        int VectorStart(int v) => v < vectors && 7 + v * 4 + 4 <= page.Length ? 7 + (int)BinaryPrimitives.ReadUInt32LittleEndian(page.AsSpan(7 + v * 4)) : page.Length;
        var v = vectors == 0 ? 0 : next(0, vectors);
        var start = VectorStart(v);
        void Set(int at, byte value) { if (at < bytes.Count) bytes[at] = value; }
        void SetU16(int at, int value) { Set(at, (byte)value); Set(at + 1, (byte)(value >> 8)); }
        void SetU32(int at, uint value) { for (var i = 0; i < 4; i++) Set(at + i, (byte)(value >> (8 * i))); }
        switch (next(0, 12))
        {
            case 0: what = "truncate"; var cut = Math.Min(bytes.Count, next(1, 9)); bytes.RemoveRange(bytes.Count - cut, cut); break;
            case 1: what = "append bytes"; for (var i = next(1, 9); i > 0; i--) bytes.Add((byte)next(0, 256)); break;
            case 2: what = "num_elements +-"; SetU32(3, (uint)(BinaryPrimitives.ReadInt32LittleEndian(page.AsSpan(3)) + new[] { -1, 1, int.MaxValue, int.MinValue }[next(0, 4)])); break;
            case 3: what = "log2 vector size"; Set(2, (byte)new[] { 2, 16, 255, 3, 15 }[next(0, 5)]); break;
            case 4: what = "mode bytes"; Set(next(0, 2), (byte)next(1, 256)); break;
            case 5: what = "exponent/factor"; Set(start, (byte)new[] { 19, 11, 255, 0 }[next(0, 4)]); Set(start + 1, (byte)new[] { 19, 0, 255, 18 }[next(0, 4)]); break;
            case 6: what = "exception count"; SetU16(start + 2, new[] { 0xFFFF, 0x8000, 1, 0 }[next(0, 4)]); break;
            case 7: what = "bit width"; Set(start + (isDouble ? 12 : 8), (byte)new[] { 65, 33, 255, 64, 0 }[next(0, 5)]); break;
            case 8: what = "vector offset"; if (vectors > 0) SetU32(7 + v * 4, (uint)new long[] { 0, 1, uint.MaxValue, VectorStart(v) - 7 + 1, VectorStart(v) - 7 - 1 }[next(0, 5)]); break;
            case 9: what = "exception position"; var hs = isDouble ? 13 : 9; var w = start + hs < page.Length ? page[start + (isDouble ? 12 : 8)] : 0;
                var nx = start + 3 < page.Length ? BinaryPrimitives.ReadUInt16LittleEndian(page.AsSpan(start + 2)) : 0;
                var vs = 1 << Math.Clamp((int)page[2], 3, 15);
                var at = start + hs + (int)(((long)vs * w + 7) / 8);
                if (nx > 0) SetU16(at, new[] { 0xFFFF, vs, vs - 1, 0 }[next(0, 4)]); break;
            case 10: what = "frame of reference"; for (var i = 0; i < (isDouble ? 8 : 4); i++) Set(start + 4 + i, (byte)(nextLong() >> (8 * i))); break;
            default: what = "random byte"; if (bytes.Count > 0) Set(next(0, bytes.Count), (byte)next(0, 256)); break;
        }
        return [.. bytes];
    }

    internal static void Execute(Func<int, int, int> next, Func<long> nextLong)
    {
        Files++;
        var isDouble = next(0, 2) == 0;
        var optional = next(0, 3) == 0;
        var pageCount = next(1, 4);
        var physicalType = isDouble ? 5 : 4;
        var mutate = next(0, 2) == 0;
        var mutatedPage = next(0, 3);
        bool specRejects = false, tolerated = false;
        if (mutate) Mutants++;
        var pages = new List<(byte[] Bytes, int Rows)>();
        var expected = new List<ulong?>();
        var where = $"{(isDouble ? "DOUBLE" : "FLOAT")} {(optional ? "OPTIONAL" : "REQUIRED")}";
        for (var p = 0; p < pageCount; p++)
        {
            var logVector = next(3, 16);
            var vectorSize = 1 << logVector;
            int[] countPicks = [0, 1, vectorSize - 1, vectorSize, vectorSize + 1, 2 * vectorSize + 3, next(0, 3000)];
            var count = Math.Min(countPicks[next(0, countPicks.Length)], 70000);
            var alp = EncodePage(next, nextLong, isDouble, count, logVector, out var what);
            where += $" | page {p}: {what}";
            ulong[] values;
            try { values = ReferenceAlp.Decode(alp, isDouble); }
            catch (ReferenceAlp.AlpSpecException e) { Fail($"harness encoder produced an invalid page: {e.Message}"); return; }
            if (mutate && p == mutatedPage)
            {
                alp = Mutate(alp, next, nextLong, isDouble, out var mutation);
                where += $" MUTATED {mutation}";
                try
                {
                    values = ReferenceAlp.Decode(alp, isDouble);
                    if (values.Length != count)
                        specRejects = true; // num_elements no longer matches the page's present values
                }
                catch (ReferenceAlp.WriterRuleException)
                {
                    try { values = ReferenceAlp.Decode(alp, isDouble, lenient: true); tolerated = true; }
                    catch (ReferenceAlp.AlpSpecException) { specRejects = true; values = new ulong[count]; }
                }
                catch (ReferenceAlp.AlpSpecException) { specRejects = true; values = new ulong[count]; }
                if (values.Length != count) values = new ulong[count];
            }
            var rows = count;
            var definitions = new List<byte>();
            if (optional)
            {
                var nulls = next(0, 3) == 0 ? 0 : next(0, 50);
                rows = count + nulls;
                var present = Enumerable.Range(0, rows).Select(i => i < count).OrderBy(_ => next(0, int.MaxValue)).ToArray();
                var k = 0;
                foreach (var isPresent in present)
                {
                    definitions.Add(2); // RLE run of 1
                    definitions.Add(isPresent ? (byte)1 : (byte)0);
                    expected.Add(isPresent ? values[k++] : null);
                }
            }
            else
                expected.AddRange(values.Select(v => (ulong?)v));
            var payload = new List<byte>();
            if (optional)
            {
                var length = new byte[4];
                BinaryPrimitives.WriteInt32LittleEndian(length, definitions.Count);
                payload.AddRange(length);
                payload.AddRange(definitions);
            }
            payload.AddRange(alp);
            var h = new T().BeginElement().I32(1, 0).I32(2, payload.Count).I32(3, payload.Count)
                .Begin(5).I32(1, rows).I32(2, 10).I32(3, 3).I32(4, 3).End().End().ToArray();
            pages.Add(([.. h, .. payload], rows));
        }

        // File: PAR1, pages, footer.
        var file = new List<byte>("PAR1"u8.ToArray());
        var chunkStart = file.Count;
        foreach (var (bytes, _) in pages) file.AddRange(bytes);
        var chunkLength = file.Count - chunkStart;
        var rowsTotal = pages.Sum(p => p.Rows);
        var footer = new T().BeginElement().I32(1, 1);
        footer.List(2, 12, 2);
        footer.BeginElement().Bin(4, "schema"u8).I32(5, 1).End();
        footer.BeginElement().I32(1, physicalType).I32(3, optional ? 1 : 0).Bin(4, "v"u8).End();
        footer.I64(3, rowsTotal);
        footer.List(4, 12, 1);
        footer.BeginElement();
        footer.List(1, 12, 1);
        footer.BeginElement().I64(2, chunkStart);
        footer.Begin(3).I32(1, physicalType).ListI32(2, 10, 3).ListBin(3, ["v"u8.ToArray()])
            .I32(4, 0).I64(5, rowsTotal).I64(6, chunkLength).I64(7, chunkLength).I64(9, chunkStart).End();
        footer.End();
        footer.I64(2, chunkLength).I64(3, rowsTotal);
        footer.End();
        var footerBytes = footer.End().ToArray();
        file.AddRange(footerBytes);
        var tail = new byte[8];
        BinaryPrimitives.WriteInt32LittleEndian(tail, footerBytes.Length);
        "PAR1"u8.CopyTo(tail.AsSpan(4));
        file.AddRange(tail);
        var data = file.ToArray();

        var schema = new ParquetSchema([optional
            ? ColumnDefinition.OptionalLeaf("v", isDouble ? ParquetPhysicalType.Double : ParquetPhysicalType.Float)
            : ColumnDefinition.RequiredLeaf("v", isDouble ? ParquetPhysicalType.Double : ParquetPhysicalType.Float)]);
        Exception? plankError = null;
        try
        {
            if (isDouble) Check<double>(schema, data, expected, optional, v => (ulong)BitConverter.DoubleToInt64Bits(v), where);
            else Check<float>(schema, data, expected, optional, v => (uint)BitConverter.SingleToInt32Bits(v), where);
        }
        catch (Exception e) when (!e.Message.StartsWith("BSA1", StringComparison.Ordinal)) { plankError = e; }
        catch (Exception e) when (specRejects || tolerated) { plankError = e; } // value mismatches on a rejected page
        if (specRejects)
        {
            MutantRejects++;
            if (plankError is null)
                Fail($"Plank accepted an ALP page the specification decoder rejects ({where})");
            if (plankError is not (CorruptParquetException or NotSupportedException))
                Fail($"Plank rejected a corrupt ALP page with {plankError.GetType().Name} instead of CorruptParquetException: {plankError.Message} ({where})");
        }
        else if (tolerated)
        {
            // Plank may reject it (CorruptParquetException) or read it; if it reads it, the values must be the spec's.
            if (plankError is not (null or CorruptParquetException or NotSupportedException))
                Fail($"Plank rejected an ALP page breaking a writer rule with {plankError.GetType().Name}: {plankError.Message} ({where})");
        }
        else
        {
            if (mutate) MutantAccepts++;
            if (plankError is not null)
                Fail($"Plank rejected a valid ALP file: {plankError.GetType().Name}: {plankError.Message} ({where})");
        }
        Values += expected.Count;
    }

    static void Check<TV>(ParquetSchema schema, byte[] data, List<ulong?> expected, bool optional, Func<TV, ulong> bits, string where)
        where TV : struct
    {
        using var reader = schema.CreateReader(new MemoryReadSource(data));
        var group = reader.RowGroups[0];
        var nullable = new List<ulong?>();
        foreach (var buffer in group.Column<TV?>(0))
            foreach (var v in buffer.Values) nullable.Add(v is { } x ? bits(x) : null);
        Compare(nullable, expected, "Column<T?>", where);
        if (!optional)
        {
            var flat = new List<ulong?>();
            foreach (var buffer in group.Column<TV>(0))
                foreach (var v in buffer.Values) flat.Add(bits(v));
            Compare(flat, expected, "Column<T>", where);
        }
        var nested = new List<ulong?>();
        foreach (var buffer in group.NestedColumn<TV>(0))
            foreach (var v in buffer.Values.Values) nested.Add(bits(v));
        Compare(nested, expected.Where(v => v.HasValue).ToList(), "NestedColumn<T>", where);
    }

    static void Compare(List<ulong?> actual, List<ulong?> want, string path, string where)
    {
        if (actual.Count != want.Count)
            Fail($"{path}: {actual.Count} values, spec decoder {want.Count} ({where})");
        for (var i = 0; i < want.Count; i++)
            if (actual[i] != want[i])
                Fail($"{path}: value {i} is 0x{actual[i]:X}, spec decoder 0x{want[i]:X} ({where})");
    }
}
