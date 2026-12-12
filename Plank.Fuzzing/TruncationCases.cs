using System.Text;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Schema;
using Plank.Writing;
using PlankSchema = Plank.Schema.ParquetSchema;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xD1 "TRN1": #291 truncated binary min/max. Values are drawn around the 4096-byte bound limit (lengths
/// 4090-4200, long 0xFF runs so the max increment must carry, 0xFF exactly at the cut, values equal up to the limit and
/// differing after it, multi-byte UTF-8 straddling the cut, empty values, nulls, short values) for BYTE_ARRAY, STRING and
/// long FIXED_LEN_BYTE_ARRAY, PLAIN or dictionary, V1/V2, small pages, page index on. Oracles: (1) the full-value
/// oracle (chunk statistics and every column-index entry vs the values: inexact min must be &lt;= every value, inexact max
/// &gt;= every value, exact ones equal, bytewise unsigned); (2) page pruning with equality and range predicates evaluated
/// on the page bounds must keep every page that holds a matching value: the pruned read must return every matching row
/// the unpruned read returns; (3) counts truncated STRING bounds that are not valid UTF-8 (PLANK_TRN1_DUMP=&lt;dir&gt; keeps
/// such files for other readers).
/// </summary>
internal static class TruncationCases
{
    internal const byte Marker = 0xD1;
    internal static ReadOnlySpan<byte> Magic => "TRN1"u8;

    static long _runs, _values, _probes, _prunedPages, _truncatedBounds, _invalidUtf8Bounds, _knownFlbaTruncation;
    static readonly bool Strict = Environment.GetEnvironmentVariable("PLANK_TRN1_STRICT") == "1";

    static TruncationCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"TRN1 runs={_runs} values={_values} probes={_probes} prunedPages={_prunedPages} truncatedBounds={_truncatedBounds} invalidUtf8StringBounds={_invalidUtf8Bounds} knownFlbaTruncation={_knownFlbaTruncation}");
    }

    static void Fail(string message) => throw new InvalidOperationException("TRN1: " + message);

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
        public bool Bool() => Int(0, 2) == 0;
        public T Pick<T>(params T[] c) => c[Int(0, c.Length)];
    }

    const int Limit = 4096;

    static byte[] Draw(Cur c, int kind, int fixedLength, byte[]? sibling)
    {
        if (fixedLength > 0)
        {
            var f = new byte[fixedLength];
            var fill = c.Pick((byte)0xFF, (byte)0x00, (byte)0x7F, (byte)0x80);
            Array.Fill(f, fill);
            for (var k = c.Int(0, 4); k > 0; k--) f[Math.Min(fixedLength - 1, c.Pick(Limit - 1, Limit, Limit + 1, c.Int(0, fixedLength)))] = (byte)c.Int(0, 256);
            return f;
        }
        switch (kind)
        {
            case 0: return [];
            case 1:
            {
                // Long 0xFF runs, possibly all the way to the cut (no byte to increment).
                var v = new byte[c.Pick(Limit - 1, Limit, Limit + 1, Limit + 7, c.Int(Limit - 8, Limit + 200))];
                Array.Fill(v, (byte)0xFF);
                if (c.Bool()) v[c.Int(0, v.Length)] = (byte)c.Int(0, 255);
                return v;
            }
            case 2 when sibling is { Length: > Limit }:
            {
                // Equal to a sibling up to the cut, different after it.
                var v = (byte[])sibling.Clone();
                var at = c.Int(Limit, v.Length);
                v[at] = (byte)(v[at] + c.Pick(1, 255));
                if (c.Bool()) Array.Resize(ref v, c.Int(Limit, v.Length + 50));
                return v;
            }
            case 3:
            {
                // Multi-byte UTF-8 straddling the cut.
                var unit = c.Pick("é", "€", "😀", "a€", "ß😀");
                var sb = new StringBuilder();
                while (Encoding.UTF8.GetByteCount(sb.ToString()) < Limit + c.Int(-3, 12)) sb.Append(unit);
                return Encoding.UTF8.GetBytes(sb.ToString());
            }
            case 4:
            {
                // 0xFF exactly at or around the cut.
                var v = new byte[c.Int(Limit + 1, Limit + 64)];
                for (var i = 0; i < v.Length; i++) v[i] = (byte)c.Int(0x20, 0x7F);
                v[c.Pick(Limit - 1, Limit - 2, Limit)] = 0xFF;
                if (c.Bool()) for (var i = Limit - c.Int(1, 40); i < Limit; i++) v[i] = 0xFF;
                return v;
            }
            default:
            {
                var v = new byte[c.Pick(0, 1, 5, 100, c.Int(0, 5000))];
                for (var i = 0; i < v.Length; i++) v[i] = (byte)c.Int(0, 256);
                return v;
            }
        }
    }

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var c = new Cur(data);
        var type = c.Int(0, 3); // 0 BYTE_ARRAY, 1 STRING, 2 FIXED_LEN_BYTE_ARRAY
        var fixedLength = type == 2 ? c.Pick(Limit, Limit + 1, Limit + 100, 5000) : 0;
        var optional = type != 2 && c.Bool();
        var encoding = c.Pick(EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaLengthByteArray);
        if (type == 2 && encoding == EncodingKind.DeltaLengthByteArray) encoding = EncodingKind.Plain;
        var options = new ParquetWriterOptions
        {
            TargetDataPageSizeBytes = c.Pick(1024u, 8192u, 32768u, 1u << 20),
            DataPageVersion = c.Bool() ? ParquetDataPageVersion.V1 : ParquetDataPageVersion.V2,
            WritePageIndexes = true,
        };
        var columnOptions = new ColumnOptions(optional ? ParquetRepetition.Optional : ParquetRepetition.Required, [encoding],
            (uint)fixedLength);
        var physical = type == 2 ? ParquetPhysicalType.FixedLenByteArray : ParquetPhysicalType.ByteArray;
        LogicalType? logical = type == 1 ? new LogicalType.String() : null;
        var schema = new PlankSchema([optional
            ? ColumnDefinition.OptionalLeaf("v", physical, columnOptions, logical)
            : ColumnDefinition.RequiredLeaf("v", physical, columnOptions, logical)]);

        var rows = c.Pick(1, 3, 20, 100, c.Int(1, 300));
        var groups = c.Int(1, 3);
        var written = new List<byte[]?>();
        using var stream = new MemoryStream();
        try
        {
            using var writer = schema.CreateWriter(stream, options);
            byte[]? previous = null;
            for (var g = 0; g < groups; g++)
            {
                var values = new byte[]?[rows];
                for (var i = 0; i < rows; i++)
                {
                    if (optional && c.Int(0, 6) == 0) { values[i] = null; continue; }
                    // Repeats make dictionary pages and equal-prefix siblings likely.
                    values[i] = previous is not null && c.Int(0, 4) == 0 ? previous : Draw(c, c.Int(0, 6), fixedLength, previous);
                    if (type == 1 && !IsUtf8(values[i]!)) values[i] = Encoding.UTF8.GetBytes(Encoding.UTF8.GetString(values[i]!));
                    previous = values[i];
                }
                var rowGroup = writer.StartRowGroup();
                if (type == 1)
                {
                    var column = writer.CreateSerializedColumn<string?>(schema.LeafColumns[0]);
                    column.Serialize(values.Select(v => v is null ? null : Encoding.UTF8.GetString(v)).ToArray());
                    rowGroup.Write(column);
                }
                else
                {
                    var column = writer.CreateSerializedColumn<byte[]?>(schema.LeafColumns[0]);
                    column.Serialize(values);
                    rowGroup.Write(column);
                }
                written.AddRange(values);
            }
            writer.CloseFile();
        }
        catch (NotSupportedException)
        {
            return; // documented unsupported combinations
        }
        var bytes = stream.ToArray();
        _values += written.Count;
        var where = $"type={type} fixed={fixedLength} optional={optional} encoding={encoding} page={options.TargetDataPageSizeBytes} {options.DataPageVersion} groups={groups} rows={rows}";

        // (1) Bounds vs values, chunk and column index (also vs Arrow).
        try
        {
            FullValueOracle.VerifyWritten(bytes);
        }
        catch (Exception e) when (type == 2 && fixedLength > Limit && !Strict && e.Message.Contains("Unexpected end of stream", StringComparison.Ordinal))
        {
            // Open finding repros/truncated-bounds-interop: FLBA bounds cut below the type length make Arrow fail on the
            // chunk statistics. Counted; PLANK_TRN1_STRICT=1 reports it.
            _knownFlbaTruncation++;
        }

        // (3) UTF-8 validity of STRING bounds; truncated-bound counter.
        var invalid = false;
        using (var reader = schema.CreateReader(new MemoryReadSource(bytes)))
            for (var g = 0; g < reader.RowGroups.Count; g++)
            {
                var meta = reader.RowGroups[g].GetColumnMetadata(0);
                Bounds(meta.Statistics, type == 1, ref invalid);
                using var pages = meta.OpenPages();
                foreach (var page in pages)
                    Bounds(page.Statistics, type == 1, ref invalid);
            }
        if (invalid && Environment.GetEnvironmentVariable("PLANK_TRN1_DUMP") is { Length: > 0 } dump)
            File.WriteAllBytes(Path.Combine(dump, $"trn1-invalid-utf8-{_runs}.parquet"), bytes);

        // (2) Pruning at the bounds: equality and range predicates must keep every page holding a match.
        var distinct = written.Where(v => v is not null).Select(v => v!).ToList();
        if (distinct.Count == 0)
            return;
        for (var probe = 0; probe < 4; probe++)
        {
            _probes++;
            var p = distinct[c.Int(0, distinct.Count)];
            var range = c.Bool();
            bool Matches(ReadOnlySpan<byte> v) => range ? v.SequenceCompareTo(p) >= 0 : v.SequenceEqual(p);
            var want = written.Count(v => v is not null && Matches(v));
            var got = 0;
            var pruned = 0;
            using (var reader = schema.CreateReader(new MemoryReadSource(bytes), pagePruner: (in ParquetDataPageMetadata page) =>
                   {
                       var s = page.Statistics;
                       var keep = range
                           ? !s.HasMaximum || s.Maximum.SequenceCompareTo(p) >= 0
                           : (!s.HasMinimum || s.Minimum.SequenceCompareTo(p) <= 0) && (!s.HasMaximum || s.Maximum.SequenceCompareTo(p) >= 0);
                       if (!keep) pruned++;
                       return keep;
                   }))
                for (var g = 0; g < reader.RowGroups.Count; g++)
                {
                    var stats = reader.RowGroups[g].GetColumnMetadata(0).Statistics;
                    var keepGroup = range
                        ? !stats.HasMaximum || stats.Maximum.SequenceCompareTo(p) >= 0
                        : (!stats.HasMinimum || stats.Minimum.SequenceCompareTo(p) <= 0) && (!stats.HasMaximum || stats.Maximum.SequenceCompareTo(p) >= 0);
                    if (!keepGroup) continue;
                    foreach (var buffer in reader.RowGroups[g].Column<byte>(0))
                        for (var i = 0; i < buffer.Count; i++)
                            if (!buffer.IsNull(i) && Matches(buffer.GetValue(i)))
                                got++;
                }
            _prunedPages += pruned;
            if (got != want)
                Fail($"{(range ? "range >=" : "equality")} probe of {p.Length} bytes: pruning on the statistics kept {got} matching rows, the column holds {want} ({where})");
        }
    }

    static bool IsUtf8(byte[] value)
    {
        try { _ = new UTF8Encoding(false, true).GetString(value); return true; }
        catch (DecoderFallbackException) { return false; }
    }

    static void Bounds(ParquetStatistics s, bool isString, ref bool invalid)
    {
        if (s.HasMinimum && !s.IsMinimumExact) _truncatedBounds++;
        if (s.HasMaximum && !s.IsMaximumExact) _truncatedBounds++;
        if (!isString) return;
        if (s.HasMinimum && !IsUtf8(s.Minimum.ToArray())) { _invalidUtf8Bounds++; invalid = true; }
        if (s.HasMaximum && !IsUtf8(s.Maximum.ToArray())) { _invalidUtf8Bounds++; invalid = true; }
    }
}
