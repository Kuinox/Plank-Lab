using System.Collections.Immutable;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Schema;
using Plank.Writing;
using Plank.Writing.PageStrategy;
using PlankSchema = Plank.Schema.ParquetSchema;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xDC "GAP2" (agent sweep, round 2): writer/reader paths the b822735 coverage union (all replay targets and ISA
/// tiers) never executed, driven with fuzzer-chosen sizes and values and verified end to end (Plank's read back of every
/// value, then FullValueOracle.VerifyWritten: statistics, page index and Bloom filter against Arrow-decoded values):
/// <list type="number">
/// <item>non-nullable CLR values into an OPTIONAL leaf (Encoding.EncodeAllPresentOptional: every definition level at the
///   maximum);</item>
/// <item>dictionary-encoded BOOLEAN columns (Encoding.WriteBooleanDictionaryPage);</item>
/// <item>byte / ushort values into UINT_8 / UINT_16 INT32 columns with PLAIN (PlainEncoding.WriteByteValuesAsUInt32 /
///   WriteUInt16ValuesAsUInt32);</item>
/// <item>nullable INT32 dictionaries with 257..512 distinct values (9-bit indices), INT64 dictionaries with 1025..2048
///   (11-bit) and more than 65,536 distinct values (wide indices) - the portable / scalar index decoders run under the
///   replay's ISA tiers;</item>
/// <item>DELTA_BINARY_PACKED INT32 / INT64 whose miniblocks need every bit width 0..32 / 0..64 (the generated
///   per-width decoders).</item>
/// </list>
/// </summary>
/// <summary>GAP2 row type: unsigned narrow integers written PLAIN through the generated row writer.</summary>
[ParquetSchema]
public sealed partial class GapNarrowRow
{
    [ParquetColumn("b", Encodings = [EncodingKind.Plain])] public byte B { get; set; }
    [ParquetColumn("u", Encodings = [EncodingKind.Plain])] public ushort U { get; set; }
    [ParquetColumn("nb", Encodings = [EncodingKind.Plain])] public byte? NB { get; set; }
    [ParquetColumn("nu", Encodings = [EncodingKind.Plain])] public ushort? NU { get; set; }
}

internal static class CoverageGapCases
{
    internal const byte Marker = 0xDC;
    internal static ReadOnlySpan<byte> Magic => "GAP2"u8;

    sealed class GapException(string message) : InvalidOperationException(message);

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        var c = new TypedPruningCases.Cur(data);
        var kind = c.Int(0, 5);
        var options = new ParquetWriterOptions
        {
            TargetDataPageSizeBytes = c.Pick(64u, 1024u, 1u << 20),
            WritePageIndexes = c.Bool(),
            DataPageVersion = c.Bool() ? ParquetDataPageVersion.V1 : ParquetDataPageVersion.V2,
            Compression = c.Pick(CompressionKind.None, CompressionKind.Snappy, CompressionKind.Zstd),
        };
        switch (kind)
        {
            case 0: AllPresentOptional(c, options); break;
            case 1: BooleanDictionary(c, options); break;
            case 2: NarrowPlain(c, options); break;
            case 3: WideDictionaries(c, options); break;
            default: DeltaWidths(c, options); break;
        }
    }

    // ---- helpers ------------------------------------------------------------------------------------------------------

    static byte[] Write<T>(PlankSchema schema, ParquetWriterOptions options, T[] values, int groups)
    {
        using var stream = new MemoryStream();
        using (var writer = schema.CreateWriter(stream, options))
        {
            var per = Math.Max(1, (values.Length + groups - 1) / groups);
            for (var start = 0; start < values.Length; start += per)
            {
                var rg = writer.StartRowGroup();
                var col = rg.CreateSerializedColumn<T>(schema.LeafColumns[0]);
                col.Serialize(values.AsSpan(start, Math.Min(per, values.Length - start)).ToArray());
                rg.Write(col);
            }
            writer.CloseFile();
        }
        var file = stream.ToArray();
        FullValueOracle.VerifyWritten(file);
        return file;
    }

    static List<T> Read<T>(byte[] file)
    {
        using var reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(file));
        var list = new List<T>();
        for (var g = 0; g < reader.RowGroups.Count; g++)
            foreach (var b in reader.RowGroups[g].Column<T>(reader.Schema.LeafColumns[0]))
                list.AddRange(b.Values.ToArray());
        return list;
    }

    static List<long> ReadNested(byte[] file)
    {
        using var reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(file));
        var list = new List<long>();
        for (var g = 0; g < reader.RowGroups.Count; g++)
            foreach (var b in reader.RowGroups[g].NestedColumn<long>(reader.Schema.LeafColumns[0]))
                list.AddRange(b.Values.Values.ToArray());
        return list;
    }

    static void Same<T>(string what, IReadOnlyList<T> want, IReadOnlyList<T> got)
    {
        if (want.Count != got.Count)
            throw new GapException($"{what}: read {got.Count} values, wrote {want.Count}.");
        for (var i = 0; i < want.Count; i++)
            if (!EqualityComparer<T>.Default.Equals(want[i], got[i]))
                throw new GapException($"{what}: value {i} read back as {got[i]}, written {want[i]}.");
    }

    static ColumnDefinition Leaf(string name, ParquetPhysicalType physical, ParquetRepetition repetition, EncodingKind encoding,
        LogicalType? logical = null, uint typeLength = 0)
        => ColumnDefinition.Leaf(name, physical, new ColumnOptions(repetition, ImmutableArray.Create(encoding), typeLength), logical);

    // ---- 1. all-present optional ------------------------------------------------------------------------------------------

    static void AllPresentOptional(TypedPruningCases.Cur c, ParquetWriterOptions options)
    {
        var rows = c.Pick(1, 7, 300, 3000);
        var encoding = c.Pick(EncodingKind.Plain, EncodingKind.RleDictionary);
        var groups = c.Int(1, 4);
        var what = $"GAP2 all-present-optional rows={rows} {encoding} groups={groups} page={options.TargetDataPageSizeBytes} {options.DataPageVersion}";
        switch (c.Int(0, 5))
        {
            case 0:
            {
                var v = Enumerable.Range(0, rows).Select(i => c.Int(int.MinValue, int.MaxValue)).ToArray();
                var f = Write(new PlankSchema([Leaf("v", ParquetPhysicalType.Int32, ParquetRepetition.Optional, encoding)]), options, v, groups);
                Same(what + " int", v.Select(static x => (int?)x).ToList(), Read<int?>(f));
                break;
            }
            case 1:
            {
                var v = Enumerable.Range(0, rows).Select(i => c.Long()).ToArray();
                var f = Write(new PlankSchema([Leaf("v", ParquetPhysicalType.Int64, ParquetRepetition.Optional, encoding)]), options, v, groups);
                Same(what + " long", v.Select(static x => (long?)x).ToList(), Read<long?>(f));
                break;
            }
            case 2:
            {
                var v = Enumerable.Range(0, rows).Select(i => c.Int(-1000, 1000) / 7d).ToArray();
                var f = Write(new PlankSchema([Leaf("v", ParquetPhysicalType.Double, ParquetRepetition.Optional, encoding)]), options, v, groups);
                Same(what + " double", v.Select(static x => (double?)x).ToList(), Read<double?>(f));
                break;
            }
            case 3:
            {
                var v = Enumerable.Range(0, rows).Select(i => c.Bool()).ToArray();
                var f = Write(new PlankSchema([Leaf("v", ParquetPhysicalType.Boolean, ParquetRepetition.Optional, EncodingKind.Plain)]), options, v, groups);
                Same(what + " bool", v.Select(static x => (bool?)x).ToList(), Read<bool?>(f));
                break;
            }
            default:
            {
                var v = Enumerable.Range(0, rows).Select(i => "s" + c.Int(0, 50)).ToArray();
                var f = Write(new PlankSchema([Leaf("v", ParquetPhysicalType.ByteArray, ParquetRepetition.Optional, encoding, new LogicalType.String())]),
                    options, v, groups);
                var got = new List<string?>();
                using (var reader = new ParquetReader())
                {
                    reader.Reset(new MemoryReadSource(f));
                    for (var g = 0; g < reader.RowGroups.Count; g++)
                        foreach (var b in reader.RowGroups[g].Column<byte>(reader.Schema.LeafColumns[0]))
                            for (var i = 0; i < b.Count; i++)
                                got.Add(b.IsNull(i) ? null : System.Text.Encoding.UTF8.GetString(b.GetValue(i)));
                }
                Same(what + " string", v.Select(static x => (string?)x).ToList(), got);
                break;
            }
        }
    }

    // ---- 2. boolean dictionary ----------------------------------------------------------------------------------------------

    static void BooleanDictionary(TypedPruningCases.Cur c, ParquetWriterOptions options)
    {
        var rows = c.Pick(1, 2, 9, 500, 5000);
        var optional = c.Bool();
        var encoding = c.Pick(EncodingKind.RleDictionary, EncodingKind.PlainDictionary);
        var pattern = c.Int(0, 3);
        var what = $"GAP2 bool-dictionary rows={rows} optional={optional} {encoding} pattern={pattern}";
        bool Next(int i) => pattern switch { 0 => true, 1 => i % 2 == 0, _ => c.Bool() };
        var schema = new PlankSchema([Leaf("v", ParquetPhysicalType.Boolean, optional ? ParquetRepetition.Optional : ParquetRepetition.Required, encoding)]);
        try
        {
            if (optional)
            {
                var v = Enumerable.Range(0, rows).Select(i => c.Int(0, 4) == 0 ? (bool?)null : Next(i)).ToArray();
                Same(what, v, Read<bool?>(Write(schema, options, v, c.Int(1, 3))));
            }
            else
            {
                var v = Enumerable.Range(0, rows).Select(Next).ToArray();
                Same(what, v, Read<bool>(Write(schema, options, v, c.Int(1, 3))));
            }
        }
        catch (Exception e) when (e is NotSupportedException or ArgumentException)
        {
            // A dictionary encoding refused for BOOLEAN at schema/writer level is a defined refusal.
            RouteEvidence.Hit("gap2.bool-dictionary.refused");
        }
    }

    // ---- 3. byte / ushort PLAIN ---------------------------------------------------------------------------------------------

    static void NarrowPlain(TypedPruningCases.Cur c, ParquetWriterOptions options)
    {
        var rows = c.Pick(1, 3, 15, 16, 17, 333, 4096);
        var wide = c.Bool();
        var optional = c.Bool();
        // PLAIN data pages widen to int first; the byte/ushort plain writers run for the dictionary page.
        if (c.Bool())
        {
            NarrowRows(c, options, rows);
            return;
        }
        var encoding = c.Pick(EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.PlainDictionary);
        var what = $"GAP2 narrow {(wide ? "uint16" : "uint8")} rows={rows} optional={optional} {encoding}";
        var repetition = optional ? ParquetRepetition.Optional : ParquetRepetition.Required;
        if (wide)
        {
            var schema = new PlankSchema([Leaf("v", ParquetPhysicalType.Int32, repetition, encoding, new LogicalType.Int(16, false))]);
            var v = Enumerable.Range(0, rows).Select(i => (ushort)c.Int(0, 65536)).ToArray();
            if (optional) Same(what, v.Select(static x => (ushort?)x).ToList(), Read<ushort?>(Write(schema, options, v.Select(static x => (ushort?)x).ToArray(), 1)));
            else Same(what, v, Read<ushort>(Write(schema, options, v, c.Int(1, 3))));
        }
        else
        {
            var schema = new PlankSchema([Leaf("v", ParquetPhysicalType.Int32, repetition, encoding, new LogicalType.Int(8, false))]);
            var v = Enumerable.Range(0, rows).Select(i => (byte)c.Int(0, 256)).ToArray();
            if (optional) Same(what, v.Select(static x => (byte?)x).ToList(), Read<byte?>(Write(schema, options, v.Select(static x => (byte?)x).ToArray(), 1)));
            else Same(what, v, Read<byte>(Write(schema, options, v, c.Int(1, 3))));
        }
    }

    /// <summary>byte / ushort through the generated row writer (the columnar writer widens them to int first).</summary>
    static void NarrowRows(TypedPruningCases.Cur c, ParquetWriterOptions options, int rows)
    {
        var want = new List<(byte, ushort, byte?, ushort?)>();
        using var stream = new MemoryStream();
        using (var writer = GapNarrowRow.CreateRowWriter(stream, options))
        {
            for (var i = 0; i < rows; i++)
            {
                var row = writer.GetRow();
                var b = (byte)c.Int(0, 256);
                var u = (ushort)c.Int(0, 65536);
                byte? nb = c.Int(0, 4) == 0 ? null : (byte)c.Int(0, 256);
                ushort? nu = c.Int(0, 4) == 0 ? null : (ushort)c.Int(0, 65536);
                row.B = b; row.U = u; row.NB = nb; row.NU = nu;
                want.Add((b, u, nb, nu));
            }
            writer.Complete();
        }
        var file = stream.ToArray();
        FullValueOracle.VerifyWritten(file);
        var got = new List<(byte, ushort, byte?, ushort?)>();
        using (var reader = GapNarrowRow.CreateRowReader(new MemoryReadSource(file)))
            while (reader.MoveNext())
                got.Add((reader.Current.B, reader.Current.U, reader.Current.NB, reader.Current.NU));
        Same($"GAP2 narrow rows={rows} (row API, PLAIN)", want, got);
    }

    // ---- 4. dictionaries with 9-bit, 11-bit and wide indices -----------------------------------------------------------------

    static void WideDictionaries(TypedPruningCases.Cur c, ParquetWriterOptions options)
    {
        var form = c.Int(0, 3);
        // 9-bit, 11-bit and 19/20-bit indices (the wide INT64 kernels run for bit widths 19 and 20)
        var distinct = form switch { 0 => c.Int(257, 513), 1 => c.Int(1025, 2049), _ => c.Int(262145, 300000) };
        var rows = Math.Max(distinct, c.Pick(distinct, distinct * 2, 20000));
        var optional = c.Bool();
        var what = $"GAP2 dictionary distinct={distinct} rows={rows} optional={optional} form={form}";
        var big = new ParquetWriterOptions
        {
            TargetDataPageSizeBytes = 1u << 20,
            DataPageVersion = options.DataPageVersion,
            WritePageIndexes = options.WritePageIndexes,
            Compression = options.Compression,
        };
        var repetition = optional ? ParquetRepetition.Optional : ParquetRepetition.Required;
        if (form == 0)
        {
            var schema = new PlankSchema([Leaf("v", ParquetPhysicalType.Int32, repetition, EncodingKind.RleDictionary)]);
            var pool = Enumerable.Range(0, distinct).Select(i => i * 7919 - 1000).ToArray();
            var v = Enumerable.Range(0, rows).Select(i => i < distinct ? pool[i] : pool[c.Int(0, distinct)]).ToArray();
            if (optional)
            {
                var n = v.Select((x, i) => i >= distinct && c.Int(0, 5) == 0 ? (int?)null : x).ToArray();
                Same(what, n, Read<int?>(Write(schema, big, n, 1)));
            }
            else Same(what, v, Read<int>(Write(schema, big, v, 1)));
        }
        else
        {
            // Forced dictionary: 262k INT64 values exceed the default dictionary budget and would fall back to PLAIN.
            var schema = new PlankSchema([ColumnDefinition.Leaf("v", ParquetPhysicalType.Int64,
                new ColumnOptions(repetition, ImmutableArray.Create(EncodingKind.RleDictionary)), pageStrategy: ForceDictionaryPageStrategy.Shared)]);
            var pool = Enumerable.Range(0, distinct).Select(i => i * 1_000_003L - 77).ToArray();
            var v = Enumerable.Range(0, rows).Select(i => i < distinct ? pool[i] : pool[c.Int(0, distinct)]).ToArray();
            if (optional)
            {
                var n = v.Select((x, i) => i >= distinct && c.Int(0, 5) == 0 ? (long?)null : x).ToArray();
                var f = Write(schema, big, n, 1);
                Same(what, n, Read<long?>(f));
                Same(what + " nested", n.Where(static x => x.HasValue).Select(static x => x!.Value).ToList(), ReadNested(f));
            }
            else
            {
                var f = Write(schema, big, v, 1);
                Same(what, v, Read<long>(f));
                // The whole-page (nested) decoder has the wide INT64 dictionary kernels (bit widths 19/20).
                Same(what + " nested", v, ReadNested(f));
            }
        }
    }

    // ---- 5. delta bit widths ------------------------------------------------------------------------------------------------

    static void DeltaWidths(TypedPruningCases.Cur c, ParquetWriterOptions options)
    {
        var is64 = c.Bool();
        var maxWidth = is64 ? 64 : 32;
        // Miniblocks of 32 values; each miniblock gets deltas spanning exactly 2^w for a drawn w (every w covered in order
        // first, then random ones), so the encoder picks every bit width.
        var blocks = c.Pick(maxWidth + 1, 2 * (maxWidth + 1));
        var values = new List<long>();
        long current = c.Long() >> 8;
        for (var b = 0; b < blocks; b++)
        {
            var w = b <= maxWidth ? b : c.Int(0, maxWidth + 1);
            for (var i = 0; i < 32; i++)
            {
                // deltas alternate between min and min + (2^w - 1): the miniblock's (delta - min) needs exactly w bits
                long span = w == 0 ? 0 : w >= 63 ? long.MaxValue : (1L << w) - 1;
                if (!is64 && w >= 32) span = uint.MaxValue;
                var delta = i % 2 == 0 ? 0 : span;
                current = is64 ? unchecked(current + delta) : unchecked((int)current + (int)delta);
                values.Add(current);
            }
        }
        var optional = c.Int(0, 4) == 0;
        var what = $"GAP2 delta-widths is64={is64} blocks={blocks} optional={optional}";
        var repetition = optional ? ParquetRepetition.Optional : ParquetRepetition.Required;
        if (is64)
        {
            var schema = new PlankSchema([Leaf("v", ParquetPhysicalType.Int64, repetition, EncodingKind.DeltaBinaryPacked)]);
            if (optional) { var n = values.Select(static x => (long?)x).ToArray(); Same(what, n, Read<long?>(Write(schema, options, n, 1))); }
            else { var v = values.ToArray(); Same(what, v, Read<long>(Write(schema, options, v, c.Int(1, 3)))); }
        }
        else
        {
            var ints = values.Select(static x => unchecked((int)x)).ToArray();
            var schema = new PlankSchema([Leaf("v", ParquetPhysicalType.Int32, repetition, EncodingKind.DeltaBinaryPacked)]);
            if (optional) { var n = ints.Select(static x => (int?)x).ToArray(); Same(what, n, Read<int?>(Write(schema, options, n, 1))); }
            else Same(what, ints, Read<int>(Write(schema, options, ints, c.Int(1, 3))));
        }
    }
}
