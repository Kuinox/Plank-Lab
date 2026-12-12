using System.Collections.Immutable;
using Plank.Fuzzing;
using Plank.Schema;
using Plank.Writing;
using PlankColumn = Plank.Schema.ColumnDefinition;
using PlankSchema = Plank.Schema.ParquetSchema;

namespace Plank.Tests;

/// <summary>
/// The full-value oracle (Plank.Fuzzing/FullValueOracle.cs) must stay silent on correct
/// files, and each case here pins one of its checks on a small Plank-written file.
/// </summary>
internal sealed class FullValueOracleTests
{
    static readonly ParquetBloomFilterOptions Bloom = ParquetBloomFilterOptions.Default;

    static byte[] Write<T>(ParquetPhysicalType type, T[] values, bool optional = false, LogicalType? logical = null,
        uint typeLength = 0, EncodingKind? encoding = null, bool bloom = false, uint pageBytes = 0)
    {
        var options = new ColumnOptions(optional ? ParquetRepetition.Optional : ParquetRepetition.Required,
            encodings: encoding is { } e ? ImmutableArray.Create(e) : default, typeLength: typeLength,
            bloomFilter: bloom ? Bloom : null);
        var schema = new PlankSchema([optional
            ? PlankColumn.OptionalLeaf("c", type, options, logical)
            : PlankColumn.RequiredLeaf("c", type, options, logical)]);
        using var stream = new MemoryStream();
        var writerOptions = new ParquetWriterOptions
        {
            WritePageIndexes = true,
            TargetDataPageSizeBytes = pageBytes != 0 ? pageBytes : ParquetWriterOptions.Default.TargetDataPageSizeBytes
        };
        var writer = schema.CreateWriter(stream, writerOptions);
        var column = writer.CreateSerializedColumn<T>(schema.LeafColumns[0]);
        column.Serialize(values);
        writer.StartRowGroup().Write(column);
        writer.CloseFile();
        return stream.ToArray();
    }

    [Test]
    public void CleanFiles_ProduceNoMismatch()
    {
        var ints = Enumerable.Range(0, 3000).Select(static i => (i * 7919) % 1000 - 500).ToArray();
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int32, ints, bloom: true, pageBytes: 512));
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int32, ints.Select(static i => (int?)(i % 3 == 0 ? null : i)).ToArray(),
            optional: true, bloom: true, pageBytes: 256));
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int64, ints.Select(static i => (long)i << 33).ToArray(),
            encoding: EncodingKind.DeltaBinaryPacked, bloom: true, pageBytes: 512));
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Double, ints.Select(static i => i / 3.0).ToArray(),
            encoding: EncodingKind.ByteStreamSplit, bloom: true, pageBytes: 512));
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.ByteArray,
            ints.Select(static i => System.Text.Encoding.UTF8.GetBytes($"v{i}")).ToArray(), logical: new LogicalType.String(),
            bloom: true, pageBytes: 512));
        // Ascending data: the boundary order check runs on real pages.
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int32, Enumerable.Range(0, 4000).ToArray(), pageBytes: 256));
    }

    // Parquet's Bloom filter hashes the plain encoding of the value. -0.0 and +0.0 have
    // different plain encodings (and NaN has many), so a filter built from canonicalised
    // bytes is missing values other readers will look up by their own bytes.
    [Test]
    [Arguments(0x80000000u)] // -0.0f
    [Arguments(0x7FC00001u)] // a NaN with payload
    public void FloatBloom_ContainsTheSpecHashOfEveryWrittenValue(uint bits)
    {
        var values = new[] { BitConverter.UInt32BitsToSingle(bits), 1f, 2f };
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Float, values, bloom: true));
    }

    // Used to dump the silent wraps (fuzz/repros/narrow-unsigned-reads-wrap). Since Plank #281 an unsigned read of a column
    // that is not annotated as a narrower unsigned Int is refused with InvalidOperationException; a narrower signed read
    // must refuse or be exact (the values do not fit in sbyte).
    [Test]
    public void NarrowUnsignedReadsOfUnannotatedColumnsAreRefused()
    {
        var problems = new System.Text.StringBuilder();
        foreach (var optional in new[] { false, true })
        {
            var file = optional
                ? Write(ParquetPhysicalType.Int32, new int?[] { -300, 300, 18000, 5, -1 }, optional: true)
                : Write(ParquetPhysicalType.Int32, new[] { -300, 300, 18000, 5, -1 });
            using var reader = new Plank.Reading.Logical.ParquetReader();
            reader.Reset(new Plank.Reading.MemoryReadSource(file));
            var g = reader.RowGroups[0];
            var leaf = reader.Schema.LeafColumns[0];
            void Refused(string what, string result)
            {
                if (!result.StartsWith("InvalidOperationException:", StringComparison.Ordinal))
                    problems.AppendLine($"optional={optional} {what}: {result}");
            }
            Refused("byte", Try(() => Collect(g.Column<byte>(leaf))));
            Refused("byte?", Try(() => Collect(g.Column<byte?>(leaf))));
            Refused("ushort?", Try(() => Collect(g.Column<ushort?>(leaf))));
            Refused("uint?", Try(() => Collect(g.Column<uint?>(leaf))));
            Refused("ushort", Try(() => Collect(g.Column<ushort>(leaf))));
            Refused("uint", Try(() => Collect(g.Column<uint>(leaf))));
            var signed = Try(() => Collect(g.Column<sbyte?>(leaf)));
            if (!signed.Contains("Exception:", StringComparison.Ordinal))
                problems.AppendLine($"optional={optional} sbyte?: {signed} (values outside sbyte read without a refusal)");
        }
        var file64 = Write(ParquetPhysicalType.Int64, new long?[] { -1, 5 }, optional: true);
        using (var reader = new Plank.Reading.Logical.ParquetReader())
        {
            reader.Reset(new Plank.Reading.MemoryReadSource(file64));
            var g = reader.RowGroups[0];
            var r = Try(() => Collect(g.Column<ulong?>(reader.Schema.LeafColumns[0])));
            if (!r.StartsWith("InvalidOperationException:", StringComparison.Ordinal))
                problems.AppendLine("int64 opt ulong?: " + r);
        }
        if (problems.Length > 0)
            throw new InvalidOperationException(problems.ToString());

        static List<string> Collect<T>(Plank.Reading.Logical.RowGroupColumn<T> column)
        {
            var values = new List<string>();
            foreach (var buffer in column)
                foreach (var value in buffer.Values)
                    values.Add(value?.ToString() ?? "null");
            return values;
        }

        static string Try(Func<List<string>> read)
        {
            try { return string.Join(",", read()); }
            catch (Exception e) { return $"{e.GetType().Name}: {e.Message}"; }
        }
    }

    // Repros of library findings fixed on Plank master b822735 (#289, #290): regression tests now, no longer Explicit.
    [Test]
    public void Repro_UIntInUnannotatedInt32_StatisticsFollowTheColumnOrder()
        => FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int32, new uint[] { 0, 1, 65536, uint.MaxValue }));

    [Test]
    public void Repro_ULongInUnannotatedInt64_StatisticsFollowTheColumnOrder()
        => FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int64, new ulong[] { 0, 1, ulong.MaxValue }));

    [Test]
    public void Repro_Int96_DistinctCountIsNotZero()
        => FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Int96,
            new[] { new byte[12], Enumerable.Repeat((byte)1, 12).ToArray(), Enumerable.Repeat((byte)2, 12).ToArray() }));

    [Test]
    [Arguments(0x8000000000000000ul)] // -0.0
    [Arguments(0x7FF8000000000001ul)] // a NaN with payload
    public void DoubleBloom_ContainsTheSpecHashOfEveryWrittenValue(ulong bits)
    {
        var values = new[] { BitConverter.UInt64BitsToDouble(bits), 1d, 2d };
        FullValueOracle.VerifyWritten(Write(ParquetPhysicalType.Double, values, bloom: true));
    }
}
