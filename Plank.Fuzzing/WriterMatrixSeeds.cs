using Plank.Schema;
using Plank.Writing;
using PlankSchema = Plank.Schema.ParquetSchema;

namespace Plank.Fuzzing;

/// <summary>
/// Seeds for the structured page mutator from Plank's own writer across its option matrix: page version, compression
/// codec (+ level), page index, page CRC, bloom filters, page size, every encoding each physical type accepts
/// (PLAIN, dictionary, DELTA_*, BYTE_STREAM_SPLIT, RLE booleans), required / optional, statistics truncation (#291:
/// binary values longer than 4096 bytes), 1-3 row groups. `Plank.Fuzzing.Replay writer-matrix &lt;dir&gt; &lt;count&gt; &lt;seed&gt;`
/// writes the files; `structured` then mutates them with the twin-path + Arrow oracle. ALP is left out: the mutator
/// needs Arrow to accept the baseline.
/// </summary>
public static class WriterMatrixSeeds
{
    public static int Write(string directory, int count, int seed)
    {
        Directory.CreateDirectory(directory);
        var rnd = new Random(seed);
        var written = 0;
        for (var n = 0; n < count; n++)
        {
            var codec = new[] { CompressionKind.None, CompressionKind.Snappy, CompressionKind.Gzip, CompressionKind.Zstd, CompressionKind.Lz4, CompressionKind.Brotli }[rnd.Next(6)];
            var options = new ParquetWriterOptions
            {
                Compression = codec,
                DataPageVersion = rnd.Next(2) == 0 ? ParquetDataPageVersion.V1 : ParquetDataPageVersion.V2,
                WritePageIndexes = rnd.Next(3) != 0,
                WritePageCrc = rnd.Next(2) == 0,
                TargetDataPageSizeBytes = new uint[] { 64, 256, 1024, 8192, 1 << 20 }[rnd.Next(5)],
            };
            var optional = rnd.Next(2) == 0;
            var bloom = rnd.Next(3) == 0 ? ParquetBloomFilterOptions.Default : null;
            ColumnOptions Opts(EncodingKind e, uint typeLength = 0) => new(
                optional ? ParquetRepetition.Optional : ParquetRepetition.Required, [e], typeLength, bloomFilter: bloom);
            var kind = rnd.Next(7);
            var rows = new[] { 1, 7, 100, 1000, 5000 }[rnd.Next(5)];
            var groups = rnd.Next(1, 4);
            var name = $"wm-{n:D4}-k{kind}-{codec}-{options.DataPageVersion}-{(optional ? "opt" : "req")}";
            try
            {
                using var stream = new MemoryStream();
                switch (kind)
                {
                    case 0:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaBinaryPacked, EncodingKind.ByteStreamSplit }[rnd.Next(4)];
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.Int32, Opts(e), optional)]), options, groups,
                            () => Values(rows, optional, rnd, () => rnd.Next(4) == 0 ? rnd.Next(-3, 3) : rnd.Next(int.MinValue, int.MaxValue)));
                        name += $"-i32-{e}";
                        break;
                    }
                    case 1:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaBinaryPacked, EncodingKind.ByteStreamSplit }[rnd.Next(4)];
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.Int64, Opts(e), optional)]), options, groups,
                            () => Values(rows, optional, rnd, () => rnd.Next(4) == 0 ? rnd.NextInt64(-3, 3) : rnd.NextInt64(long.MinValue, long.MaxValue) >> rnd.Next(64)));
                        name += $"-i64-{e}";
                        break;
                    }
                    case 2:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.ByteStreamSplit }[rnd.Next(3)];
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.Double, Opts(e), optional)]), options, groups,
                            () => Values(rows, optional, rnd, () => rnd.Next(5) == 0 ? double.NaN : Math.Round(rnd.NextDouble() * 1000, rnd.Next(4))));
                        name += $"-f64-{e}";
                        break;
                    }
                    case 3:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.ByteStreamSplit }[rnd.Next(3)];
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.Float, Opts(e), optional)]), options, groups,
                            () => Values(rows, optional, rnd, () => (float)Math.Round(rnd.NextDouble() * 100, rnd.Next(3))));
                        name += $"-f32-{e}";
                        break;
                    }
                    case 4:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.Rle }[rnd.Next(2)];
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.Boolean, Opts(e), optional)]), options, groups,
                            () => Values(rows, optional, rnd, () => rnd.Next(2) == 0));
                        name += $"-bool-{e}";
                        break;
                    }
                    case 5:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaLengthByteArray, EncodingKind.DeltaByteArray }[rnd.Next(4)];
                        var longValues = rnd.Next(4) == 0; // #291: min/max longer than 4096 bytes are truncated
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.ByteArray, Opts(e), optional, new LogicalType.String())]), options, groups,
                            () => Enumerable.Range(0, rows).Select(_ => optional && rnd.Next(5) == 0 ? null
                                : new string((char)rnd.Next('a', 'z' + 1), longValues && rnd.Next(10) == 0 ? rnd.Next(4090, 6000) : rnd.Next(0, 12))).ToArray());
                        name += $"-str-{e}{(longValues ? "-long" : "")}";
                        break;
                    }
                    default:
                    {
                        var e = new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.ByteStreamSplit, EncodingKind.DeltaByteArray }[rnd.Next(4)];
                        var scale = rnd.Next(0, 10);
                        Write(stream, new PlankSchema([Def("v", ParquetPhysicalType.FixedLenByteArray, Opts(e, 16), optional, new LogicalType.Decimal(28, scale))]), options, groups,
                            () => Values(rows, optional, rnd, () => Math.Round((decimal)rnd.NextInt64(-1_000_000_000_000, 1_000_000_000_000) / 1000m, scale)));
                        name += $"-dec-{e}";
                        break;
                    }
                }
                File.WriteAllBytes(Path.Combine(directory, name + ".parquet"), stream.ToArray());
                written++;
            }
            catch (Exception e) when (e is NotSupportedException or ArgumentException)
            {
                // Combinations the writer documents as unsupported (e.g. BYTE_STREAM_SPLIT for an optional binary).
            }
        }
        return written;
    }

    static ColumnDefinition Def(string name, ParquetPhysicalType type, ColumnOptions options, bool optional, LogicalType? logical = null)
        => optional ? ColumnDefinition.OptionalLeaf(name, type, options, logical) : ColumnDefinition.RequiredLeaf(name, type, options, logical);

    static Array Values<TV>(int rows, bool optional, Random rnd, Func<TV> next) where TV : struct
        => optional
            ? Enumerable.Range(0, rows).Select(_ => rnd.Next(5) == 0 ? (TV?)null : next()).ToArray()
            : Enumerable.Range(0, rows).Select(_ => next()).ToArray();

    static void Write(Stream stream, PlankSchema schema, ParquetWriterOptions options, int groups, Func<Array> values)
    {
        using var writer = schema.CreateWriter(stream, options);
        for (var g = 0; g < groups; g++)
        {
            var rowGroup = writer.StartRowGroup();
            var data = values();
            switch (data)
            {
                case int[] a: Put(writer, rowGroup, schema, a); break;
                case int?[] a: Put(writer, rowGroup, schema, a); break;
                case long[] a: Put(writer, rowGroup, schema, a); break;
                case long?[] a: Put(writer, rowGroup, schema, a); break;
                case double[] a: Put(writer, rowGroup, schema, a); break;
                case double?[] a: Put(writer, rowGroup, schema, a); break;
                case float[] a: Put(writer, rowGroup, schema, a); break;
                case float?[] a: Put(writer, rowGroup, schema, a); break;
                case bool[] a: Put(writer, rowGroup, schema, a); break;
                case bool?[] a: Put(writer, rowGroup, schema, a); break;
                case decimal[] a: Put(writer, rowGroup, schema, a); break;
                case decimal?[] a: Put(writer, rowGroup, schema, a); break;
                case string?[] a: Put(writer, rowGroup, schema, a); break;
                default: throw new InvalidOperationException(data.GetType().Name);
            }
        }
        writer.CloseFile();
    }

    static void Put<TV>(ParquetWriter writer, RowGroupWriter rowGroup, PlankSchema schema, TV[] values)
    {
        var column = writer.CreateSerializedColumn<TV>(schema.LeafColumns[0]);
        column.Serialize(values);
        rowGroup.Write(column);
    }
}
