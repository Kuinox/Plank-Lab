using Plank.Reading.Logical;
using Plank.Schema;
using Plank.Writing;
using PlankSchema = Plank.Schema.ParquetSchema;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xCE "BSA1": BYTE_STREAM_SPLIT (#300: the 64-bit decoder now interleaves 16 values at a time on AVX-512) and
/// ALP (#301: word-at-a-time bit reader with a cached mask) round trips with fuzzer-chosen value counts (every length
/// modulo 16 / 32 / 64 / 1024, 0, 1, batch boundaries), null patterns, page sizes (multi-page), page versions,
/// compression, 1-3 row groups and value shapes (ALP: decimal digits, magnitude -> bit width 0..64, exception rate).
/// Each column is read through Column&lt;T&gt; (batched, slices at nonzero offsets), Column&lt;T?&gt; and
/// NestedColumn&lt;T&gt;, and must return exactly (bitwise) what was written; the file also goes through the Arrow
/// full-value oracle (BSS; Arrow cannot decode ALP). Run it under `sde64 -spr --` to execute the AVX-512 tier on a
/// machine without AVX-512, and under the checked build.
/// </summary>
internal static class SplitAlpCases
{
    internal const byte Marker = 0xCE;
    internal static ReadOnlySpan<byte> Magic => "BSA1"u8;

    static long _runs, _values;

    static SplitAlpCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"BSA1 runs={_runs} valuesChecked={_values} mirrored={_mirrored} specAlpPages={_specAlpPages} specFiles={AlpSpecPages.Files} specFileValues={AlpSpecPages.Values} specMutants={AlpSpecPages.Mutants} specMutantRejects={AlpSpecPages.MutantRejects} specMutantAccepts={AlpSpecPages.MutantAccepts} specAlpValues={_specAlpValues} nonAlpPages={_nonAlpPages} avx512={System.Runtime.Intrinsics.X86.Avx512F.IsSupported}");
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
        public long Long() => ((long)Int(int.MinValue, int.MaxValue) << 32) ^ (uint)Int(int.MinValue, int.MaxValue);
        public T Pick<T>(params T[] choices) => choices[Int(0, choices.Length)];
        public bool OneIn(int n) => Int(0, n) == 0;
    }

    static void Fail(string message) => throw new InvalidOperationException("BSA1: " + message);

    static ColumnOptions Bss => new(encodings: [EncodingKind.ByteStreamSplit]);
    // PLANK_BSA1_BSS_ONLY=1 writes the ALP columns with BYTE_STREAM_SPLIT too, so Arrow can judge every column
    // (seeds for the structured page mutator, whose baseline must be accepted by both readers).
    static ColumnOptions Alp => Environment.GetEnvironmentVariable("PLANK_BSA1_BSS_ONLY") == "1"
        ? Bss
        : new(encodings: [EncodingKind.Alp]);

    static readonly PlankSchema Schema = new([
        ColumnDefinition.RequiredLeaf("i64", ParquetPhysicalType.Int64, Bss),
        ColumnDefinition.OptionalLeaf("f64", ParquetPhysicalType.Double, Bss),
        ColumnDefinition.RequiredLeaf("i32", ParquetPhysicalType.Int32, Bss),
        ColumnDefinition.OptionalLeaf("f32", ParquetPhysicalType.Float, Bss),
        ColumnDefinition.OptionalLeaf("ts", ParquetPhysicalType.Int64, Bss, new LogicalType.Timestamp(TimeUnit.Micros, true)),
        ColumnDefinition.RequiredLeaf("alp64", ParquetPhysicalType.Double, Alp),
        ColumnDefinition.OptionalLeaf("alp32", ParquetPhysicalType.Float, Alp),
        ColumnDefinition.OptionalLeaf("alp64n", ParquetPhysicalType.Double, Alp),
        ColumnDefinition.RequiredLeaf("f64r", ParquetPhysicalType.Double, Bss),
    ]);

    static int DrawCount(Cur c)
    {
        var @base = c.Pick(0, 16, 32, 64, 128, 1024, 2048, 4096, c.Int(0, 6000));
        return Math.Max(0, @base + c.Pick(0, 0, 1, -1, 15, -15, 7, 8, 9, c.Int(-16, 17)));
    }

    /// <summary>ALP-friendly doubles: v = m / 10^d with m in a drawn magnitude, plus drawn exceptions.</summary>
    static double AlpValue(Cur c, int digits, long magnitude, int exceptionRate, long @base)
    {
        if (exceptionRate > 0 && c.OneIn(exceptionRate))
            return c.Pick(double.NaN, double.PositiveInfinity, double.NegativeInfinity, -0.0, double.Epsilon,
                BitConverter.Int64BitsToDouble(c.Long()), 1e300, Math.PI);
        var m = @base + (magnitude <= 1 ? 0 : (long)((ulong)c.Long() % (ulong)magnitude));
        return m / Math.Pow(10, digits);
    }

    /// <summary>#300: every tier of the BSS slice decoders (generated verbatim copy, <see cref="BssMirror"/>; the
    /// AVX-512 branch body only uses SSE2/AVX2 intrinsics) must equal the scalar tier for drawn totals, slice offsets and
    /// lengths, including the payload's end.</summary>
    static void MirrorTiers(Cur c)
    {
        for (var draw = 0; draw < 24; draw++)
        {
            var total = c.Pick(0, 1, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, c.Int(0, 300), c.Int(0, 5000));
            var offset = total == 0 ? 0 : c.Pick(0, total, c.Int(0, total + 1), Math.Max(0, total - 16), Math.Max(0, total - 17));
            var length = c.Pick(total - offset, c.Int(0, total - offset + 1), Math.Min(16, total - offset), Math.Min(17, total - offset));
            var width = c.OneIn(2) ? 8 : 4;
            // The payload ends exactly at the last lane: an over-read past it would leave the span.
            var payload = new byte[total * width];
            for (var i = 0; i < payload.Length; i++) payload[i] = c.Byte();
            if (width == 8)
            {
                var reference = new ulong[length];
                BssMirror.DecodeByteStreamSplitUInt64Slice(3, payload, total, offset, reference);
                for (var tier = 0; tier < 3; tier++)
                {
                    var actual = new ulong[length + 1];
                    actual[length] = 0xDEADBEEF;
                    BssMirror.DecodeByteStreamSplitUInt64Slice(tier, payload, total, offset, actual.AsSpan(0, length));
                    if (!actual.AsSpan(0, length).SequenceEqual(reference) || actual[length] != 0xDEADBEEF)
                        Fail($"BSS 64-bit tier {tier} differs from scalar: total={total} offset={offset} length={length} first difference at " +
                             $"{actual.Zip(reference).TakeWhile(p => p.First == p.Second).Count()}");
                }
            }
            else
            {
                var reference = new int[length];
                BssMirror.DecodeByteStreamSplitInt32Slice(3, payload, total, offset, reference);
                // The 32-bit AVX-512 branch uses AVX-512 instructions (unlike the 64-bit one): only where supported.
                for (var tier = System.Runtime.Intrinsics.X86.Avx512F.IsSupported ? 0 : 1; tier < 3; tier++)
                {
                    var actual = new int[length + 1];
                    actual[length] = 0x5EADBEEF;
                    BssMirror.DecodeByteStreamSplitInt32Slice(tier, payload, total, offset, actual.AsSpan(0, length));
                    if (!actual.AsSpan(0, length).SequenceEqual(reference) || actual[length] != 0x5EADBEEF)
                        Fail($"BSS 32-bit tier {tier} differs from scalar: total={total} offset={offset} length={length}");
                }
            }
            _mirrored++;
        }
    }

    static long _mirrored;

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var c = new Cur(data);
        MirrorTiers(c);
        AlpSpecPages.Execute(c.Int, c.Long);
        var options = new ParquetWriterOptions
        {
            TargetDataPageSizeBytes = c.Pick(64u, 100u, 512u, 4096u, 1u << 20),
            DataPageVersion = c.OneIn(2) ? ParquetDataPageVersion.V1 : ParquetDataPageVersion.V2,
            Compression = c.Pick(CompressionKind.None, CompressionKind.None, CompressionKind.Snappy, CompressionKind.Zstd),
        };
        var digits = c.Int(0, 19);
        var magnitude = c.Pick(0L, 1L, 2L, 255L, 1L << 20, 1L << 32, 1L << 52, long.MaxValue, (long)c.Int(1, int.MaxValue));
        var alpBase = c.Pick(0L, -1L, 1L << 40, -(1L << 40), c.Long() >> c.Int(0, 63));
        var exceptionRate = c.Pick(0, 0, 2, 7, 50, 1000);
        var nullRate = c.Pick(0, 2, 5, 1000, 1);
        var groups = c.Int(1, 4);
        var where = $"page={options.TargetDataPageSizeBytes} v={options.DataPageVersion} codec={options.Compression} digits={digits} " +
                    $"magnitude={magnitude} alpBase={alpBase} exceptions=1/{exceptionRate} nulls=1/{nullRate}";

        var written = new List<object[]>();
        using var stream = new MemoryStream();
        using (var writer = Schema.CreateWriter(stream, options))
        {
            for (var g = 0; g < groups; g++)
            {
                var n = DrawCount(c);
                where += $" g{g}n={n}";
                T? MaybeNull<T>(T value) where T : struct => nullRate > 0 && c.OneIn(nullRate) ? null : value;
                var i64 = new long[n];
                var f64 = new double?[n];
                var i32 = new int[n];
                var f32 = new float?[n];
                var ts = new DateTime?[n];
                var alp64 = new double[n];
                var alp32 = new float?[n];
                var alp64n = new double?[n];
                var f64r = new double[n];
                for (var i = 0; i < n; i++)
                {
                    i64[i] = c.Long() >> c.Int(0, 64);
                    f64[i] = MaybeNull(BitConverter.Int64BitsToDouble(c.Long()));
                    i32[i] = c.Int(int.MinValue, int.MaxValue) >> c.Int(0, 32);
                    f32[i] = MaybeNull(BitConverter.Int32BitsToSingle(c.Int(int.MinValue, int.MaxValue)));
                    ts[i] = MaybeNull(DateTime.UnixEpoch.AddTicks((c.Long() >> 8) / 10 * 10));
                    alp64[i] = AlpValue(c, digits, magnitude, exceptionRate, alpBase);
                    alp32[i] = MaybeNull((float)AlpValue(c, Math.Min(digits, 9), Math.Min(magnitude, 1L << 23), exceptionRate, alpBase >> 40));
                    alp64n[i] = MaybeNull(AlpValue(c, digits, magnitude, exceptionRate, alpBase));
                    f64r[i] = c.OneIn(3) ? i : BitConverter.Int64BitsToDouble(c.Long());
                }
                var rowGroup = writer.StartRowGroup();
                void Put<T>(int ordinal, T[] values)
                {
                    var column = writer.CreateSerializedColumn<T>(Schema.LeafColumns[ordinal]);
                    column.Serialize(values);
                    rowGroup.Write(column);
                }
                Put(0, i64); Put(1, f64); Put(2, i32); Put(3, f32); Put(4, ts); Put(5, alp64); Put(6, alp32); Put(7, alp64n); Put(8, f64r);
                written.Add([i64, f64, i32, f32, ts, alp64, alp32, alp64n, f64r]);
            }
            writer.CloseFile();
        }

        var bytes = FullValueOracle.Checked(stream.ToArray());
        // PLANK_BSA1_DUMP=<dir>: keep the written files as seeds for the structured page mutator / reader target.
        if (Environment.GetEnvironmentVariable("PLANK_BSA1_DUMP") is { Length: > 0 } dump)
            File.WriteAllBytes(Path.Combine(dump, $"bsa1-{Convert.ToHexStringLower(System.Security.Cryptography.SHA1.HashData(bytes))[..12]}.parquet"), bytes);
        using var reader = Schema.CreateReader(new MemoryStream(bytes, writable: false));
        if (reader.RowGroups.Count != groups)
            Fail($"{reader.RowGroups.Count} row groups read, {groups} written ({where})");
        for (var g = 0; g < groups; g++)
        {
            var group = reader.RowGroups[g];
            var w = written[g];
            Required(group, 0, (long[])w[0], where);
            Optional(group, 1, (double?[])w[1], where);
            Required(group, 2, (int[])w[2], where);
            Optional(group, 3, (float?[])w[3], where);
            Optional(group, 4, (DateTime?[])w[4], where);
            Required(group, 5, (double[])w[5], where);
            Optional(group, 6, (float?[])w[6], where);
            Optional(group, 7, (double?[])w[7], where);
            Required(group, 8, (double[])w[8], where);
        }

        // Every ALP page through the independent specification decoder (ReferenceAlp): no other reader supports ALP.
        if (Environment.GetEnvironmentVariable("PLANK_BSA1_BSS_ONLY") != "1")
        {
            using var physical = new Plank.Reading.Physical.ParquetFileReader();
            physical.Reset(new Plank.Reading.MemoryReadSource(bytes));
            for (var g = 0; g < groups; g++)
            {
                var w = written[g];
                SpecAlp(physical, g, 5, true, ((double[])w[5]).Select(v => (ulong)BitConverter.DoubleToInt64Bits(v)), where);
                SpecAlp(physical, g, 6, false, ((float?[])w[6]).Where(v => v.HasValue).Select(v => (ulong)(uint)BitConverter.SingleToInt32Bits(v!.Value)), where);
                SpecAlp(physical, g, 7, true, ((double?[])w[7]).Where(v => v.HasValue).Select(v => (ulong)BitConverter.DoubleToInt64Bits(v!.Value)), where);
            }
        }
    }

    static long _specAlpPages, _specAlpValues, _nonAlpPages;

    static void SpecAlp(Plank.Reading.Physical.ParquetFileReader physical, int g, int column, bool isDouble,
        IEnumerable<ulong> present, string where)
    {
        var decoded = new List<ulong>();
        var allAlp = true;
        using var cursor = physical.OpenPages(g, column);
        while (cursor.MoveNext())
        {
            var header = cursor.CurrentHeader;
            if (header.Type is not (Plank.Reading.PageHeaderType.DataPage or Plank.Reading.PageHeaderType.DataPageV2))
                continue;
            if (header.Encoding != EncodingKind.Alp)
            {
                allAlp = false;
                _nonAlpPages++;
                continue;
            }
            var payload = cursor.CurrentPayload;
            int skip;
            if (header.Type == Plank.Reading.PageHeaderType.DataPageV2)
                skip = checked((int)(header.RepetitionLevelsByteLength + header.DefinitionLevelsByteLength));
            else
                skip = Schema.LeafColumns[column].MaxDefinitionLevel > 0
                    ? 4 + System.Buffers.Binary.BinaryPrimitives.ReadInt32LittleEndian(payload)
                    : 0;
            ulong[] values;
            try
            {
                values = ReferenceAlp.Decode(payload[skip..], isDouble);
            }
            catch (ReferenceAlp.AlpSpecException e)
            {
                Fail($"column {Schema.LeafColumns[column].Path} group {g}: Plank wrote an ALP page the specification decoder rejects: {e.Message} ({where})");
                return;
            }
            _specAlpPages++;
            decoded.AddRange(values);
        }
        if (!allAlp)
            return;
        var want = present.ToList();
        _specAlpValues += decoded.Count;
        if (decoded.Count != want.Count)
            Fail($"column {Schema.LeafColumns[column].Path} group {g}: specification decoder reads {decoded.Count} values, {want.Count} written ({where})");
        for (var i = 0; i < want.Count; i++)
            if (decoded[i] != want[i])
                Fail($"column {Schema.LeafColumns[column].Path} group {g}: specification decoder value {i} is 0x{decoded[i]:X}, written 0x{want[i]:X} ({where})");
    }

    static bool Same<T>(T a, T b) => (a, b) switch
    {
        (double x, double y) => BitConverter.DoubleToInt64Bits(x) == BitConverter.DoubleToInt64Bits(y),
        (float x, float y) => BitConverter.SingleToInt32Bits(x) == BitConverter.SingleToInt32Bits(y),
        _ => EqualityComparer<T>.Default.Equals(a, b),
    };

    static void Compare<T>(List<T> actual, IReadOnlyList<T> want, string path, int column, string where)
    {
        _values += actual.Count;
        if (actual.Count != want.Count)
            Fail($"column {Schema.LeafColumns[column].Path} via {path}: {actual.Count} values, wrote {want.Count} ({where})");
        for (var i = 0; i < want.Count; i++)
            if (!Same(actual[i], want[i]))
                Fail($"column {Schema.LeafColumns[column].Path} via {path}: value {i} is {actual[i]}, wrote {want[i]} ({where})");
    }

    static void Required<T>(RowGroup group, int column, T[] want, string where) where T : struct
    {
        var flat = new List<T>();
        foreach (var buffer in group.Column<T>(column))
            flat.AddRange(buffer.Values.ToArray());
        Compare(flat, want, "Column<T>", column, where);

        var nullable = new List<T?>();
        foreach (var buffer in group.Column<T?>(column))
            nullable.AddRange(buffer.Values.ToArray());
        Compare(nullable.Select(v => v ?? throw new InvalidOperationException("BSA1: null in a required column")).ToList(), want, "Column<T?>", column, where);

        var nested = new List<T>();
        foreach (var buffer in group.NestedColumn<T>(column))
            nested.AddRange(buffer.Values.Values.ToArray());
        Compare(nested, want, "NestedColumn<T>", column, where);
    }

    static void Optional<T>(RowGroup group, int column, T?[] want, string where) where T : struct
    {
        var nullable = new List<T?>();
        foreach (var buffer in group.Column<T?>(column))
            nullable.AddRange(buffer.Values.ToArray());
        Compare(nullable, want, "Column<T?>", column, where);

        var present = want.Where(v => v.HasValue).Select(v => v!.Value).ToList();
        var nested = new List<T>();
        var definitions = 0;
        foreach (var buffer in group.NestedColumn<T>(column))
        {
            nested.AddRange(buffer.Values.Values.ToArray());
            definitions += buffer.DefinitionLevels.Length;
        }
        if (definitions != want.Length)
            Fail($"column {Schema.LeafColumns[column].Path} via NestedColumn<T>: {definitions} levels, wrote {want.Length} rows ({where})");
        Compare(nested, present, "NestedColumn<T> (present values)", column, where);
    }
}
