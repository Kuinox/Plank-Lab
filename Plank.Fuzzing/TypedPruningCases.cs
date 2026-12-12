using System.Buffers.Binary;
using System.Collections.Immutable;
using System.Numerics;
using System.Text;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Reading.Physical;
using Plank.Schema;
using Plank.Writing;
using PlankSchema = Plank.Schema.ParquetSchema;
using RowGroup = Plank.Reading.Logical.RowGroup;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xD2 "PTY1" (agent sweep, round 2): typed pruning oracle. PRN1 covers INT64/BYTE_ARRAY; this route covers every
/// ordered physical/logical layout a user prunes on: INT32/INT64 signed and unsigned (8/16/32/64), FLOAT/DOUBLE with
/// NaN/+-0/+-Inf, FLOAT16, DECIMAL in all four layouts, DATE, TIME (ms/us/ns), TIMESTAMP (ms/us/ns, UTC or local), UUID,
/// FLBA, STRING (long values for the #291 truncated bounds), BYTE_ARRAY and BOOLEAN. Each file has page indexes (drawn),
/// statistics and Bloom filters, small pages and several row groups; then, for probes placed exactly at, just inside and
/// just outside the min/max of every page and row group (plus NaN, -0, +0, nulls), with = &lt; &lt;= &gt; &gt;= is-null
/// is-not-null is-NaN:
/// <list type="bullet">
/// <item>row-group pruning from the chunk statistics never skips a row group holding a matching row;</item>
/// <item>a <see cref="ParquetPagePruner"/> built from the page statistics the callback receives (min/max with the column's
///   type-defined order, exact or truncated, null_count, IsNullPage) never skips a page holding a matching row: the pruned
///   scan returns every matching row of the unpruned scan, and with an offset index no skipped page range holds one;</item>
/// <item>the Bloom filter is never false-negative through the typed <c>MightContain</c> overload a user would call for the
///   written CLR value (byte/ushort/uint/ulong/int/long/float/double/Guid/bytes, -0 for +0) nor through the span overload
///   with the value's plain encoding;</item>
/// <item>the same on the output of the merger (2-3 files) and of the appender (with and without AppendToLatestRowGroup),
///   whose metadata also goes through FullValueOracle.VerifyWritten (statistics/page index/bloom vs Arrow values).</item>
/// </list>
/// The pruning rules are the ones the specification allows a reader to apply; a file Plank writes must make them safe.
/// </summary>
internal static class TypedPruningCases
{
    internal const byte Marker = 0xD2;
    internal static ReadOnlySpan<byte> Magic => "PTY1"u8;

    static long _runs, _files, _probes, _pagesSkipped, _groupsSkipped, _bloomChecks, _rowsMatched;

    static TypedPruningCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"PTY1 runs={_runs} files={_files} probes={_probes} pagesSkipped={_pagesSkipped} groupsSkipped={_groupsSkipped} bloomChecks={_bloomChecks} matchedRows={_rowsMatched}");
    }

    internal sealed class Cur(ReadOnlySpan<byte> data)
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
        public long Long() => ((long)Int(0, int.MaxValue) << 32) ^ Int(0, int.MaxValue) ^ ((long)Byte() << 62);
        public bool Bool() => (Byte() & 1) != 0;
        public T Pick<T>(params T[] choices) => choices[Int(0, choices.Length)];
    }

    sealed class PtyException(string message) : InvalidOperationException(message);

    // ---- the cases --------------------------------------------------------------------------------------------------

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var c = new Cur(data);
        var kind = c.Int(0, 26);
        var optional = c.Int(0, 3) != 0;
        var s = new Settings(c);
        switch (kind)
        {
            case 0: Struct(c, s, "int32", ParquetPhysicalType.Int32, null, 0, optional, () => IntEdge(c, int.MinValue, int.MaxValue), (b, v) => b.MightContain(v), Ints); break;
            // INT(8/16, signed) are written from int (Plank's documented CLR types have no sbyte/short).
            case 1: Struct(c, s, "int8", ParquetPhysicalType.Int32, new LogicalType.Int(8, true), 0, optional, () => IntEdge(c, sbyte.MinValue, sbyte.MaxValue), (b, v) => b.MightContain(v), Ints); break;
            case 2: Struct(c, s, "int16", ParquetPhysicalType.Int32, new LogicalType.Int(16, true), 0, optional, () => IntEdge(c, short.MinValue, short.MaxValue), (b, v) => b.MightContain(v), Ints); break;
            case 3: Struct(c, s, "uint8", ParquetPhysicalType.Int32, new LogicalType.Int(8, false), 0, optional, () => (byte)IntEdge(c, 0, byte.MaxValue), (b, v) => b.MightContain(v), Ints); break;
            case 4: Struct(c, s, "uint16", ParquetPhysicalType.Int32, new LogicalType.Int(16, false), 0, optional, () => (ushort)IntEdge(c, 0, ushort.MaxValue), (b, v) => b.MightContain(v), Ints); break;
            case 5: Struct(c, s, "uint32", ParquetPhysicalType.Int32, new LogicalType.Int(32, false), 0, optional, () => unchecked((uint)IntEdge(c, int.MinValue, int.MaxValue)), (b, v) => b.MightContain(v), Ints); break;
            case 6: Struct(c, s, "int64", ParquetPhysicalType.Int64, null, 0, optional, () => LongEdge(c), (b, v) => b.MightContain(v), Ints); break;
            case 7: Struct(c, s, "uint64", ParquetPhysicalType.Int64, new LogicalType.Int(64, false), 0, optional, () => unchecked((ulong)LongEdge(c)), (b, v) => b.MightContain(v), Ints); break;
            case 8: Struct(c, s, "float", ParquetPhysicalType.Float, null, 0, optional, () => FloatEdge(c), (b, v) => b.MightContain(v) && (v != 0 || b.MightContain(-v)), Floats); break;
            case 9: Struct(c, s, "double", ParquetPhysicalType.Double, null, 0, optional, () => DoubleEdge(c), (b, v) => b.MightContain(v) && (v != 0 || b.MightContain(-v)), Doubles); break;
            // FLOAT16 is written as its 2 little-endian bytes (no Half CLR type in Plank's writer).
            case 10: Ref(c, s, "float16", ParquetPhysicalType.FixedLenByteArray, new LogicalType.Float16(), 2, optional, () =>
                {
                    var b = new byte[2];
                    BinaryPrimitives.WriteHalfLittleEndian(b, (Half)FloatEdge(c));
                    return b;
                }, (b, v) => b.MightContain(v), Flba); break;
            case 11: DecimalCase(c, s, optional, ParquetPhysicalType.Int32); break;
            case 12: DecimalCase(c, s, optional, ParquetPhysicalType.Int64); break;
            case 13: DecimalCase(c, s, optional, ParquetPhysicalType.FixedLenByteArray); break;
            case 14: DecimalCase(c, s, optional, ParquetPhysicalType.ByteArray); break;
            case 15: Struct(c, s, "date", ParquetPhysicalType.Int32, new LogicalType.Date(), 0, optional,
                () => DateOnly.FromDayNumber(c.Int(0, 5) switch { 0 => 0, 1 => 3_652_058, 2 => 719_162, 3 => 719_161 + c.Int(0, 3), _ => c.Int(0, 3_652_059) }),
                (b, v) => b.MightContain(v.DayNumber - 719_162), Ints); break;
            case 16:
            case 17:
            {
                var unit = kind == 16 ? TimeUnit.Millis : c.Pick(TimeUnit.Micros, TimeUnit.Nanos);
                var physical = unit == TimeUnit.Millis ? ParquetPhysicalType.Int32 : ParquetPhysicalType.Int64;
                var u = unit switch { TimeUnit.Millis => TimeSpan.TicksPerMillisecond, TimeUnit.Micros => 10L, _ => 1L };
                var units = TimeSpan.TicksPerDay / u;
                Struct(c, s, $"time-{unit}", physical, new LogicalType.Time(unit, c.Bool()), 0, optional,
                    () => new TimeOnly(c.Int(0, 4) switch { 0 => 0, 1 => units - 1, _ => (c.Long() & long.MaxValue) % units } * u),
                    null, physical == ParquetPhysicalType.Int32 ? Ints : Ints);
                break;
            }
            case 18:
            {
                var unit = c.Pick(TimeUnit.Millis, TimeUnit.Micros, TimeUnit.Nanos);
                var utc = c.Bool();
                var u = unit switch { TimeUnit.Millis => TimeSpan.TicksPerMillisecond, TimeUnit.Micros => 10L, _ => 1L };
                // Nanos: the long range covers 1677..2262; keep inside it.
                long lo = unit == TimeUnit.Nanos ? new DateTime(1678, 1, 1).Ticks : DateTime.MinValue.Ticks;
                long hi = unit == TimeUnit.Nanos ? new DateTime(2262, 1, 1).Ticks : DateTime.MaxValue.Ticks;
                Struct(c, s, $"timestamp-{unit}-utc={utc}", ParquetPhysicalType.Int64, new LogicalType.Timestamp(unit, utc), 0, optional,
                    () =>
                    {
                        var t = c.Int(0, 5) switch
                        {
                            0 => lo,
                            1 => hi - hi % u,
                            2 => DateTime.UnixEpoch.Ticks + c.Int(-3, 4) * u,
                            _ => lo + (long)((ulong)(c.Long() & long.MaxValue) % (ulong)(hi - lo))
                        };
                        t -= (t - DateTime.UnixEpoch.Ticks) % u;
                        if (t < lo) t += u;
                        return new DateTime(t, utc ? DateTimeKind.Utc : DateTimeKind.Unspecified);
                    },
                    null, Ints);
                break;
            }
            case 19: Struct(c, s, "uuid", ParquetPhysicalType.FixedLenByteArray, new LogicalType.Uuid(), 16, optional, () => GuidEdge(c),
                (b, v) => b.MightContain(v), Flba); break;
            case 20:
            {
                var length = c.Pick(1, 2, 3, 8, 16, 33);
                Ref(c, s, $"flba{length}", ParquetPhysicalType.FixedLenByteArray, null, (uint)length, optional,
                    () => BytesEdge(c, length, length), (b, v) => b.MightContain(v), Flba);
                break;
            }
            case 21:
            case 22:
                Ref(c, s, "string", ParquetPhysicalType.ByteArray, new LogicalType.String(), 0, optional,
                    () => StringEdge(c), (b, v) => b.MightContain(Encoding.UTF8.GetBytes(v)), Binary);
                break;
            case 23:
                Ref(c, s, "binary", ParquetPhysicalType.ByteArray, null, 0, optional,
                    () => BytesEdge(c, 0, c.Pick(1, 4, 40, 5000)), (b, v) => b.MightContain(v), Binary);
                break;
            case 24: Struct(c, s, "bool", ParquetPhysicalType.Boolean, null, 0, optional, () => c.Bool(), null, [EncodingKind.Plain, EncodingKind.Rle]); break;
            default:
                // a string column whose values share long prefixes around the 4096-byte truncation limit (#291)
                Ref(c, s, "string-long", ParquetPhysicalType.ByteArray, new LogicalType.String(), 0, optional,
                    () => new string('p', c.Pick(4094, 4095, 4096, 4097, 5000)) + (char)('a' + c.Int(0, 3)) + (c.Bool() ? "é" : ""),
                    (b, v) => b.MightContain(Encoding.UTF8.GetBytes(v)), Binary);
                break;
        }
    }

    static readonly EncodingKind[] Ints = [EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaBinaryPacked, EncodingKind.ByteStreamSplit];
    static readonly EncodingKind[] Floats = [EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.ByteStreamSplit, EncodingKind.Alp];
    static readonly EncodingKind[] Doubles = Floats;
    static readonly EncodingKind[] Flba = [EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.ByteStreamSplit];
    static readonly EncodingKind[] Binary = [EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaLengthByteArray, EncodingKind.DeltaByteArray];

    static void DecimalCase(Cur c, Settings s, bool optional, ParquetPhysicalType physical)
    {
        var precision = physical switch { ParquetPhysicalType.Int32 => c.Int(1, 10), ParquetPhysicalType.Int64 => c.Int(10, 19), _ => c.Int(1, 29) };
        var scale = c.Int(0, Math.Min(precision, 28) + 1);
        var typeLength = physical == ParquetPhysicalType.FixedLenByteArray
            ? (uint)Math.Max(1, (int)Math.Ceiling((precision * 3.3219280948873626 + 1) / 8d)) + c.Pick(0u, 0u, 1u, 4u)
            : 0u;
        var digits = Math.Min(precision, 18);
        var limit = (long)Math.Pow(10, digits) - 1;
        var factor = 1m;
        for (var i = 0; i < scale; i++) factor *= 10m;
        Struct(c, s, $"decimal-{physical}-p{precision}-s{scale}-l{typeLength}", physical, new LogicalType.Decimal(precision, scale), typeLength, optional,
            () =>
            {
                var unscaled = c.Int(0, 5) switch { 0 => limit, 1 => -limit, 2 => c.Int(-2, 3), _ => c.Long() % (limit + 1) };
                return unscaled / factor;
            },
            null, physical is ParquetPhysicalType.Int32 or ParquetPhysicalType.Int64 ? Ints : physical == ParquetPhysicalType.FixedLenByteArray ? Flba
                // BYTE_ARRAY DECIMAL with DELTA_LENGTH_BYTE_ARRAY / DELTA_BYTE_ARRAY: the column is accepted but Serialize(decimal[])
                // throws (open finding, fuzz/repros/decimal-bytearray-delta-encodings); not drawn so it cannot mask others.
                : [EncodingKind.Plain, EncodingKind.RleDictionary]);
    }

    sealed class Settings
    {
        public readonly int Rows, Groups, Files;
        public readonly uint PageBytes;
        public readonly bool Indexes, Bloom;
        public readonly CompressionKind Compression;
        public readonly ParquetDataPageVersion Version;
        public readonly int Pattern, NullEvery;
        public readonly bool NullRuns;
        public readonly int Post; // 0 plain, 1 merger, 2 appender, 3 appender latest row group
        public Settings(Cur c)
        {
            Rows = c.Pick(1, 2, 5, 40, 200, 700, 2000);
            Groups = Math.Min(Rows, c.Int(1, 5));
            PageBytes = c.Pick(16u, 64u, 200u, 1024u, 8192u);
            Indexes = c.Int(0, 4) != 0;
            Bloom = c.Int(0, 4) != 0;
            Compression = c.Pick(CompressionKind.None, CompressionKind.Snappy, CompressionKind.Zstd, CompressionKind.Gzip);
            Version = c.Bool() ? ParquetDataPageVersion.V1 : ParquetDataPageVersion.V2;
            Pattern = c.Int(0, 5); // random, ascending, descending, few distinct, runs
            NullEvery = c.Pick(2, 3, 7, 50);
            NullRuns = c.Int(0, 3) == 0;
            Post = c.Int(0, 4);
            Files = 2 + c.Int(0, 2);
        }
    }

    // ---- value generators (boundary heavy) -----------------------------------------------------------------------------

    static int IntEdge(Cur c, int min, int max) => c.Int(0, 7) switch
    {
        0 => min,
        1 => max,
        2 => 0,
        3 => Math.Clamp(c.Int(-2, 3), min, max),
        4 => Math.Clamp(min + c.Int(0, 3), min, max),
        5 => Math.Clamp(max - c.Int(0, 3), min, max),
        _ => (int)(min + (long)((ulong)(uint)c.Int(0, int.MaxValue) * 2 % ((ulong)((long)max - min) + 1)))
    };

    static long LongEdge(Cur c) => c.Int(0, 7) switch
    {
        0 => long.MinValue,
        1 => long.MaxValue,
        2 => 0,
        3 => c.Int(-2, 3),
        4 => int.MaxValue + (long)c.Int(-1, 2),
        5 => int.MinValue + (long)c.Int(-1, 2),
        _ => c.Long() * (c.Bool() ? 1 : -1)
    };

    static float FloatEdge(Cur c) => c.Int(0, 12) switch
    {
        0 => float.NaN,
        1 => 0f,
        2 => -0f,
        3 => float.PositiveInfinity,
        4 => float.NegativeInfinity,
        5 => float.MaxValue,
        6 => float.MinValue,
        7 => float.Epsilon,
        8 => -float.Epsilon,
        _ => (c.Int(-1000, 1000) / (float)c.Pick(1, 3, 7, 1024))
    };

    static double DoubleEdge(Cur c) => c.Int(0, 12) switch
    {
        0 => double.NaN,
        1 => 0d,
        2 => -0d,
        3 => double.PositiveInfinity,
        4 => double.NegativeInfinity,
        5 => double.MaxValue,
        6 => double.MinValue,
        7 => double.Epsilon,
        8 => -double.Epsilon,
        _ => c.Int(-100000, 100000) / (double)c.Pick(1, 3, 7, 1 << 20)
    };

    static Guid GuidEdge(Cur c)
    {
        var bytes = new byte[16];
        var mode = c.Int(0, 4);
        for (var i = 0; i < 16; i++)
            bytes[i] = mode switch { 0 => 0, 1 => 0xFF, 2 => (byte)(i == 15 ? c.Int(0, 3) : 0x80), _ => c.Byte() };
        return new Guid(bytes, bigEndian: true);
    }

    static byte[] BytesEdge(Cur c, int minLength, int maxLength)
    {
        var length = minLength == maxLength ? minLength : c.Int(minLength, maxLength + 1);
        var mode = c.Int(0, 5);
        var v = new byte[length];
        for (var i = 0; i < length; i++)
            v[i] = mode switch { 0 => 0, 1 => 0xFF, 2 => (byte)(i == length - 1 ? c.Int(0, 3) : 0x7F), 3 => (byte)(0x41 + c.Int(0, 3)), _ => c.Byte() };
        return v;
    }

    static string StringEdge(Cur c) => c.Int(0, 7) switch
    {
        0 => "",
        1 => "a",
        2 => "a\0",
        3 => "ÿÿ",
        4 => "￿",
        5 => new string('z', c.Int(1, 50)),
        _ => "k" + c.Int(0, 1000).ToString(System.Globalization.CultureInfo.InvariantCulture)
    };

    // ---- writing ------------------------------------------------------------------------------------------------------

    static void Struct<T>(Cur c, Settings s, string name, ParquetPhysicalType physical, LogicalType? logical, uint typeLength,
        bool optional, Func<T> gen, Func<ParquetBloomFilter, T, bool>? bloom, EncodingKind[] encodings) where T : struct
    {
        if (optional)
            Run<T?>(c, s, name, physical, logical, typeLength, true, () => gen(), bloom is null ? null : (b, v) => bloom(b, v!.Value), encodings);
        else
            Run(c, s, name, physical, logical, typeLength, false, gen, bloom, encodings);
    }

    static void Ref<T>(Cur c, Settings s, string name, ParquetPhysicalType physical, LogicalType? logical, uint typeLength,
        bool optional, Func<T> gen, Func<ParquetBloomFilter, T, bool>? bloom, EncodingKind[] encodings) where T : class
        => Run(c, s, name, physical, logical, typeLength, optional, gen, bloom is null ? null : (b, v) => bloom(b, v!), encodings);

    static void Run<T>(Cur c, Settings s, string name, ParquetPhysicalType physical, LogicalType? logical, uint typeLength,
        bool optional, Func<T> gen, Func<ParquetBloomFilter, T, bool>? bloom, EncodingKind[] encodings)
    {
        var encoding = c.Pick(encodings);
        var bloomOn = s.Bloom && physical != ParquetPhysicalType.Boolean;
        var definition = ColumnDefinition.Leaf("v", physical,
            new ColumnOptions(optional ? ParquetRepetition.Optional : ParquetRepetition.Required, ImmutableArray.Create(encoding), typeLength,
                bloomFilter: bloomOn ? ParquetBloomFilterOptions.Default : null), logical);
        var schema = new PlankSchema([definition]);
        var options = new ParquetWriterOptions
        {
            Compression = s.Compression,
            DataPageVersion = s.Version,
            TargetDataPageSizeBytes = s.PageBytes,
            WritePageIndexes = s.Indexes,
        };
        var what = $"PTY1 {name} optional={optional} {encoding} rows={s.Rows} groups={s.Groups} page={s.PageBytes} idx={s.Indexes} bloom={bloomOn} {s.Compression} {s.Version} pattern={s.Pattern} post={s.Post}";

        T[] Values(int rows)
        {
            var pool = new T[s.Pattern == 3 ? Math.Max(1, c.Int(1, 4)) : 0];
            for (var i = 0; i < pool.Length; i++) pool[i] = gen();
            var v = new T[rows];
            var run = default(T)!;
            for (var i = 0; i < rows; i++)
            {
                v[i] = s.Pattern switch
                {
                    3 => pool[c.Int(0, pool.Length)],
                    4 => i % 17 == 0 ? (run = gen()) : run,
                    _ => gen()
                };
                if (optional && (s.NullRuns ? (i / s.NullEvery) % 2 == 1 : i % s.NullEvery == s.NullEvery - 1))
                    v[i] = default!;
            }
            if (s.Pattern is 1 or 2)
            {
                // sort the present values in physical order: ascending/descending pages (boundary_order)
                var present = v.Where(static x => x is not null).ToArray();
                Array.Sort(present, Comparer<T>.Create(static (a, b) => ComparePhysicalClr(a, b)));
                if (s.Pattern == 2) Array.Reverse(present);
                for (int i = 0, k = 0; i < v.Length; i++)
                    if (v[i] is not null) v[i] = present[k++];
            }
            return v;
        }

        byte[] Write(T[] values, int groups)
        {
            using var stream = new MemoryStream();
            using (var writer = schema.CreateWriter(stream, options))
            {
                foreach (var slice in Slices(c, values, groups))
                {
                    var rg = writer.StartRowGroup();
                    var column = rg.CreateSerializedColumn<T>(schema.LeafColumns[0]);
                    column.Serialize(slice);
                    rg.Write(column);
                }
                writer.CloseFile();
            }
            return stream.ToArray();
        }

        var first = Values(s.Rows);
        byte[] file;
        try
        {
            file = Write(first, s.Groups);
        }
        catch (NotSupportedException error) when (encoding != EncodingKind.Plain)
        {
            RouteEvidence.Hit($"pty1.{name}.{encoding}.unsupported");
            _ = error;
            return;
        }

        var all = new List<T>(first);
        switch (s.Post)
        {
            case 1:
            {
                using var destination = new PlankMergerFuzzTarget.MemoryReadWriteSource();
                var merger = schema.CreateMerger(new MemoryReadSource(file), destination, new ParquetMergeOptions());
                for (var f = 1; f < s.Files; f++)
                {
                    var more = Values(Math.Max(1, s.Rows / 2));
                    merger.AppendFile(new MemoryReadSource(Write(more, Math.Max(1, s.Groups / 2))));
                    all.AddRange(more);
                }
                merger.CloseFile();
                file = destination.ToArray();
                what += $" merged={s.Files}";
                break;
            }
            case 2:
            case 3:
            {
                var more = Values(Math.Max(1, s.Rows / 2));
                var stream = new MemoryStream();
                stream.Write(file);
                stream.Position = 0;
                using (var appender = schema.CreateAppender(stream, new ParquetAppendOptions
                       {
                           AppendToLatestRowGroup = s.Post == 3,
                           WriterOptions = options
                       }))
                {
                    var rg = appender.StartRowGroup();
                    var column = rg.CreateSerializedColumn<T>(schema.LeafColumns[0]);
                    column.Serialize(more);
                    rg.Write(column);
                    appender.CloseFile();
                }
                file = stream.ToArray();
                all.AddRange(more);
                what += s.Post == 3 ? " appended-latest" : " appended";
                break;
            }
        }

        _files++;
        if (Keep is { } keep)
        {
            // PLANK_PTY1_KEEP=<dir>: keep every written file for the pyarrow filter cross-check (fuzz/tools/pty1-pyarrow.py).
            Directory.CreateDirectory(keep);
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(file))[..16];
            File.WriteAllBytes(Path.Combine(keep, $"{name}-{hash}.parquet"), file);
        }
        FullValueOracle.VerifyWritten(file); // statistics / page index / bloom vs Arrow-decoded values, on every output
        Check(c, what, file, all, bloom, optional);
    }

    static IEnumerable<T[]> Slices<T>(Cur c, T[] values, int groups)
    {
        var cuts = new SortedSet<int> { 0, values.Length };
        for (var a = 0; a < 64 && cuts.Count < groups + 1; a++)
            cuts.Add(c.Int(1, Math.Max(2, values.Length)));
        var b = cuts.Where(x => x <= values.Length).ToArray();
        for (var i = 0; i + 1 < b.Length; i++)
            yield return values[b[i]..b[i + 1]];
    }

    // Sorting helper for ascending/descending patterns (physical order is checked by the oracle; this only shapes data).
    static int ComparePhysicalClr<T>(T a, T b) => a switch
    {
        string x => string.CompareOrdinal(x, (string)(object)b!),
        byte[] x => x.AsSpan().SequenceCompareTo((byte[])(object)b!),
        Guid x => x.ToByteArray(bigEndian: true).AsSpan().SequenceCompareTo(((Guid)(object)b!).ToByteArray(bigEndian: true)),
        float x when float.IsNaN(x) => 1,
        double x when double.IsNaN(x) => 1,
        IComparable x => x.CompareTo(b),
        _ => 0
    };

    // ---- the oracle -------------------------------------------------------------------------------------------------

    enum Op { Eq, Lt, Le, Gt, Ge, IsNull, NotNull, IsNaN }

    readonly record struct Probe(Op Op, byte[]? Value);

    sealed record PageDecision(int Group, int Ordinal, ulong? First, ulong? Count, bool Kept, string Stats);

    static void Check<T>(Cur c, string what, byte[] file, List<T> expected, Func<ParquetBloomFilter, T, bool>? bloom, bool optional)
    {
        using var reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(file));
        var leaf = reader.Schema.LeafColumns[0];
        var order = FullValueOracle.Order.For(leaf);
        var physical = leaf.PhysicalType;

        // Unpruned physical scan.
        var plain = new List<byte[]?[]>();
        var total = 0;
        for (var g = 0; g < reader.RowGroups.Count; g++)
        {
            plain.Add(ReadPhysical(reader.RowGroups[g], leaf));
            total += plain[g].Length;
        }
        if (total != expected.Count)
            throw new PtyException($"{what}: read {total} rows, wrote {expected.Count}.");
        for (var g = 0; g < reader.RowGroups.Count; g++)
        {
            var nested = ReadPhysicalNested(reader.RowGroups[g], leaf);
            if (nested.Length != plain[g].Length)
                throw new PtyException($"{what}: row group {g}: NestedColumn returned {nested.Length} rows, Column {plain[g].Length}.");
            for (var r = 0; r < nested.Length; r++)
                if (!(nested[r] is null ? plain[g][r] is null : plain[g][r] is { } x && x.AsSpan().SequenceEqual(nested[r])))
                    throw new PtyException($"{what}: row group {g} row {r}: NestedColumn {Show(order, nested[r])} != Column {Show(order, plain[g][r])}.");
        }

        // Typed Bloom overloads and the span overload: never false-negative for a value present in the row group.
        var offset = 0;
        for (var g = 0; g < reader.RowGroups.Count; g++)
        {
            var meta = reader.RowGroups[g].GetColumnMetadata(leaf);
            if (meta.HasBloomFilter)
            {
                using var filter = meta.OpenBloomFilter();
                for (var r = 0; r < plain[g].Length; r++)
                {
                    var value = expected[offset + r];
                    if (value is null || plain[g][r] is not { } bytes)
                        continue;
                    _bloomChecks++;
                    if (bloom is not null && !bloom(filter, value))
                        throw new PtyException($"{what}: row group {g} row {r}: typed MightContain({value} : {typeof(T).Name}) is false for a value the row group holds.");
                    if (!(IsFloatingZeroOrNaN(physical, bytes)) && !filter.MightContain(bytes))
                        throw new PtyException($"{what}: row group {g} row {r}: MightContain(plain bytes {Convert.ToHexString(bytes)}) is false for a value the row group holds.");
                }
            }
            offset += plain[g].Length;
        }

        // Probes: at, just inside and just outside every page / row-group bound, plus the special values.
        var probes = new List<Probe> { new(Op.IsNull, null), new(Op.NotNull, null) };
        var candidates = new List<byte[]>();
        for (var g = 0; g < reader.RowGroups.Count; g++)
        {
            var st = reader.RowGroups[g].GetColumnMetadata(leaf).Statistics;
            if (st.HasMinimum) candidates.Add(st.Minimum.ToArray());
            if (st.HasMaximum) candidates.Add(st.Maximum.ToArray());
            using var pages = reader.RowGroups[g].GetColumnMetadata(leaf).OpenPages();
            for (var i = 0; i < pages.Count; i++)
            {
                var ps = pages[i].Statistics;
                if (ps.HasMinimum) candidates.Add(ps.Minimum.ToArray());
                if (ps.HasMaximum) candidates.Add(ps.Maximum.ToArray());
            }
        }
        foreach (var row in plain.SelectMany(static x => x))
            if (row is not null && c.Int(0, 8) == 0)
                candidates.Add(row);
        if (physical == ParquetPhysicalType.Float) { candidates.Add(F(0f)); candidates.Add(F(-0f)); candidates.Add(F(float.NaN)); }
        if (physical == ParquetPhysicalType.Double) { candidates.Add(D(0d)); candidates.Add(D(-0d)); candidates.Add(D(double.NaN)); }
        var distinct = candidates.Where(v => order is null || order.IsWellFormed(v)).DistinctBy(Convert.ToHexString).ToList();
        if (order is not null)
        {
            var budget = c.Pick(6, 12, 24);
            for (var k = 0; k < budget && distinct.Count > 0; k++)
            {
                var basis = distinct[c.Int(0, distinct.Count)];
                var nudged = c.Int(0, 3) switch { 0 => basis, 1 => Nudge(leaf, basis, +1), _ => Nudge(leaf, basis, -1) };
                if (nudged is null || !order.IsWellFormed(nudged))
                    continue;
                var op = IsNaN(physical, nudged) ? Op.IsNaN : c.Pick(Op.Eq, Op.Eq, Op.Lt, Op.Le, Op.Gt, Op.Ge);
                probes.Add(new Probe(op, nudged));
            }
        }

        foreach (var probe in probes)
        {
            _probes++;
            var label = $"{what} probe {probe.Op} {(probe.Value is null ? "-" : order?.Show(probe.Value) ?? Convert.ToHexString(probe.Value))}";

            // Row-group level, chunk statistics.
            for (var g = 0; g < reader.RowGroups.Count; g++)
            {
                var meta = reader.RowGroups[g].GetColumnMetadata(leaf);
                var st = meta.Statistics;
                var all = (long)reader.RowGroups[g].RowCount;
                if (CanSkip(probe, order, physical, st.HasMinimum ? st.Minimum : default, st.HasMinimum, st.HasMaximum ? st.Maximum : default,
                        st.HasMaximum, st.NullCount, st.NullCount is { } n && n == all && all > 0, optional))
                {
                    _groupsSkipped++;
                    var hit = Array.FindIndex(plain[g], v => Matches(probe, order, physical, v));
                    if (hit >= 0)
                        throw new PtyException($"{label}: row group {g} would be skipped by its chunk statistics ({Describe(order, st)}) but row {hit} = {Show(order, plain[g][hit])} matches.");
                }
            }

            // Page level, through the pruner callback.
            var decisions = new List<PageDecision>();
            ParquetPagePruner pruner = (in ParquetDataPageMetadata page) =>
            {
                var st = page.Statistics;
                var skip = page.IsNullPage == true && probe.Op != Op.IsNull
                    || CanSkip(probe, order, physical, st.HasMinimum ? st.Minimum : default, st.HasMinimum, st.HasMaximum ? st.Maximum : default,
                        st.HasMaximum, st.NullCount, page.IsNullPage == true, optional);
                lock (decisions)
                    decisions.Add(new PageDecision(page.RowGroupIndex, page.PageOrdinal, page.FirstRowIndex, page.RowCount, !skip,
                        $"{Describe(order, st)} nullPage={page.IsNullPage}"));
                return !skip;
            };
            using var pruned = new ParquetReader();
            pruned.Reset(new MemoryReadSource(file), pruner);
            var viaNested = c.Bool();
            for (var g = 0; g < pruned.RowGroups.Count; g++)
            {
                var got = viaNested ? ReadPhysicalNested(pruned.RowGroups[g], pruned.Schema.LeafColumns[0])
                    : ReadPhysical(pruned.RowGroups[g], pruned.Schema.LeafColumns[0]);
                var want = plain[g].Count(v => Matches(probe, order, physical, v));
                var have = got.Count(v => Matches(probe, order, physical, v));
                _rowsMatched += want;
                var groupDecisions = decisions.Where(d => d.Group == g).OrderBy(static d => d.Ordinal).ToList();
                foreach (var d in groupDecisions)
                {
                    if (d.Kept) continue;
                    _pagesSkipped++;
                    if (d.First is { } f && d.Count is { } n)
                        for (var r = (int)f; r < (int)(f + n) && r < plain[g].Length; r++)
                            if (Matches(probe, order, physical, plain[g][r]))
                                throw new PtyException($"{label}: row group {g} page {d.Ordinal} (rows {f}..{f + n}) was skipped on its statistics ({d.Stats}) but row {r} = {Show(order, plain[g][r])} matches.");
                }
                if (have != want)
                    throw new PtyException($"{label}: row group {g}: the pruned {(viaNested ? "NestedColumn" : "Column")} scan returned {have} matching rows, the unpruned scan {want} (pages: {string.Join("; ", groupDecisions.Select(static d => $"#{d.Ordinal} {(d.Kept ? "kept" : "skipped")} {d.Stats}"))}).");
            }
        }
    }

    static readonly string? Keep = Environment.GetEnvironmentVariable("PLANK_PTY1_KEEP");

    static readonly bool SelfTest = Environment.GetEnvironmentVariable("PLANK_PTY1_SELFTEST") == "1";

    static bool IsFloatingZeroOrNaN(ParquetPhysicalType physical, byte[] bytes)
        => physical == ParquetPhysicalType.Float && (BinaryPrimitives.ReadSingleLittleEndian(bytes) == 0 || float.IsNaN(BinaryPrimitives.ReadSingleLittleEndian(bytes)))
           || physical == ParquetPhysicalType.Double && (BinaryPrimitives.ReadDoubleLittleEndian(bytes) == 0 || double.IsNaN(BinaryPrimitives.ReadDoubleLittleEndian(bytes)));

    static string Show(FullValueOracle.Order? order, byte[]? v) => v is null ? "null" : order?.Show(v) ?? Convert.ToHexString(v);

    static string Describe(FullValueOracle.Order? order, ParquetStatistics st)
        => $"min={(st.HasMinimum ? Show(order, st.Minimum.ToArray()) : "-")}{(st.HasMinimum && !st.IsMinimumExact ? "~" : "")} max={(st.HasMaximum ? Show(order, st.Maximum.ToArray()) : "-")}{(st.HasMaximum && !st.IsMaximumExact ? "~" : "")} nulls={st.NullCount?.ToString() ?? "-"}";

    static byte[] F(float v) { var b = new byte[4]; BinaryPrimitives.WriteSingleLittleEndian(b, v); return b; }
    static byte[] D(double v) { var b = new byte[8]; BinaryPrimitives.WriteDoubleLittleEndian(b, v); return b; }

    static bool IsNaN(ParquetPhysicalType physical, byte[] v)
        => physical == ParquetPhysicalType.Float && v.Length == 4 && float.IsNaN(BinaryPrimitives.ReadSingleLittleEndian(v))
           || physical == ParquetPhysicalType.Double && v.Length == 8 && double.IsNaN(BinaryPrimitives.ReadDoubleLittleEndian(v));

    /// <summary>Whether a row matches the predicate. NaN never compares (IEEE); FLOAT16 NaN likewise.</summary>
    static bool Matches(Probe p, FullValueOracle.Order? order, ParquetPhysicalType physical, byte[]? v)
    {
        switch (p.Op)
        {
            case Op.IsNull: return v is null;
            case Op.NotNull: return v is not null;
            case Op.IsNaN: return v is not null && (IsNaN(physical, v) || (order is not null && order.IsNaN(v)));
        }
        if (v is null || order is null || order.IsNaN(v) || order.IsNaN(p.Value!))
            return false;
        var cmp = order.Compare(v, p.Value!);
        return p.Op switch { Op.Eq => cmp == 0, Op.Lt => cmp < 0, Op.Le => cmp <= 0, Op.Gt => cmp > 0, _ => cmp >= 0 };
    }

    /// <summary>
    /// The pruning a reader may do from min/max/null_count (Parquet specification: min/max bound the non-null, non-NaN
    /// values in the column's type-defined order, exact or not; an all-null page is null_pages = true).
    /// </summary>
    static bool CanSkip(Probe p, FullValueOracle.Order? order, ParquetPhysicalType physical, ReadOnlySpan<byte> min, bool hasMin,
        ReadOnlySpan<byte> max, bool hasMax, long? nullCount, bool allNull, bool optional)
    {
        switch (p.Op)
        {
            case Op.IsNull: return nullCount == 0 || !optional;
            case Op.NotNull: return allNull;
            case Op.IsNaN: return allNull;
        }
        if (allNull)
            return true;
        if (order is null || order.IsNaN(p.Value!))
            return false;
        var v = p.Value!;
        switch (p.Op)
        {
            // Positive control: PLANK_PTY1_SELFTEST=1 makes the equality rule off by one (skips a page whose max equals
            // the probe); the oracle must then report missed rows.
            case Op.Eq when SelfTest: return hasMin && order.Compare(v, min.ToArray()) < 0 || hasMax && order.Compare(v, max.ToArray()) >= 0;
            case Op.Eq: return hasMin && order.Compare(v, min.ToArray()) < 0 || hasMax && order.Compare(v, max.ToArray()) > 0;
            case Op.Lt: return hasMin && order.Compare(min.ToArray(), v) >= 0;
            case Op.Le: return hasMin && order.Compare(min.ToArray(), v) > 0;
            case Op.Gt: return hasMax && order.Compare(max.ToArray(), v) <= 0;
            default: return hasMax && order.Compare(max.ToArray(), v) < 0;
        }
    }

    /// <summary>The smallest step up / down of a physical value in the column's order (null when there is none).</summary>
    static byte[]? Nudge(LeafColumn leaf, byte[] v, int direction)
    {
        var r = (byte[])v.Clone();
        switch (leaf.PhysicalType)
        {
            case ParquetPhysicalType.Boolean:
                return null;
            case ParquetPhysicalType.Int32:
                if (leaf.LogicalType is LogicalType.Int { IsSigned: false })
                    BinaryPrimitives.WriteUInt32LittleEndian(r, unchecked(BinaryPrimitives.ReadUInt32LittleEndian(v) + (uint)direction));
                else
                    BinaryPrimitives.WriteInt32LittleEndian(r, unchecked(BinaryPrimitives.ReadInt32LittleEndian(v) + direction));
                return r;
            case ParquetPhysicalType.Int64:
                if (leaf.LogicalType is LogicalType.Int { IsSigned: false })
                    BinaryPrimitives.WriteUInt64LittleEndian(r, unchecked(BinaryPrimitives.ReadUInt64LittleEndian(v) + (ulong)(long)direction));
                else
                    BinaryPrimitives.WriteInt64LittleEndian(r, unchecked(BinaryPrimitives.ReadInt64LittleEndian(v) + direction));
                return r;
            case ParquetPhysicalType.Float:
            {
                var f = BinaryPrimitives.ReadSingleLittleEndian(v);
                BinaryPrimitives.WriteSingleLittleEndian(r, direction > 0 ? MathF.BitIncrement(f) : MathF.BitDecrement(f));
                return r;
            }
            case ParquetPhysicalType.Double:
            {
                var d = BinaryPrimitives.ReadDoubleLittleEndian(v);
                BinaryPrimitives.WriteDoubleLittleEndian(r, direction > 0 ? Math.BitIncrement(d) : Math.BitDecrement(d));
                return r;
            }
        }
        if (leaf.LogicalType is LogicalType.Float16 && v.Length == 2)
        {
            var h = BinaryPrimitives.ReadHalfLittleEndian(v);
            BinaryPrimitives.WriteHalfLittleEndian(r, direction > 0 ? Half.BitIncrement(h) : Half.BitDecrement(h));
            return r;
        }
        if (leaf.LogicalType is LogicalType.Decimal)
        {
            var big = (v.Length == 0 ? BigInteger.Zero : new BigInteger(v, isUnsigned: false, isBigEndian: true)) + direction;
            var bytes = big.ToByteArray(isUnsigned: false, isBigEndian: true);
            if (leaf.PhysicalType == ParquetPhysicalType.ByteArray)
                return bytes;
            if (bytes.Length > v.Length)
                return null;
            var padded = new byte[v.Length];
            var fill = big.Sign < 0 ? (byte)0xFF : (byte)0;
            Array.Fill(padded, fill, 0, v.Length - bytes.Length);
            bytes.CopyTo(padded, v.Length - bytes.Length);
            return padded;
        }
        // Unsigned lexicographic bytes.
        if (leaf.PhysicalType == ParquetPhysicalType.ByteArray)
        {
            if (direction > 0)
                return [.. v, 0];
            if (v.Length == 0)
                return null;
            if (v[^1] == 0)
                return v[..^1];
            r[^1]--;
            return [.. r, 0xFF];
        }
        for (var i = r.Length - 1; i >= 0; i--)
        {
            if (direction > 0 ? r[i] != 0xFF : r[i] != 0)
            {
                r[i] = (byte)(r[i] + direction);
                for (var k = i + 1; k < r.Length; k++)
                    r[k] = direction > 0 ? (byte)0 : (byte)0xFF;
                return r;
            }
        }
        return null;
    }

    /// <summary>The same rows through the whole-page (nested) decoders: NestedColumn&lt;T&gt; on the flat column.</summary>
    static byte[]?[] ReadPhysicalNested(RowGroup group, LeafColumn leaf)
    {
        var list = new List<byte[]?>();
        var maxDef = leaf.MaxDefinitionLevel;
        void Rows<TV>(ReadOnlySpan<TV> values, ReadOnlySpan<int> defs, Func<TV, byte[]> encode)
        {
            if (defs.IsEmpty || maxDef == 0)
            {
                foreach (var v in values) list.Add(encode(v));
                return;
            }
            var k = 0;
            foreach (var d in defs)
                list.Add(d == maxDef ? encode(values[k++]) : null);
        }
        switch (leaf.PhysicalType)
        {
            case ParquetPhysicalType.Boolean:
                foreach (var b in group.NestedColumn<bool>(leaf)) Rows(b.Values.Values, b.DefinitionLevels, static x => [(byte)(x ? 1 : 0)]);
                break;
            case ParquetPhysicalType.Int32:
                foreach (var b in group.NestedColumn<int>(leaf)) Rows(b.Values.Values, b.DefinitionLevels, static x => { var r = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(r, x); return r; });
                break;
            case ParquetPhysicalType.Int64:
                foreach (var b in group.NestedColumn<long>(leaf)) Rows(b.Values.Values, b.DefinitionLevels, static x => { var r = new byte[8]; BinaryPrimitives.WriteInt64LittleEndian(r, x); return r; });
                break;
            case ParquetPhysicalType.Float:
                foreach (var b in group.NestedColumn<float>(leaf)) Rows(b.Values.Values, b.DefinitionLevels, F);
                break;
            case ParquetPhysicalType.Double:
                foreach (var b in group.NestedColumn<double>(leaf)) Rows(b.Values.Values, b.DefinitionLevels, D);
                break;
            default:
                foreach (var b in group.NestedColumn<byte>(leaf))
                {
                    var values = new byte[b.Values.Count][];
                    for (var i = 0; i < values.Length; i++) values[i] = b.Values.GetValue(i).ToArray();
                    Rows<byte[]>(values, b.DefinitionLevels, static x => x);
                }
                break;
        }
        return list.ToArray();
    }

    /// <summary>Every row of the column chunk as its plain-encoded physical bytes (null for a null).</summary>
    static byte[]?[] ReadPhysical(RowGroup group, LeafColumn leaf)
    {
        var list = new List<byte[]?>();
        switch (leaf.PhysicalType)
        {
            case ParquetPhysicalType.Boolean:
                foreach (var buffer in group.Column<bool?>(leaf))
                    foreach (var v in buffer.Values)
                        list.Add(v is { } x ? [(byte)(x ? 1 : 0)] : null);
                break;
            case ParquetPhysicalType.Int32:
                foreach (var buffer in group.Column<int?>(leaf))
                    foreach (var v in buffer.Values)
                    {
                        if (v is not { } x) { list.Add(null); continue; }
                        var b = new byte[4]; BinaryPrimitives.WriteInt32LittleEndian(b, x); list.Add(b);
                    }
                break;
            case ParquetPhysicalType.Int64:
                foreach (var buffer in group.Column<long?>(leaf))
                    foreach (var v in buffer.Values)
                    {
                        if (v is not { } x) { list.Add(null); continue; }
                        var b = new byte[8]; BinaryPrimitives.WriteInt64LittleEndian(b, x); list.Add(b);
                    }
                break;
            case ParquetPhysicalType.Float:
                foreach (var buffer in group.Column<float?>(leaf))
                    foreach (var v in buffer.Values)
                        list.Add(v is { } x ? F(x) : null);
                break;
            case ParquetPhysicalType.Double:
                foreach (var buffer in group.Column<double?>(leaf))
                    foreach (var v in buffer.Values)
                        list.Add(v is { } x ? D(x) : null);
                break;
            default:
                foreach (var buffer in group.Column<byte>(leaf))
                    for (var i = 0; i < buffer.Count; i++)
                        list.Add(buffer.IsNull(i) ? null : buffer.GetValue(i).ToArray());
                break;
        }
        return list.ToArray();
    }
}
