using System.Buffers.Binary;
using System.Collections.Immutable;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Schema;
using Plank.Writing;
using PlankSchema = Plank.Schema.ParquetSchema;
using RowGroup = Plank.Reading.Logical.RowGroup;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xD3 "MHI1" (agent sweep, round 2): the merger and the appender fed hostile inputs. The input file is either
/// embedded in the fuzz input (control byte bit 0 set: e.g. MET1 dumps whose metadata lies - offset index offsets/sizes,
/// column index, dictionary/data page offsets, total_compressed_size, num_values, num_rows, bloom offsets) or generated
/// (a Plank-written flat file of drawn types, page indexes, bloom filters, then 0-3 StructuredPageMutator page
/// corruptions). Operations: copy merge of the file 1-3 times (ParquetFileMerger, PreserveFirstFileMetadata drawn), in-place
/// merge into the file, and append of a row group with and without AppendToLatestRowGroup.
/// Oracle (the validating reader = Plank's Column&lt;T&gt; read of every leaf, which MET1/structured establish to throw
/// CorruptParquetException or return exactly the pages' values):
/// <list type="bullet">
/// <item>the operation either throws CorruptParquetException / NotSupportedException (clean rejection) or completes;
///   any other exception is a finding;</item>
/// <item>when the input is readable, the output must read back with exactly the input's rows (times the copies), plus the
///   appended rows, leaf by leaf; an unreadable output or different values (another chunk's bytes, lost pages) is a
///   finding, and Arrow must read the output as Plank does (FullValueOracle.VerifyAccepted; VerifyWritten when the input
///   metadata is consistent);</item>
/// <item>when the input is unreadable, a completed operation whose output reads cleanly is counted and dumped for triage
///   (PLANK_MHI1_DUMP=dir): the merger copies chunks raw, so it either validated less than the reader or repaired
///   metadata.</item>
/// </list>
/// </summary>
internal static class HostileMergeCases
{
    internal const byte Marker = 0xD3;
    internal static ReadOnlySpan<byte> Magic => "MHI1"u8;

    static long _runs, _inputsReadable, _inputsUnreadable, _ops, _rejected, _accepted, _copiedUnreadable, _readableFromUnreadable, _appendSkipped;

    static HostileMergeCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"MHI1 runs={_runs} inputsReadable={_inputsReadable} inputsUnreadable={_inputsUnreadable} ops={_ops} rejected={_rejected} accepted={_accepted} copiedUnreadable={_copiedUnreadable} readableFromUnreadable={_readableFromUnreadable} appendSkipped={_appendSkipped}");
    }

    sealed class MhiException(string message, Exception? inner = null) : InvalidOperationException(message, inner);

    static readonly string? Dump = Environment.GetEnvironmentVariable("PLANK_MHI1_DUMP");
    static readonly bool Strict = Environment.GetEnvironmentVariable("PLANK_MHI1_STRICT") == "1";
    [ThreadStatic] static string? InputError;

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        if (data.Length < 9)
            return;
        var control = data[..8].ToArray();
        var c = new TypedPruningCases.Cur(control.Concat(data.Length > 8 ? data[8..Math.Min(data.Length, 4096)].ToArray() : []).ToArray());
        byte[] file;
        string what;
        if ((control[0] & 1) != 0)
        {
            file = data[8..].ToArray();
            what = $"MHI1 embedded({file.Length} bytes)";
        }
        else
        {
            (file, what) = Generate(c);
            var rng = new Random(BinaryPrimitives.ReadInt32LittleEndian(control.AsSpan(4)));
            var mutations = c.Int(0, 4);
            for (var m = 0; m < mutations; m++)
            {
                (byte[] File, StructuredPageMutator.Mutation Mutation)? mutant;
                try { mutant = StructuredPageMutator.Mutate(file, rng); }
                catch (Exception e) when (e is InvalidDataException or ArgumentException or OverflowException or InvalidOperationException
                                              or CorruptParquetException or NotSupportedException)
                {
                    break;
                }
                if (mutant is not { } mm)
                    break;
                file = mm.File;
                what += $" +{mm.Mutation.Kind}";
            }
        }

        // The validating read of the input.
        PlankSchema schema;
        List<byte[]?[]>? input;
        try
        {
            using var reader = new ParquetReader();
            reader.Reset(new MemoryReadSource(file));
            schema = reader.Schema;
        }
        catch (Exception e) when (IsRejection(e))
        {
            // The reader rejects the footer (e.g. a num_rows / num_values lie): the merger and appender get the schema MET1
            // files use (REQUIRED INT64 a, OPTIONAL INT64 b) - they must reject such a file too.
            schema = MetRow.Schema;
            what += $" footer rejected ({e.GetType().Name}), MET1 schema";
        }
        if (schema.LeafColumns.Any(static l => l.MaxRepetitionLevel > 0))
            return; // flat files only (the canonical row read below)
        input = ReadCanon(file, out var inputError);
        InputError = inputError;
        if (input is null) _inputsUnreadable++; else _inputsReadable++;
        what += $" leaves={schema.LeafColumns.Length} input={(input is null ? "unreadable: " + inputError : "readable")}";

        var ops = c.Int(1, 4);
        for (var o = 0; o < ops; o++)
        {
            var op = c.Int(0, 4);
            _ops++;
            switch (op)
            {
                case 0: CopyMerge(c, file, schema, input, what); break;
                case 1: InPlaceMerge(c, file, schema, input, what); break;
                default: Append(c, file, schema, input, what, latest: op == 3); break;
            }
        }
    }

    static bool IsRejection(Exception e)
        => e is CorruptParquetException or NotSupportedException;

    // ---- operations ---------------------------------------------------------------------------------------------------

    static void CopyMerge(TypedPruningCases.Cur c, byte[] file, PlankSchema schema, List<byte[]?[]>? input, string what)
    {
        var copies = c.Int(1, 4);
        var preserve = c.Bool();
        what += $" copy-merge x{copies} preserve={preserve}";
        byte[] output;
        try
        {
            using var destination = new PlankMergerFuzzTarget.MemoryReadWriteSource();
            var merger = schema.CreateMerger(new MemoryReadSource(file), destination, new ParquetMergeOptions { PreserveFirstFileMetadata = preserve });
            for (var i = 1; i < copies; i++)
                merger.AppendFile(new MemoryReadSource(file));
            merger.CloseFile();
            output = destination.ToArray();
        }
        catch (Exception e) when (IsRejection(e)) { _rejected++; return; }
        catch (Exception e) { throw new MhiException($"{what}: the merger threw {e.GetType().Name}: {e.Message}", e); }
        _accepted++;
        CheckOutput(what, file, output, input, copies, appended: null);
    }

    static void InPlaceMerge(TypedPruningCases.Cur c, byte[] file, PlankSchema schema, List<byte[]?[]>? input, string what)
    {
        var copies = c.Int(0, 3);
        what += $" in-place-merge +{copies}";
        byte[] output;
        try
        {
            using var destination = new PlankMergerFuzzTarget.MemoryReadWriteSource();
            destination.Write(0, file);
            var merger = schema.CreateMerger(destination, new ParquetMergeOptions { PreserveFirstFileMetadata = c.Bool() });
            for (var i = 0; i < copies; i++)
                merger.AppendFile(new MemoryReadSource(file));
            merger.CloseFile();
            output = destination.ToArray();
        }
        catch (Exception e) when (IsRejection(e)) { _rejected++; return; }
        catch (Exception e) { throw new MhiException($"{what}: the in-place merger threw {e.GetType().Name}: {e.Message}", e); }
        _accepted++;
        CheckOutput(what, file, output, input, copies + 1, appended: null);
    }

    static void Append(TypedPruningCases.Cur c, byte[] file, PlankSchema schema, List<byte[]?[]>? input, string what, bool latest)
    {
        var rows = c.Pick(1, 3, 20);
        what += $" append rows={rows} latest={latest}";
        if (schema.LeafColumns.Any(static l => l.LogicalType is not (null or LogicalType.String)))
        {
            _appendSkipped++; // annotated leaves need CLR types this route does not draw
            return;
        }
        var appended = new List<byte[]?[]>();
        byte[] output;
        var stream = new MemoryStream();
        stream.Write(file);
        stream.Position = 0;
        try
        {
            using var appender = schema.CreateAppender(stream, new ParquetAppendOptions { AppendToLatestRowGroup = latest });
            var rg = appender.StartRowGroup();
            foreach (var leaf in schema.LeafColumns)
            {
                if (!TryWriteLeaf(c, rg, leaf, rows, out var canon))
                {
                    _appendSkipped++;
                    return;
                }
                appended.Add(canon);
            }
            appender.CloseFile();
            output = stream.ToArray();
        }
        catch (Exception e) when (IsRejection(e)) { _rejected++; return; }
        catch (Exception e) { throw new MhiException($"{what}: the appender threw {e.GetType().Name}: {e.Message}", e); }
        _accepted++;
        CheckOutput(what, file, output, input, 1, appended);
    }

    // ---- the oracle -----------------------------------------------------------------------------------------------------

    static void CheckOutput(string what, byte[] file, byte[] output, List<byte[]?[]>? input, int copies, List<byte[]?[]>? appended)
    {
        var got = ReadCanon(output, out var outputError);
        if (input is null)
        {
            if (got is null)
            {
                // Open finding (fuzz/repros/merger-copies-unvalidated-ranges): the merger / appender accept an input Plank's
                // reader rejects and write an output that is just as unreadable. Counted; PLANK_MHI1_STRICT=1 reports it.
                _copiedUnreadable++;
                if (Strict)
                    throw new MhiException($"{what}: the input is unreadable ({InputError}) but the operation completed and wrote an unreadable output ({outputError}).");
                return;
            }
            _readableFromUnreadable++;
            if (Dump is { } dir)
            {
                Directory.CreateDirectory(dir);
                var hash = Convert.ToHexString(System.Security.Cryptography.SHA1.HashData(output))[..12];
                File.WriteAllBytes(Path.Combine(dir, $"rfu-{hash}-input.parquet"), file);
                File.WriteAllBytes(Path.Combine(dir, $"rfu-{hash}-output.parquet"), output);
                File.WriteAllText(Path.Combine(dir, $"rfu-{hash}.txt"), what);
            }
            CheckArrow(what, output);
            return;
        }
        if (got is null)
            throw new MhiException($"{what}: the input reads cleanly but the output does not: {outputError}");
        for (var l = 0; l < input.Count; l++)
        {
            var want = new List<byte[]?>();
            for (var k = 0; k < copies; k++) want.AddRange(input[l]);
            if (appended is not null) want.AddRange(appended[l]);
            if (got[l].Length != want.Count)
                throw new MhiException($"{what}: leaf {l}: the output has {got[l].Length} rows, expected {want.Count} (input {input[l].Length} x{copies}{(appended is null ? "" : $" + {appended[l].Length} appended")}).");
            for (var r = 0; r < want.Count; r++)
                if (!Same(got[l][r], want[r]))
                    throw new MhiException($"{what}: leaf {l} row {r}: output {Hex(got[l][r])}, expected {Hex(want[r])}.");
        }
        CheckArrow(what, output);
        // The output's metadata against its Arrow-decoded values, when the input's own metadata agrees with its values.
        _ = FullValueOracle.SourceDerivedFrom(output, file);
    }

    static void CheckArrow(string what, byte[] output)
    {
        using var reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(output));
        try
        {
            FullValueOracle.VerifyAccepted(output, reader);
        }
        catch (CorruptParquetException e) when (e.StackTrace?.Contains("BloomFilterReader", StringComparison.Ordinal) == true)
        {
            throw new MhiException($"{what}: the output's bloom filter is unreadable ({e.Message}): the operation copied bloom bytes it did not validate.", e);
        }
        catch (Exception e)
        {
            throw new MhiException($"{what}: Arrow and Plank disagree on the output: {e.GetType().Name}: {e.Message}", e);
        }
    }

    static bool Same(byte[]? a, byte[]? b) => a is null ? b is null : b is not null && a.AsSpan().SequenceEqual(b);

    static string Hex(byte[]? v) => v is null ? "null" : Convert.ToHexString(v.AsSpan(0, Math.Min(v.Length, 32)));

    /// <summary>Every leaf's rows across all row groups (plain physical bytes; null for null), or null when Plank rejects.</summary>
    static List<byte[]?[]>? ReadCanon(byte[] file, out string? error)
    {
        error = null;
        try
        {
            using var reader = new ParquetReader();
            reader.Reset(new MemoryReadSource(file));
            var leaves = reader.Schema.LeafColumns;
            var result = new List<byte[]?[]>();
            foreach (var leaf in leaves)
            {
                var rows = new List<byte[]?>();
                for (var g = 0; g < reader.RowGroups.Count; g++)
                    rows.AddRange(ReadLeaf(reader.RowGroups[g], leaf));
                result.Add(rows.ToArray());
            }
            ulong total = 0;
            for (var g = 0; g < reader.RowGroups.Count; g++) total += reader.RowGroups[g].RowCount;
            foreach (var r in result)
                if ((ulong)r.Length != total)
                {
                    error = $"leaf rows {r.Length} != row-group rows {total}";
                    return null;
                }
            return result;
        }
        catch (Exception e) when (IsRejection(e) || e is EndOfStreamException or InvalidDataException)
        {
            error = $"{e.GetType().Name}: {e.Message}";
            return null;
        }
    }

    static byte[]?[] ReadLeaf(RowGroup group, LeafColumn leaf)
    {
        var list = new List<byte[]?>();
        switch (leaf.PhysicalType)
        {
            case ParquetPhysicalType.Boolean:
                foreach (var b in group.Column<bool?>(leaf)) foreach (var v in b.Values) list.Add(v is { } x ? [(byte)(x ? 1 : 0)] : null);
                break;
            case ParquetPhysicalType.Int32:
                foreach (var b in group.Column<int?>(leaf)) foreach (var v in b.Values) list.Add(v is { } x ? BitConverter.GetBytes(x) : null);
                break;
            case ParquetPhysicalType.Int64:
                foreach (var b in group.Column<long?>(leaf)) foreach (var v in b.Values) list.Add(v is { } x ? BitConverter.GetBytes(x) : null);
                break;
            case ParquetPhysicalType.Float:
                foreach (var b in group.Column<float?>(leaf)) foreach (var v in b.Values) list.Add(v is { } x ? BitConverter.GetBytes(x) : null);
                break;
            case ParquetPhysicalType.Double:
                foreach (var b in group.Column<double?>(leaf)) foreach (var v in b.Values) list.Add(v is { } x ? BitConverter.GetBytes(x) : null);
                break;
            default:
                foreach (var b in group.Column<byte>(leaf))
                    for (var i = 0; i < b.Count; i++)
                        list.Add(b.IsNull(i) ? null : b.GetValue(i).ToArray());
                break;
        }
        return list.ToArray();
    }

    // ---- writing ----------------------------------------------------------------------------------------------------

    /// <summary>Writes <paramref name="rows"/> drawn values of the leaf's physical type; false when the leaf's annotation
    /// needs a CLR type this route does not draw (e.g. DECIMAL, temporal).</summary>
    static bool TryWriteLeaf(TypedPruningCases.Cur c, RowGroupWriter rg, LeafColumn leaf, int rows, out byte[]?[] canon)
    {
        var optional = leaf.MaxDefinitionLevel > 0;
        canon = new byte[rows][];
        bool Null() => optional && c.Int(0, 4) == 0;
        if (leaf.LogicalType is not (null or LogicalType.String))
            return false;
        switch (leaf.PhysicalType)
        {
            case ParquetPhysicalType.Boolean:
            {
                var v = new bool?[rows];
                for (var i = 0; i < rows; i++) { v[i] = Null() ? null : c.Bool(); canon[i] = v[i] is { } x ? [(byte)(x ? 1 : 0)] : null; }
                Serialize(rg, leaf, optional, v);
                return true;
            }
            case ParquetPhysicalType.Int32:
            {
                var v = new int?[rows];
                for (var i = 0; i < rows; i++) { v[i] = Null() ? null : c.Int(int.MinValue, int.MaxValue); canon[i] = v[i] is { } x ? BitConverter.GetBytes(x) : null; }
                Serialize(rg, leaf, optional, v);
                return true;
            }
            case ParquetPhysicalType.Int64:
            {
                var v = new long?[rows];
                for (var i = 0; i < rows; i++) { v[i] = Null() ? null : c.Long(); canon[i] = v[i] is { } x ? BitConverter.GetBytes(x) : null; }
                Serialize(rg, leaf, optional, v);
                return true;
            }
            case ParquetPhysicalType.Float:
            {
                var v = new float?[rows];
                for (var i = 0; i < rows; i++) { v[i] = Null() ? null : c.Int(-1000, 1000) / 8f; canon[i] = v[i] is { } x ? BitConverter.GetBytes(x) : null; }
                Serialize(rg, leaf, optional, v);
                return true;
            }
            case ParquetPhysicalType.Double:
            {
                var v = new double?[rows];
                for (var i = 0; i < rows; i++) { v[i] = Null() ? null : c.Int(-1000, 1000) / 8d; canon[i] = v[i] is { } x ? BitConverter.GetBytes(x) : null; }
                Serialize(rg, leaf, optional, v);
                return true;
            }
            case ParquetPhysicalType.ByteArray:
            case ParquetPhysicalType.FixedLenByteArray:
            {
                var length = leaf.PhysicalType == ParquetPhysicalType.FixedLenByteArray ? (int)leaf.Options.TypeLength : -1;
                var v = new ReadOnlyMemory<byte>?[rows];
                for (var i = 0; i < rows; i++)
                {
                    if (Null()) { v[i] = null; canon[i] = null; continue; }
                    var bytes = new byte[length >= 0 ? length : c.Int(0, 12)];
                    for (var k = 0; k < bytes.Length; k++) bytes[k] = leaf.LogicalType is LogicalType.String ? (byte)('a' + c.Int(0, 26)) : c.Byte();
                    v[i] = bytes; canon[i] = bytes;
                }
                if (optional)
                {
                    var col = rg.CreateSerializedColumn<ReadOnlyMemory<byte>?>(leaf);
                    col.Serialize(v);
                    rg.Write(col);
                }
                else
                {
                    var col = rg.CreateSerializedColumn<ReadOnlyMemory<byte>>(leaf);
                    col.Serialize(v.Select(static x => x!.Value).ToArray());
                    rg.Write(col);
                }
                return true;
            }
            default:
                return false;
        }
    }

    static void Serialize<TV>(RowGroupWriter rg, LeafColumn leaf, bool optional, TV?[] values) where TV : struct
    {
        if (optional)
        {
            var col = rg.CreateSerializedColumn<TV?>(leaf);
            col.Serialize(values);
            rg.Write(col);
        }
        else
        {
            var col = rg.CreateSerializedColumn<TV>(leaf);
            col.Serialize(values.Select(static x => x!.Value).ToArray());
            rg.Write(col);
        }
    }

    // ---- generated inputs ----------------------------------------------------------------------------------------------

    static (byte[] File, string What) Generate(TypedPruningCases.Cur c)
    {
        var leaves = c.Int(1, 4);
        var physicals = new[] { ParquetPhysicalType.Int32, ParquetPhysicalType.Int64, ParquetPhysicalType.Double, ParquetPhysicalType.Float,
            ParquetPhysicalType.Boolean, ParquetPhysicalType.ByteArray, ParquetPhysicalType.FixedLenByteArray };
        var definitions = new List<ColumnDefinition>();
        var bloom = c.Bool();
        for (var l = 0; l < leaves; l++)
        {
            var physical = c.Pick(physicals);
            var optional = c.Bool();
            var encoding = physical == ParquetPhysicalType.Boolean ? EncodingKind.Plain : c.Pick(EncodingKind.Plain, EncodingKind.RleDictionary);
            definitions.Add(ColumnDefinition.Leaf($"c{l}", physical,
                new ColumnOptions(optional ? ParquetRepetition.Optional : ParquetRepetition.Required, ImmutableArray.Create(encoding),
                    physical == ParquetPhysicalType.FixedLenByteArray ? 4u : 0u,
                    bloomFilter: bloom && physical != ParquetPhysicalType.Boolean ? ParquetBloomFilterOptions.Default : null),
                physical == ParquetPhysicalType.ByteArray && c.Bool() ? new LogicalType.String() : null));
        }
        var schema = new PlankSchema([.. definitions]);
        var options = new ParquetWriterOptions
        {
            TargetDataPageSizeBytes = c.Pick(32u, 100u, 1024u),
            WritePageIndexes = c.Int(0, 4) != 0,
            Compression = c.Pick(CompressionKind.None, CompressionKind.None, CompressionKind.Snappy, CompressionKind.Zstd),
            DataPageVersion = c.Bool() ? ParquetDataPageVersion.V1 : ParquetDataPageVersion.V2,
        };
        var groups = c.Int(1, 5);
        using var stream = new MemoryStream();
        using (var writer = schema.CreateWriter(stream, options))
        {
            for (var g = 0; g < groups; g++)
            {
                var rg = writer.StartRowGroup();
                var rows = c.Pick(1, 7, 60, 300);
                foreach (var leaf in schema.LeafColumns)
                    TryWriteLeaf(c, rg, leaf, rows, out _);
            }
            writer.CloseFile();
        }
        return (stream.ToArray(), $"MHI1 generated leaves={leaves} groups={groups} idx={options.WritePageIndexes} bloom={bloom} {options.Compression} {options.DataPageVersion}");
    }
}
