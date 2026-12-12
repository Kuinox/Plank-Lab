using Plank.Reading.Logical;
using Plank.Writing;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xCC "RGL1": lifecycles changed since 3a6a28a.
/// <list type="number">
/// <item><b>pipeline</b> (#303 Append, #306 deferred zeroing of recycled slots, #282/#276 fixes): one generated pipeline
///   writer writes 1-3 files (Complete, Reset) from a drawn mix of GetRow rows that assign a drawn subset of columns and
///   Append spans of 0-700 rows (crossing the 256-row step, the slot capacity and fixed / variable row-group cutoffs),
///   under drawn capacity, parallelism, row-group target and buffer pool (default or poisoning). Oracles: every row reads
///   back (unassigned columns as default, never a recycled value), and the file is byte-identical to the same rows
///   written one by one with every column assigned (the documented Append contract).</item>
/// <item><b>columns</b> (#304 release of row-group SerializedColumns): columns from RowGroupWriter.CreateSerializedColumn
///   and ParquetWriter.CreateSerializedColumn are reused across 1-6 row groups and across ParquetWriter.Reset, serialized
///   early (before the previous row group completes) and on other threads, over a poisoning pool; every value must read
///   back and the pool must get every buffer back exactly once.</item>
/// </list>
/// </summary>
internal static class RowLifecycleCases
{
    internal const byte Marker = 0xCC;
    internal static ReadOnlySpan<byte> Magic => "RGL1"u8;

    static long _runs, _rows, _appends, _files, _groups, _nestedAppends;

    static RowLifecycleCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"RGL1 runs={_runs} rows={_rows} appends={_appends} files={_files} rowGroups={_groups} nestedAppendRuns={_nestedAppends} appendRangeRuns={AppendLatestRangeCases.Runs} appendRangeDisagreements={AppendLatestRangeCases.Disagreements} faultRuns={FaultInjectionCases.Runs} faultsFired={FaultInjectionCases.Fired} faultFree={FaultInjectionCases.Clean} writesAfterFault={FaultInjectionCases.AfterFault} knownEncoderLeaks={FaultInjectionCases.KnownLeaks} retryRefused={FaultInjectionCases.RetryRefused} resetAfterFaultAccepted={FaultInjectionCases.ResetAccepted}");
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
        public double Double() => BitConverter.Int64BitsToDouble(Long());
        public T Pick<T>(params T[] choices) => choices[Int(0, choices.Length)];
        public bool Bool() => Int(0, 2) == 0;
        public bool OneIn(int n) => Int(0, n) == 0;
    }

    static void Fail(string message) => throw new InvalidOperationException("RGL1: " + message);

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var c = new Cur(data);
        switch (c.Int(0, 8))
        {
            case 7:
                FaultInjectionCases.Execute((min, max) => c.Int(min, max));
                break;
            case 6:
                AppendLatestRangeCases.Execute((min, max) => c.Int(min, max));
                break;
            case 5:
                _nestedAppends++;
                PlankRowApiFuzzTarget.RunNestedAppend(data.Length > 5 ? data[5..] : data);
                break;
            case 0: PipelineFixed(c); break;
            case 1: PipelineNullable(c); break;
            case 2: PipelineBinary(c); break;
            case 3:
                PlankRowApiFuzzTarget.RunNestedRowGroups(data.Length > 5 ? data[5..] : data,
                    c.Bool() ? new LifetimeSurfaceCases.PoisonPool() : null);
                break;
            default: Columns(c); break;
        }
    }

    // ---- pipeline -----------------------------------------------------------------------------------

    /// <summary>One step of a file: a GetRow row assigning <see cref="Mask"/>, or an Append of <see cref="Count"/> rows.</summary>
    readonly record struct Step(bool Append, int Count, int Mask);

    sealed record Plan(int Capacity, uint Parallelism, ulong Target, LifetimeSurfaceCases.PoisonPool? Pool, Step[][] Files, string Where)
    {
        public ParquetWriterOptions Options(bool usePool) => new()
        {
            RowApiInitialRowCapacity = Capacity,
            RowApiMaxParallelism = Parallelism,
            TargetRowGroupSizeBytes = Target,
            BufferPool = usePool && Pool is not null ? Pool : Plank.DefaultParquetBufferPool.Shared,
        };
    }

    static Plan DrawPlan(Cur c, int columns, ulong fixedRowBytes)
    {
        var poison = c.OneIn(3) ? new LifetimeSurfaceCases.PoisonPool() : null;
        var capacity = c.Pick(1, 2, 3, 7, 255, 256, 257, 1024, c.Int(1, 600));
        var parallelism = (uint)c.Int(1, 5);
        var target = c.Pick(1UL, 17UL, fixedRowBytes * (ulong)c.Int(1, 300) - 1, fixedRowBytes * (ulong)c.Int(1, 300),
            fixedRowBytes * (ulong)c.Int(1, 300) + 1, 4096UL, 1UL << 20, 128UL << 20);
        target = Math.Max(1, target);
        // PLANK_RGL1_SCALE=k (k > 1): up to k x more rows per step, more steps and files (scale runs; slow).
        var scale = int.TryParse(Environment.GetEnvironmentVariable("PLANK_RGL1_SCALE"), out var scaleSetting) && scaleSetting > 1 ? scaleSetting : 1;
        var files = new Step[c.Int(1, scale > 1 ? 6 : 4)][];
        for (var f = 0; f < files.Length; f++)
        {
            var steps = new Step[c.Int(0, scale > 1 ? 30 : 12)];
            for (var s = 0; s < steps.Length; s++)
            {
                var append = c.Bool();
                var count = append ? c.Pick(0, 1, 2, 255, 256, 257, 511, 513, c.Int(0, 700), c.Int(0, 700 * scale)) : c.Int(1, 40 * scale);
                steps[s] = new Step(append, count, c.Int(0, 1 << columns));
            }
            files[f] = steps;
        }
        var where = $"capacity={capacity} parallelism={parallelism} target={target} poison={poison is not null} " +
                    $"files=[{string.Join(" | ", files.Select(f => string.Join(",", f.Select(s => s.Append ? $"A{s.Count}" : $"G{s.Count}m{s.Mask:x}"))))}]";
        return new Plan(capacity, parallelism, target, poison, files, where);
    }

    /// <summary>Runs the plan: the mixed writer (Append / partial GetRow), then the reference (every row through GetRow
    /// with every column assigned), and compares bytes and read-back rows.</summary>
    static void RunPipeline<TRow>(Plan plan, Func<Cur, TRow> drawRow, Func<TRow, int, TRow> applyMask,
        Func<Stream, ParquetWriterOptions, IPipeline<TRow>> create, Func<byte[], List<TRow>> readBack,
        Func<TRow, TRow, bool> equal, Cur c, string schema)
    {
        // Rows per file, drawn once and used by both writers.
        var rows = plan.Files.Select(steps => steps.Select(s => Enumerable.Range(0, s.Count).Select(_ => drawRow(c)).ToArray()).ToArray()).ToArray();
        var mixed = WriteFiles(plan, rows, create, mixedMode: true, applyMask);
        var reference = WriteFiles(plan, rows, create, mixedMode: false, applyMask);
        for (var f = 0; f < plan.Files.Length; f++)
        {
            _files++;
            var expected = new List<TRow>();
            for (var s = 0; s < plan.Files[f].Length; s++)
                foreach (var row in rows[f][s])
                    expected.Add(plan.Files[f][s].Append ? row : applyMask(row, plan.Files[f][s].Mask));
            _rows += expected.Count;
            var actual = readBack(FullValueOracle.Checked(mixed[f]));
            if (actual.Count != expected.Count)
                Fail($"{schema} file {f}: {actual.Count} rows read back, {expected.Count} written ({plan.Where})");
            for (var i = 0; i < expected.Count; i++)
                if (!equal(actual[i], expected[i]))
                    Fail($"{schema} file {f} row {i}: read back {System.Text.Json.JsonSerializer.Serialize(actual[i])}, wrote {System.Text.Json.JsonSerializer.Serialize(expected[i])} ({plan.Where})");
            if (!mixed[f].AsSpan().SequenceEqual(reference[f]))
                Fail($"{schema} file {f}: Append/partial-row file ({mixed[f].Length} bytes) differs from the row-by-row file ({reference[f].Length} bytes) ({plan.Where})");
        }
        if (plan.Pool is { } pool && pool.Outstanding != 0)
            Fail($"{schema}: {pool.Outstanding} pooled buffers not returned after Dispose ({plan.Where})");
    }

    interface IPipeline<TRow> : IDisposable
    {
        void Row(TRow row, int mask); // GetRow, assigning the columns in mask
        void Append(ReadOnlySpan<TRow> rows);
        void Complete();
        void Reset(Stream stream);
    }

    static byte[][] WriteFiles<TRow>(Plan plan, TRow[][][] rows, Func<Stream, ParquetWriterOptions, IPipeline<TRow>> create,
        bool mixedMode, Func<TRow, int, TRow> applyMask)
    {
        var outputs = new byte[plan.Files.Length][];
        var stream = new MemoryStream();
        var writer = create(stream, plan.Options(usePool: mixedMode));
        try
        {
            for (var f = 0; f < plan.Files.Length; f++)
            {
                if (f > 0)
                {
                    stream = new MemoryStream();
                    writer.Reset(stream);
                }
                for (var s = 0; s < plan.Files[f].Length; s++)
                {
                    var step = plan.Files[f][s];
                    if (mixedMode && step.Append)
                    {
                        _appends++;
                        writer.Append(rows[f][s]);
                    }
                    else
                        foreach (var row in rows[f][s])
                            if (mixedMode)
                                writer.Row(row, step.Mask);
                            else
                                writer.Row(step.Append ? row : applyMask(row, step.Mask), -1);
                }
                writer.Complete();
                outputs[f] = stream.ToArray();
            }
        }
        catch (Exception e) when (!e.Message.StartsWith("RGL1", StringComparison.Ordinal))
        {
            Fail($"{(mixedMode ? "mixed" : "reference")} writer threw {e.GetType().Name}: {e.Message} ({plan.Where})\n{e.StackTrace}");
        }
        finally
        {
            writer.Dispose();
        }
        return outputs;
    }

    // RowFuzzFixed: Flag, Id, Sequence, Measure.
    sealed class FixedPipeline(Stream stream, ParquetWriterOptions options) : IPipeline<RowFuzzFixed>
    {
        readonly RowFuzzFixed.PipelineWriter _w = RowFuzzFixed.CreateRowWriter(stream, options);
        public void Row(RowFuzzFixed r, int mask)
        {
            var row = _w.GetRow();
            if ((mask & 1) != 0) row.Flag = r.Flag;
            if ((mask & 2) != 0) row.Id = r.Id;
            if ((mask & 4) != 0) row.Sequence = r.Sequence;
            if ((mask & 8) != 0) row.Measure = r.Measure;
        }
        public void Append(ReadOnlySpan<RowFuzzFixed> rows) => _w.Append(rows);
        public void Complete() => _w.Complete();
        public void Reset(Stream s) => _w.Reset(s);
        public void Dispose() => _w.Dispose();
    }

    static void PipelineFixed(Cur c)
    {
        var plan = DrawPlan(c, 4, 1 + 4 + 8 + 8);
        RunPipeline(plan,
            cur => new RowFuzzFixed { Flag = cur.Bool(), Id = cur.Int(int.MinValue, int.MaxValue), Sequence = cur.Long(), Measure = cur.Double() },
            (r, m) => new RowFuzzFixed
            {
                Flag = (m & 1) != 0 && r.Flag, Id = (m & 2) != 0 ? r.Id : 0, Sequence = (m & 4) != 0 ? r.Sequence : 0,
                Measure = (m & 8) != 0 ? r.Measure : 0,
            },
            (s, o) => new FixedPipeline(s, o),
            bytes =>
            {
                var list = new List<RowFuzzFixed>();
                using var reader = RowFuzzFixed.CreateRowReader(new MemoryStream(bytes, writable: false));
                while (reader.MoveNext())
                {
                    var r = reader.Current;
                    list.Add(new RowFuzzFixed { Flag = r.Flag, Id = r.Id, Sequence = r.Sequence, Measure = r.Measure });
                }
                return list;
            },
            (a, b) => a.Flag == b.Flag && a.Id == b.Id && a.Sequence == b.Sequence &&
                      BitConverter.DoubleToInt64Bits(a.Measure) == BitConverter.DoubleToInt64Bits(b.Measure),
            c, "fixed");
    }

    // RowFuzzNullable: Id?, Sequence?, Measure?, Flag?.
    sealed class NullablePipeline(Stream stream, ParquetWriterOptions options) : IPipeline<RowFuzzNullable>
    {
        readonly RowFuzzNullable.PipelineWriter _w = RowFuzzNullable.CreateRowWriter(stream, options);
        public void Row(RowFuzzNullable r, int mask)
        {
            var row = _w.GetRow();
            if ((mask & 1) != 0) row.Id = r.Id;
            if ((mask & 2) != 0) row.Sequence = r.Sequence;
            if ((mask & 4) != 0) row.Measure = r.Measure;
            if ((mask & 8) != 0) row.Flag = r.Flag;
        }
        public void Append(ReadOnlySpan<RowFuzzNullable> rows) => _w.Append(rows);
        public void Complete() => _w.Complete();
        public void Reset(Stream s) => _w.Reset(s);
        public void Dispose() => _w.Dispose();
    }

    static void PipelineNullable(Cur c)
    {
        var plan = DrawPlan(c, 4, 4 + 4 + 8 + 8 + 1 + 1);
        RunPipeline(plan,
            cur => new RowFuzzNullable
            {
                Id = cur.OneIn(4) ? null : cur.Int(int.MinValue, int.MaxValue),
                Sequence = cur.OneIn(4) ? null : cur.Long(),
                Measure = cur.OneIn(4) ? null : cur.Double(),
                Flag = cur.OneIn(4) ? null : cur.Bool(),
            },
            (r, m) => new RowFuzzNullable
            {
                Id = (m & 1) != 0 ? r.Id : null, Sequence = (m & 2) != 0 ? r.Sequence : null,
                Measure = (m & 4) != 0 ? r.Measure : null, Flag = (m & 8) != 0 ? r.Flag : null,
            },
            (s, o) => new NullablePipeline(s, o),
            bytes =>
            {
                var list = new List<RowFuzzNullable>();
                using var reader = RowFuzzNullable.CreateRowReader(new MemoryStream(bytes, writable: false));
                while (reader.MoveNext())
                {
                    var r = reader.Current;
                    list.Add(new RowFuzzNullable { Id = r.Id, Sequence = r.Sequence, Measure = r.Measure, Flag = r.Flag });
                }
                return list;
            },
            (a, b) => a.Id == b.Id && a.Sequence == b.Sequence && a.Flag == b.Flag &&
                      (a.Measure is null ? b.Measure is null : b.Measure is not null &&
                          BitConverter.DoubleToInt64Bits(a.Measure.Value) == BitConverter.DoubleToInt64Bits(b.Measure.Value)),
            c, "nullable");
    }

    // RowFuzzBinary: Id (partial), Payload and Label (always assigned: unassigned references are not defaults).
    sealed class BinaryPipeline(Stream stream, ParquetWriterOptions options) : IPipeline<RowFuzzBinary>
    {
        readonly RowFuzzBinary.PipelineWriter _w = RowFuzzBinary.CreateRowWriter(stream, options);
        public void Row(RowFuzzBinary r, int mask)
        {
            var row = _w.GetRow();
            if ((mask & 1) != 0) row.Id = r.Id;
            row.Payload = r.Payload;
            row.Label = r.Label;
        }
        public void Append(ReadOnlySpan<RowFuzzBinary> rows) => _w.Append(rows);
        public void Complete() => _w.Complete();
        public void Reset(Stream s) => _w.Reset(s);
        public void Dispose() => _w.Dispose();
    }

    static void PipelineBinary(Cur c)
    {
        var plan = DrawPlan(c, 1, 4 + 8 + 8);
        RunPipeline(plan,
            cur =>
            {
                var payload = new byte[cur.Pick(0, 1, 7, cur.Int(0, 300))];
                for (var i = 0; i < payload.Length; i++) payload[i] = cur.Byte();
                return new RowFuzzBinary { Id = cur.Int(int.MinValue, int.MaxValue), Payload = payload, Label = new string('x', cur.Int(0, 20)) + cur.Int(0, 1000) };
            },
            (r, m) => new RowFuzzBinary { Id = (m & 1) != 0 ? r.Id : 0, Payload = r.Payload, Label = r.Label },
            (s, o) => new BinaryPipeline(s, o),
            bytes =>
            {
                var list = new List<RowFuzzBinary>();
                using var reader = RowFuzzBinary.CreateRowReader(new MemoryStream(bytes, writable: false));
                while (reader.MoveNext())
                {
                    var r = reader.Current;
                    list.Add(new RowFuzzBinary { Id = r.Id, Payload = r.Payload.Value.ToArray(), Label = r.Label });
                }
                return list;
            },
            (a, b) => a.Id == b.Id && a.Payload.AsSpan().SequenceEqual(b.Payload) && a.Label == b.Label,
            c, "binary");
    }

    // ---- columns (#304) ------------------------------------------------------------------------------

    static void Columns(Cur c)
    {
        var pool = c.Bool() ? new LifetimeSurfaceCases.PoisonPool() : null;
        var options = new ParquetWriterOptions
        {
            BufferPool = pool is null ? Plank.DefaultParquetBufferPool.Shared : pool,
            TargetDataPageSizeBytes = c.Pick(64u, 1024u, 1u << 20),
        };
        var schema = RowFuzzFixed.Schema;
        var leaves = schema.LeafColumns;
        // Per column: 0 = row-group scoped, created once and reused; 1 = row-group scoped, created per row group;
        // 2 = writer scoped (ParquetWriter.CreateSerializedColumn), reused.
        var scope = Enumerable.Range(0, 4).Select(_ => c.Int(0, 3)).ToArray();
        var files = c.Int(1, 3);
        var groupsPerFile = Enumerable.Range(0, files).Select(_ => c.Int(1, 7)).ToArray();
        var threaded = c.Bool();
        var early = c.Bool(); // serialize the first column of the next row group before this one completes
        var where = $"scope=[{string.Join(",", scope)}] groups=[{string.Join(",", groupsPerFile)}] threaded={threaded} early={early} poison={pool is not null} page={options.TargetDataPageSizeBytes}";

        var expected = new List<List<(bool[] Flag, int[] Id, long[] Sequence, double[] Measure)>>();
        var outputs = new List<byte[]>();
        var stream = new MemoryStream();
        var writer = schema.CreateWriter(stream, options);
        try
        {
            SerializedColumn<bool>? flag = null;
            SerializedColumn<int>? id = null;
            SerializedColumn<long>? sequence = null;
            SerializedColumn<double>? measure = null;
            (bool[], int[], long[], double[])? pending = null; // serialized early for the next row group
            for (var f = 0; f < files; f++)
            {
                if (f > 0)
                {
                    stream = new MemoryStream();
                    writer.Reset(stream);
                }
                var groups = new List<(bool[] Flag, int[] Id, long[] Sequence, double[] Measure)>();
                for (var g = 0; g < groupsPerFile[f]; g++)
                {
                    _groups++;
                    var rowGroup = writer.StartRowGroup();
                    SerializedColumn<T> Get<T>(ref SerializedColumn<T>? column, int ordinal)
                    {
                        if (column is null || scope[ordinal] == 1)
                            column = scope[ordinal] == 2
                                ? writer.CreateSerializedColumn<T>(leaves[ordinal])
                                : rowGroup.CreateSerializedColumn<T>(leaves[ordinal]);
                        return column;
                    }
                    var rows = c.Pick(0, 1, 2, 100, 1000, c.Int(0, 3000));
                    // A column serialized early (before the previous row group completed) fixes this group's rows.
                    var reuseEarly = pending is not null;
                    var values = pending ?? (Enumerable.Range(0, rows).Select(_ => c.Bool()).ToArray(),
                        Enumerable.Range(0, rows).Select(_ => c.Int(int.MinValue, int.MaxValue)).ToArray(),
                        Enumerable.Range(0, rows).Select(_ => c.Long()).ToArray(),
                        Enumerable.Range(0, rows).Select(_ => c.Double()).ToArray());
                    pending = null;
                    var fl = Get(ref flag, 0);
                    var ic = Get(ref id, 1);
                    var sc = Get(ref sequence, 2);
                    var mc = Get(ref measure, 3);
                    void SerializeAll()
                    {
                        if (!reuseEarly) fl.Serialize(values.Item1);
                        ic.Serialize(values.Item2);
                        sc.Serialize(values.Item3);
                        mc.Serialize(values.Item4);
                    }
                    if (threaded)
                    {
                        var tasks = new List<Thread>();
                        Exception? failure = null;
                        Action[] work =
                        [
                            () => { if (!reuseEarly) fl.Serialize(values.Item1); },
                            () => ic.Serialize(values.Item2), () => sc.Serialize(values.Item3), () => mc.Serialize(values.Item4),
                        ];
                        foreach (var w in work)
                        {
                            var t = new Thread(() => { try { w(); } catch (Exception e) { failure ??= e; } });
                            t.Start();
                            tasks.Add(t);
                        }
                        foreach (var t in tasks) t.Join();
                        if (failure is not null)
                            System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
                    }
                    else
                        SerializeAll();

                    rowGroup.Write(fl);
                    rowGroup.Write(ic);
                    rowGroup.Write(sc);
                    if (early && g + 1 < groupsPerFile[f] && scope[0] != 1)
                    {
                        // Serialize the next row group's first column before this row group completes.
                        var next = c.Pick(0, 1, 100, c.Int(0, 2000));
                        var nextValues = (Enumerable.Range(0, next).Select(_ => c.Bool()).ToArray(),
                            Enumerable.Range(0, next).Select(_ => c.Int(int.MinValue, int.MaxValue)).ToArray(),
                            Enumerable.Range(0, next).Select(_ => c.Long()).ToArray(),
                            Enumerable.Range(0, next).Select(_ => c.Double()).ToArray());
                        fl.Serialize(nextValues.Item1);
                        pending = nextValues;
                    }
                    rowGroup.Write(mc);
                    groups.Add(values);
                }
                if (pending is not null)
                    Fail("harness: early column left pending at file end");
                writer.CloseFile();
                outputs.Add(stream.ToArray());
                expected.Add(groups);
            }
        }
        catch (Exception e) when (!e.Message.StartsWith("RGL1", StringComparison.Ordinal))
        {
            Fail($"columns threw {e.GetType().Name}: {e.Message} ({where})\n{e.StackTrace}");
        }
        finally
        {
            writer.Dispose();
        }

        for (var f = 0; f < outputs.Count; f++)
        {
            _files++;
            using var reader = schema.CreateReader(new MemoryStream(FullValueOracle.Checked(outputs[f]), writable: false));
            if (reader.RowGroups.Count != expected[f].Count)
                Fail($"columns file {f}: {reader.RowGroups.Count} row groups, wrote {expected[f].Count} ({where})");
            for (var g = 0; g < expected[f].Count; g++)
            {
                var want = expected[f][g];
                CheckColumn(reader.RowGroups[g], 0, want.Flag, f, g, where);
                CheckColumn(reader.RowGroups[g], 1, want.Id, f, g, where);
                CheckColumn(reader.RowGroups[g], 2, want.Sequence, f, g, where);
                CheckColumn(reader.RowGroups[g], 3, want.Measure, f, g, where);
                _rows += want.Flag.Length;
            }
        }
        if (pool is not null && pool.Outstanding != 0)
            Fail($"columns: {pool.Outstanding} pooled buffers not returned after Dispose ({where})");
    }

    static void CheckColumn<T>(RowGroup group, int column, T[] want, int f, int g, string where) where T : unmanaged
    {
        var actual = new List<T>();
        foreach (var buffer in group.Column<T>(column))
            actual.AddRange(buffer.Values.ToArray());
        if (!actual.SequenceEqual(want))
            Fail($"columns file {f} group {g} column {column}: {actual.Count} values read, {want.Length} written; first difference at {actual.Zip(want).TakeWhile(p => p.First.Equals(p.Second)).Count()} ({where})");
    }
}
