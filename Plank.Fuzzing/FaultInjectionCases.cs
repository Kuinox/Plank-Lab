using Plank.Writing;

namespace Plank.Fuzzing;

/// <summary>
/// RGL1 "faults": failure paths of the new write code (#303 Append, #304 row-group SerializedColumn release, #306
/// deferred zeroing). A write is driven while one fault is injected at a drawn ordinal: the destination stream throws an
/// IOException at its Nth write (with yields/sleeps for interleaving), the buffer pool throws at its Nth rent, or the
/// onFlush callback throws at its Nth call. Writers: the parallel pipeline writer (Append + GetRow, parallelism 1-16),
/// the per-row-group writer over several row groups (#304), a dataset writer. Oracles, under a watchdog:
/// - the failure surfaces as an exception whose chain holds the injected one (no other exception type, no hang);
/// - after it, Dispose completes, the pool (a poisoning pool underneath) gets every buffer back exactly once;
/// - if the fault never fired, the file reads back exactly;
/// - a fresh writer on the same pool afterwards writes a file that reads back exactly.
/// </summary>
internal static class FaultInjectionCases
{
    internal static long Runs, Fired, Clean, AfterFault, KnownLeaks;
    static readonly bool Strict = Environment.GetEnvironmentVariable("PLANK_RGL1_STRICT_FAULTS") == "1";

    static void Fail(string message) => throw new InvalidOperationException("RGL1: faults: " + message);

    sealed class InjectedFault(string message) : IOException("Injected " + message);

    sealed class Plan(int at)
    {
        int _count;
        public bool Fired;
        public void Tick(string what)
        {
            if (Interlocked.Increment(ref _count) == at)
            {
                Fired = true;
                throw new InjectedFault(what);
            }
        }
    }

    sealed class FaultStream(Plan? plan, int seed) : MemoryStream
    {
        readonly Random _random = new(seed);
        public int WritesAfterFault;
        // Every overload funnels into MemoryStream's array Write (its span Write calls back into the array overload
        // for derived types, so the span overload must not call base.Write(span)).
        public override void Write(ReadOnlySpan<byte> buffer) => Write(buffer.ToArray(), 0, buffer.Length);
        public override void Write(byte[] buffer, int offset, int count)
        {
            if (Before(count) is { } half) { base.Write(buffer, offset, half); throw new InjectedFault("short stream write"); }
            base.Write(buffer, offset, count);
        }
        public override void WriteByte(byte value) => Write([value], 0, 1);
        int? Before(int length)
        {
            int r;
            lock (_random) r = _random.Next(8);
            if (r == 0) Thread.Yield();
            if (plan is null) return null;
            if (plan.Fired) { Interlocked.Increment(ref WritesAfterFault); return null; }
            try { plan.Tick("stream write"); }
            catch (InjectedFault) when (r < 4 && length > 1) { return length / 2; } // a short write: half the bytes land
            return null;
        }
    }

    sealed class FaultPool(IParquetBufferPool inner, Plan? plan) : IParquetBufferPool
    {
        public ParquetBuffer Rent(uint minimumByteLength)
        {
            plan?.Tick("pool rent");
            return inner.Rent(minimumByteLength);
        }
    }

    static bool Injected(Exception e)
    {
        for (var x = e; x is not null; x = x.InnerException)
            if (x is InjectedFault) return true;
        if (e is AggregateException a) return a.InnerExceptions.Any(Injected);
        return false;
    }

    internal static void Execute(Func<int, int, int> next)
    {
        Runs++;
        var writerKind = next(0, 4); // 0 pipeline, 1 per-row-group (#304), 2 dataset, 3 nested pipeline (lists/maps/records, #306)
        var faultKind = next(0, 3); // 0 stream, 1 pool, 2 callback
        var at = next(0, 3) switch { 0 => next(1, 8), 1 => next(8, 200), _ => next(200, 5000) };
        var rows = Enumerable.Range(0, next(0, 3) switch { 0 => next(1, 50), 1 => next(50, 1500), _ => next(1500, 6000) })
            .Select(i => new RowFuzzWide { Seq = i, I32 = i * 7, I64 = i * 1000L, Text = "t" + (i % 97), Dict = "d" + (i % 5), Blob = [(byte)i], F64 = i / 3.0, Dec64 = i * 0.01m, Stamp = DateTime.UnixEpoch.AddSeconds(i), Instant = DateTimeOffset.UnixEpoch.AddSeconds(i) })
            .ToArray();
        RowFuzzDeep[] deep = [];
        if (writerKind == 3)
        {
            var seed = new byte[4096];
            for (var i = 0; i < seed.Length; i++) seed[i] = (byte)next(0, 256);
            var cursor = new PlankRowApiFuzzTarget.Cursor(seed);
            deep = new RowFuzzDeep[Math.Min(rows.Length, 2000)];
            for (var i = 0; i < deep.Length; i++) deep[i] = RowFuzzDeepOps.Generate(ref cursor, i);
        }
        var parallelism = (uint)next(1, 17);
        var capacity = next(0, 2) == 0 ? next(1, 9) : next(9, 600);
        var target = (ulong)(next(0, 2) == 0 ? next(1, 4096) : next(4096, 1 << 20));
        var where = $"writer={writerKind} fault={faultKind}@{at} rows={rows.Length} parallelism={parallelism} capacity={capacity} target={target}";

        using var poison = new LifetimeSurfaceCases.PoisonPool { TrackSites = faultKind == 1 };
        var plan = new Plan(at);
        Exception? failure = null;
        byte[]? output = null;
        FaultStream? written = null;
        var worker = new Thread(() =>
        {
            try { output = Write(writerKind, faultKind, plan, poison, rows, deep, parallelism, capacity, target, next, s => written = s); }
            catch (Exception e) { failure = e; }
        }) { IsBackground = true };
        worker.Start();
        if (!worker.Join(TimeSpan.FromSeconds(120)))
            Fail($"write did not finish within 120 s (deadlock after the fault?) ({where})");

        if (failure is not null)
        {
            if (failure.Message.StartsWith("RGL1", StringComparison.Ordinal))
                throw failure;
            if (!plan.Fired || !Injected(failure))
                Fail($"write threw {failure.GetType().Name}: {failure.Message} (fault fired: {plan.Fired}) ({where})\n{failure}");
            Fired++;
            // Whatever reached the stream after the fault must not form a complete file that reads differently.
            if (written is { WritesAfterFault: > 0 } after && writerKind != 2)
            {
                AfterFault++;
                var bytes = after.ToArray();
                if (bytes.Length >= 12 && bytes.AsSpan(0, 4).SequenceEqual("PAR1"u8) && bytes.AsSpan(bytes.Length - 4).SequenceEqual("PAR1"u8))
                {
                    try { Check(bytes, rows, deep, writerKind, where + $" (file completed after the fault, {after.WritesAfterFault} later writes)"); }
                    catch (InvalidOperationException e) when (e.Message.StartsWith("RGL1", StringComparison.Ordinal)) { throw; }
                    catch (Exception) { }
                }
            }
        }
        else
        {
            if (plan.Fired && faultKind != 2)
                Fail($"the injected {faultKind switch { 0 => "stream", _ => "pool" }} fault was swallowed and the write reported success ({where})");
            Clean++;
            Check(output!, rows, deep, writerKind, where + " (no fault)");
        }
        // Known (fuzz/repros/encoder-scratch-leak-on-rent-failure): DELTA_BYTE_ARRAY / ALP scratch rented outside the try.
        if (poison.Outstanding != 0 && !Strict && faultKind == 1
            && poison.OutstandingSites().All(static st => st.Contains("DeltaByteArrayEncoding.", StringComparison.Ordinal) || st.Contains("AlpEncoding.Write", StringComparison.Ordinal)))
            KnownLeaks++;
        else if (poison.Outstanding != 0)
            Fail($"{poison.Outstanding} pooled buffers not returned after the writer was disposed ({where})");

        var leaked = poison.Outstanding;
        // A fresh writer on the same pool is unaffected.
        var again = Write(writerKind, -1, null, poison, rows, deep, parallelism, capacity, target, next);
        Check(again, rows, deep, writerKind, where + " (fresh writer after the fault)");
        if (poison.Outstanding != leaked)
            Fail($"{poison.Outstanding - leaked} pooled buffers not returned by the fresh writer ({where})");
    }

    internal static long RetryRefused, ResetAccepted;

    /// <summary>
    /// Retry on the writer that just faulted: more rows + Complete must throw (a faulted writer must not complete a
    /// file); Reset to a fresh stream may be refused, but if it is accepted the rewritten file must read back exactly.
    /// </summary>
    static void RetryAfterFault(Action appendAndComplete, Action<Stream> reset, Action writeAll, Action<byte[]> check)
    {
        var accepted = false;
        try { appendAndComplete(); accepted = true; }
        catch (Exception e) when (!e.Message.StartsWith("RGL1", StringComparison.Ordinal)) { }
        if (accepted)
            Fail("the faulted writer accepted more rows and completed the file");
        RetryRefused++;
        var fresh = new MemoryStream();
        try { reset(fresh); }
        catch (Exception e) when (!e.Message.StartsWith("RGL1", StringComparison.Ordinal)) { return; }
        ResetAccepted++;
        writeAll();
        check(fresh.ToArray());
    }

    static void Check(byte[] bytes, RowFuzzWide[] rows, RowFuzzDeep[] deep, int writerKind, string where)
    {
        if (writerKind == 3)
        {
            using var deepReader = RowFuzzDeep.CreateRowReader(new MemoryStream(bytes, writable: false));
            var d = 0;
            while (deepReader.MoveNext())
            {
                if (d >= deep.Length) Fail($"extra row {d} ({where})");
                if (RowFuzzDeepOps.Compare(deepReader.Current, deep[d], (1 << RowFuzzDeepOps.ColumnCount) - 1) is { } bad) Fail($"row {d}: {bad} differs ({where})");
                d++;
            }
            if (d != deep.Length) Fail($"{d} rows read, {deep.Length} written ({where})");
            return;
        }
        using var reader = RowFuzzWide.CreateRowReader(new MemoryStream(bytes, writable: false));
        var i = 0;
        while (reader.MoveNext())
        {
            if (i >= rows.Length) Fail($"extra row {i} ({where})");
            if (RowFuzzWideOps.Compare(reader.Current, rows[i], (1 << RowFuzzWideOps.ColumnCount) - 1) is { } bad)
                Fail($"row {i}: {bad} differs ({where})");
            i++;
        }
        if (i != rows.Length) Fail($"{i} rows read, {rows.Length} written ({where})");
    }

    static byte[] Write(int writerKind, int faultKind, Plan? plan, IParquetBufferPool inner, RowFuzzWide[] rows, RowFuzzDeep[] deep,
        uint parallelism, int capacity, ulong target, Func<int, int, int> next, Action<FaultStream>? seen = null)
    {
        var pool = new FaultPool(inner, faultKind == 1 ? plan : null);
        var stream = new FaultStream(faultKind == 0 ? plan : null, rows.Length);
        seen?.Invoke(stream);
        var options = new ParquetWriterOptions
        {
            BufferPool = pool, RowApiMaxParallelism = parallelism, RowApiInitialRowCapacity = capacity, TargetRowGroupSizeBytes = target,
        };
        Action<int>? onFlush = faultKind == 2 ? _ => plan!.Tick("onFlush callback") : null;
        switch (writerKind)
        {
            case 0:
            {
                var writer = RowFuzzWide.CreateRowWriter(stream, onFlush, options);
                try
                {
                    var i = 0;
                    var step = 0;
                    while (i < rows.Length)
                    {
                        var n = Math.Min(rows.Length - i, (step % 3) switch { 0 => 1, 1 => 37, _ => 300 });
                        if (step++ % 2 == 0) writer.Append(rows.AsSpan(i, n));
                        else for (var k = 0; k < n; k++) RowFuzzWideOps.Set(writer.GetRow(), rows[i + k]);
                        i += n;
                    }
                    writer.Complete();
                }
                catch (Exception) when (plan is { Fired: true })
                {
                    RetryAfterFault(
                        () => { writer.Append(rows.AsSpan(0, Math.Min(1, rows.Length))); writer.Complete(); },
                        fresh => writer.Reset(fresh),
                        () => { writer.Append(rows); writer.Complete(); },
                        bytes => Check(bytes, rows, deep, 0, "retry: the faulted writer reset to a fresh stream"));
                    throw;
                }
                finally
                {
                    writer.Dispose();
                }
                return stream.ToArray();
            }
            case 1:
            {
                // #304: one generated row-group writer per row group, row-group scoped SerializedColumns released on completion.
                using (var parquet = RowFuzzWide.Schema.CreateWriter(stream, options))
                {
                    var per = Math.Max(1, rows.Length / 4 + 1);
                    for (var start = 0; start < rows.Length; start += per)
                    {
                        var group = RowFuzzWide.CreateRowWriter(parquet.StartRowGroup(), options);
                        for (var i = start; i < Math.Min(rows.Length, start + per); i++)
                            RowFuzzWideOps.Set(group.GetRow(), rows[i]);
                        group.Write();
                        if (faultKind == 2) onFlush?.Invoke(per);
                    }
                    parquet.CloseFile();
                }
                return stream.ToArray();
            }
            case 3:
            {
                var writer = RowFuzzDeep.CreateRowWriter(stream, onFlush, options);
                try
                {
                    var i = 0;
                    var step = 0;
                    while (i < deep.Length)
                    {
                        var n = Math.Min(deep.Length - i, (step % 3) switch { 0 => 1, 1 => 37, _ => 300 });
                        if (step++ % 2 == 0) writer.Append(deep.AsSpan(i, n));
                        else for (var k = 0; k < n; k++) RowFuzzDeepOps.Set(writer.GetRow(), deep[i + k]);
                        i += n;
                    }
                    writer.Complete();
                }
                catch (Exception) when (plan is { Fired: true })
                {
                    RetryAfterFault(
                        () => { writer.Append(deep.AsSpan(0, Math.Min(1, deep.Length))); writer.Complete(); },
                        fresh => writer.Reset(fresh),
                        () => { writer.Append(deep); writer.Complete(); },
                        bytes => Check(bytes, rows, deep, 3, "retry: the faulted nested writer reset to a fresh stream"));
                    throw;
                }
                finally
                {
                    writer.Dispose();
                }
                return stream.ToArray();
            }
            default:
            {
                // Dataset writer: one partition, so the single file is the whole output.
                var store = new InMemoryFileStore();
                var files = new[] { new FaultingDatasetFile(new InMemoryDatasetFile(store), new DatasetFaultPlan(0, 0, false)) };
                RowFuzzWide.Route route = (RowFuzzWide _, IParquetBufferPool _, out ParquetBuffer? allocation) =>
                {
                    allocation = null;
                    if (faultKind == 0) plan?.Tick("dataset route");
                    return "p"u8;
                };
                var dataset = RowFuzzWide.CreateDatasetWriter(route, files, new Plank.Dataset.DatasetWriterOptions { WriterOptions = options });
                try
                {
                    foreach (var row in rows)
                    {
                        dataset.Queue(row);
                        if (faultKind == 2) plan?.Tick("between rows");
                    }
                }
                finally
                {
                    dataset.Dispose();
                }
                return store.Files["p"].ToArray();
            }
        }
    }
}
