using Plank.RowApi;
using Plank.Writing;

namespace Plank.Fuzzing;

/// <summary>
/// Route 0xCF "CON1": concurrency at scale. Rows of a rich generated schema (RowFuzzWide: every primitive, unsigned,
/// ALP, four decimal layouts, converter, Guid, temporal types; RowFuzzWideNullable; RowFuzzDeep: lists, maps, structs)
/// are written once single-threaded (the reference bytes), then, per iteration, by 2-6 writer threads at once, each a
/// pipeline writer with RowApiMaxParallelism 1-16, all on ONE shared buffer pool (default or poisoning), through streams
/// that yield / sleep at random writes, with a jittering onFlush callback, while background tasks keep the thread pool
/// busy. Every concurrent output must equal the reference byte for byte. 2-6 reader threads then read the reference at
/// once (row reader WorkerCount 1-16, read-ahead 0/1, same shared pool) and every row must compare equal; the reference
/// also goes through the Arrow full-value oracle. PLANK_CON1_ITERATIONS (default 2) repeats the concurrent phase.
/// </summary>
internal static class ConcurrencyCases
{
    internal const byte Marker = 0xCF;
    internal static ReadOnlySpan<byte> Magic => "CON1"u8;

    static readonly int Iterations = int.TryParse(Environment.GetEnvironmentVariable("PLANK_CON1_ITERATIONS"), out var n) && n > 0 ? n : 2;
    static long _runs, _writes, _reads, _rows, _datasets, _datasetFiles;

    static ConcurrencyCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"CON1 runs={_runs} concurrentWrites={_writes} concurrentReads={_reads} rows={_rows} datasets={_datasets} datasetFiles={_datasetFiles} lifecycles={_lifecycles} parts={_parts} mergedPartitions={_merged}");
    }

    static void Fail(string message) => throw new InvalidOperationException("CON1: " + message);

    /// <summary>A stream that yields or sleeps at random writes, so pipeline workers interleave differently.</summary>
    sealed class JitterStream(int seed) : MemoryStream
    {
        readonly Random _random = new(seed);
        public override void Write(ReadOnlySpan<byte> buffer) { Jitter(); base.Write(buffer); }
        public override void Write(byte[] buffer, int offset, int count) { Jitter(); base.Write(buffer, offset, count); }
        void Jitter()
        {
            int r;
            lock (_random) r = _random.Next(16);
            if (r == 0) Thread.Sleep(1);
            else if (r < 4) Thread.Yield();
        }
    }

    sealed class Schema<TRow>
    {
        public required string Name;
        public required Func<int, TRow> Generate;
        public required Func<Stream, ParquetWriterOptions, Action<int>?, IDisposable> CreateWriter;
        public required Action<IDisposable, TRow> WriteRow;
        public required Action<IDisposable, TRow[]> Append;
        public required Action<IDisposable> Complete;
        public required Func<byte[], RowReaderOptions, List<TRow>, string?> ReadAndCompare;
    }

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        var cursor = new PlankRowApiFuzzTarget.Cursor(data);
        var kind = cursor.NextInt(0, 5);
        var count = cursor.NextInt(0, 4) switch { 0 => cursor.NextInt(0, 50), 1 => cursor.NextInt(50, 2000), _ => cursor.NextInt(2000, 20000) };
        var writers = cursor.NextInt(2, 7);
        var readers = cursor.NextInt(2, 7);
        var capacity = cursor.NextInt(0, 3) switch { 0 => cursor.NextInt(1, 8), 1 => cursor.NextInt(8, 300), _ => 1024 };
        var target = (ulong)(cursor.NextInt(0, 3) switch { 0 => cursor.NextInt(1, 4096), 1 => cursor.NextInt(4096, 1 << 20), _ => 64 << 20 });
        var usePoison = cursor.NextInt(0, 2) == 0;
        var useAppend = cursor.NextInt(0, 2) == 0;
        var pressure = cursor.NextInt(0, 2) == 0;
        var seed = cursor.NextInt32();
        // Dataset parameters are drawn before the rows: the cursor yields only minimums once the input is consumed.
        var datasetPartitions = cursor.NextInt(1, 7);
        var datasetPending = (uint)cursor.NextInt(0, 40);
        var datasetAppendLatest = cursor.NextBool();
        var datasetSecond = cursor.NextInt(0, 4) == 0 ? 0 : cursor.NextInt(1, 300);
        var fileTarget = (ulong)(cursor.NextInt(0, 3) switch { 0 => cursor.NextInt(1, 2048), 1 => cursor.NextInt(2048, 200_000), _ => 64 << 20 });
        var projectionMask = cursor.NextInt32() | 1;
        var settings = $"count={count} writers={writers} readers={readers} capacity={capacity} target={target} poison={usePoison} append={useAppend} pressure={pressure}";
        switch (kind)
        {
            case 0:
            {
                var c = cursor;
                var rows = new RowFuzzWide[count];
                for (var i = 0; i < count; i++) rows[i] = RowFuzzWideOps.Generate(ref c, i);
                Run(new Schema<RowFuzzWide>
                {
                    Name = "wide",
                    Generate = i => rows[i],
                    CreateWriter = (s, o, f) => RowFuzzWide.CreateRowWriter(s, f, o),
                    WriteRow = (w, v) => RowFuzzWideOps.Set(((RowFuzzWide.PipelineWriter)w).GetRow(), v),
                    Append = (w, v) => ((RowFuzzWide.PipelineWriter)w).Append(v),
                    Complete = w => ((RowFuzzWide.PipelineWriter)w).Complete(),
                    ReadAndCompare = (bytes, options, want) =>
                    {
                        using var reader = RowFuzzWide.CreateRowReader(new MemoryStream(bytes, writable: false), options: options);
                        var i = 0;
                        while (reader.MoveNext())
                        {
                            if (i >= want.Count) return $"extra row {i}";
                            if (RowFuzzWideOps.Compare(reader.Current, want[i], (1 << RowFuzzWideOps.ColumnCount) - 1) is { } bad) return $"row {i} {bad}";
                            i++;
                        }
                        return i == want.Count ? null : $"{i} rows, {want.Count} written";
                    },
                }, rows, capacity, target, writers, readers, usePoison, useAppend, pressure, seed, settings);
                break;
            }
            case 1:
            {
                var c = cursor;
                var rows = new RowFuzzWideNullable[count];
                for (var i = 0; i < count; i++) rows[i] = RowFuzzWideNullableOps.Generate(ref c, i);
                Run(new Schema<RowFuzzWideNullable>
                {
                    Name = "wide-nullable",
                    Generate = i => rows[i],
                    CreateWriter = (s, o, f) => RowFuzzWideNullable.CreateRowWriter(s, f, o),
                    WriteRow = (w, v) => RowFuzzWideNullableOps.Set(((RowFuzzWideNullable.PipelineWriter)w).GetRow(), v),
                    Append = (w, v) => ((RowFuzzWideNullable.PipelineWriter)w).Append(v),
                    Complete = w => ((RowFuzzWideNullable.PipelineWriter)w).Complete(),
                    ReadAndCompare = (bytes, options, want) =>
                    {
                        using var reader = RowFuzzWideNullable.CreateRowReader(new MemoryStream(bytes, writable: false), options: options);
                        var i = 0;
                        while (reader.MoveNext())
                        {
                            if (i >= want.Count) return $"extra row {i}";
                            if (RowFuzzWideNullableOps.Compare(reader.Current, want[i], (1 << RowFuzzWideNullableOps.ColumnCount) - 1) is { } bad) return $"row {i} {bad}";
                            i++;
                        }
                        return i == want.Count ? null : $"{i} rows, {want.Count} written";
                    },
                }, rows, capacity, target, writers, readers, usePoison, useAppend, pressure, seed, settings);
                break;
            }
            case 4:
            {
                var c = cursor;
                var first = new RowFuzzWide[count];
                for (var i = 0; i < count; i++) first[i] = RowFuzzWideOps.Generate(ref c, i);
                var second = new RowFuzzWide[datasetSecond];
                for (var i = 0; i < second.Length; i++) second[i] = RowFuzzWideOps.Generate(ref c, count + i);
                DatasetLifecycle(first, second, datasetPartitions, datasetPending, fileTarget, projectionMask, capacity, target, writers,
                    usePoison, seed, settings);
                break;
            }
            case 3:
            {
                var c = cursor;
                var first = new RowFuzzWide[count];
                for (var i = 0; i < count; i++) first[i] = RowFuzzWideOps.Generate(ref c, i);
                var second = new RowFuzzWide[datasetSecond];
                for (var i = 0; i < second.Length; i++) second[i] = RowFuzzWideOps.Generate(ref c, count + i);
                Dataset(first, second, partitions: datasetPartitions, pending: datasetPending, appendLatest: datasetAppendLatest,
                    capacity, target, writers, usePoison, seed, settings);
                break;
            }
            default:
            {
                var c = cursor;
                var rows = new RowFuzzDeep[Math.Min(count, 3000)];
                for (var i = 0; i < rows.Length; i++) rows[i] = RowFuzzDeepOps.Generate(ref c, i);
                Run(new Schema<RowFuzzDeep>
                {
                    Name = "deep",
                    Generate = i => rows[i],
                    CreateWriter = (s, o, f) => RowFuzzDeep.CreateRowWriter(s, f, o),
                    WriteRow = (w, v) => RowFuzzDeepOps.Set(((RowFuzzDeep.PipelineWriter)w).GetRow(), v),
                    Append = (w, v) => ((RowFuzzDeep.PipelineWriter)w).Append(v),
                    Complete = w => ((RowFuzzDeep.PipelineWriter)w).Complete(),
                    ReadAndCompare = (bytes, options, want) =>
                    {
                        using var reader = RowFuzzDeep.CreateRowReader(new MemoryStream(bytes, writable: false), options: options);
                        var i = 0;
                        while (reader.MoveNext())
                        {
                            if (i >= want.Count) return $"extra row {i}";
                            if (RowFuzzDeepOps.Compare(reader.Current, want[i], (1 << RowFuzzDeepOps.ColumnCount) - 1) is { } bad) return $"row {i} {bad}";
                            i++;
                        }
                        return i == want.Count ? null : $"{i} rows, {want.Count} written";
                    },
                }, rows, capacity, target, writers, readers, usePoison, useAppend, pressure, seed, settings);
                break;
            }
        }
    }

    static readonly byte[][] PartitionKeys = [.. Enumerable.Range(0, 6).Select(i => System.Text.Encoding.UTF8.GetBytes($"part{i}"))];

    static int PartitionOf(RowFuzzWide row, int partitions) => (int)((uint)row.Seq * 2654435761u % (uint)partitions);

    /// <summary>
    /// Dataset writers: the same rows are queued into a partitioned dataset by `writers` dataset writers at once (each its
    /// own store, one shared pool), then a second session appends more rows into the existing partition files (appender,
    /// optionally to the latest row group). Every store must be byte-identical to a serial reference store, every
    /// partition file must hold its partition's rows in order (session 1 then 2) and pass the Arrow full-value oracle.
    /// </summary>
    static void Dataset(RowFuzzWide[] first, RowFuzzWide[] second, int partitions, uint pending, bool appendLatest,
        int capacity, ulong target, int writers, bool usePoison, int seed, string settings)
    {
        _datasets++;
        var where = $"dataset partitions={partitions} pending={pending} appendLatest={appendLatest} {settings}";
        _rows += first.Length + second.Length;
        Dictionary<string, byte[]> Session(IParquetBufferPool pool, uint parallelism)
        {
            var store = new InMemoryFileStore();
            foreach (var rows in new[] { first, second })
            {
                var files = Enumerable.Range(0, 3).Select(_ => new InMemoryDatasetFile(store)).ToArray();
                var writerOptions = new ParquetWriterOptions
                {
                    RowApiInitialRowCapacity = capacity, TargetRowGroupSizeBytes = target, RowApiMaxParallelism = parallelism, BufferPool = pool,
                };
                var options = new Plank.Dataset.DatasetWriterOptions
                {
                    WriterOptions = writerOptions,
                    AppendOptions = new ParquetAppendOptions { AppendToLatestRowGroup = appendLatest, WriterOptions = writerOptions },
                    PendingRowCapacity = pending,
                };
                RowFuzzWide.Route route = (RowFuzzWide row, IParquetBufferPool _, out ParquetBuffer? allocation) =>
                {
                    allocation = null;
                    return PartitionKeys[PartitionOf(row, partitions)];
                };
                using var writer = RowFuzzWide.CreateDatasetWriter(route, files, options);
                foreach (var row in rows)
                    writer.Queue(row);
            }
            return store.Files.ToDictionary(f => f.Key, f => f.Value.ToArray());
        }

        Dictionary<string, byte[]> reference;
        try { reference = Session(DefaultParquetBufferPool.Shared, 1); }
        catch (Exception e) when (!e.Message.StartsWith("CON1", StringComparison.Ordinal))
        {
            Fail($"serial dataset threw {e.GetType().Name}: {e.Message} ({where})");
            return;
        }
        // Partition contents: session 1 rows, then session 2 rows, each in queue order.
        foreach (var (path, bytes) in reference)
        {
            var partition = Array.FindIndex(PartitionKeys, k => System.Text.Encoding.UTF8.GetString(k) == path);
            if (partition < 0) Fail($"dataset wrote unexpected file '{path}' ({where})");
            var want = first.Concat(second).Where(r => PartitionOf(r, partitions) == partition).ToList();
            FullValueOracle.VerifyWritten(bytes);
            _datasetFiles++;
            using var reader = RowFuzzWide.CreateRowReader(new MemoryStream(bytes, writable: false));
            var i = 0;
            while (reader.MoveNext())
            {
                if (i >= want.Count) Fail($"dataset '{path}': extra row {i} ({where})");
                if (RowFuzzWideOps.Compare(reader.Current, want[i], (1 << RowFuzzWideOps.ColumnCount) - 1) is { } bad)
                    Fail($"dataset '{path}' row {i}: {bad} differs ({where})");
                i++;
            }
            if (i != want.Count) Fail($"dataset '{path}': {i} rows, {want.Count} queued ({where})");
        }
        if (reference.Count != first.Concat(second).Select(r => PartitionOf(r, partitions)).Distinct().Count())
            Fail($"dataset wrote {reference.Count} partition files ({where})");

        for (var iteration = 0; iteration < Iterations; iteration++)
        {
            using var poison = usePoison ? new LifetimeSurfaceCases.PoisonPool() : null;
            IParquetBufferPool pool = poison is null ? DefaultParquetBufferPool.Shared : poison;
            var failures = new System.Collections.Concurrent.ConcurrentQueue<string>();
            var threads = Enumerable.Range(0, writers).Select(index => new Thread(() =>
            {
                try
                {
                    var parallelism = (uint)new Random(seed ^ (iteration * 31 + index)).Next(1, 17);
                    var store = Session(pool, parallelism);
                    if (store.Count != reference.Count || store.Any(f => !reference.TryGetValue(f.Key, out var r) || !r.AsSpan().SequenceEqual(f.Value)))
                        failures.Enqueue($"dataset writer {index} (parallelism {parallelism}) produced files that differ from the serial ones");
                    Interlocked.Increment(ref _writes);
                }
                catch (Exception e) { failures.Enqueue($"dataset writer {index} threw {e.GetType().Name}: {e.Message}"); }
            })).ToList();
            foreach (var t in threads) t.Start();
            foreach (var t in threads)
                if (!t.Join(TimeSpan.FromMinutes(5)))
                    failures.Enqueue("a dataset writer thread did not finish within 5 minutes (deadlock?)");
            if (!failures.IsEmpty)
                Fail($"iteration {iteration}: {string.Join(" | ", failures.Take(4))} ({where})");
            if (poison is not null && poison.Outstanding != 0)
                Fail($"iteration {iteration}: {poison.Outstanding} pooled buffers not returned ({where})");
        }
    }

    static long _lifecycles, _parts, _merged;

    /// <summary>
    /// Dataset lifecycle: two sessions write a partitioned dataset with a DatasetFilePath and a small TargetFileSizeBytes
    /// (rollover into numbered part files; session 2 names its own parts), concurrently in `writers` replicas that must
    /// be byte-identical to a serial one. Per partition: every part passes the Arrow oracle and the parts in order hold
    /// the partition's rows (session 1 then 2); the parts are merged (ParquetFileMerger) into one file that passes the
    /// Arrow oracle and reads back the same rows, also through a drawn column projection. RowFuzzWide carries a value
    /// converter column (Tag) and four decimal layouts.
    /// </summary>
    static void DatasetLifecycle(RowFuzzWide[] first, RowFuzzWide[] second, int partitions, uint pending, ulong fileTarget,
        int projectionMask, int capacity, ulong target, int writers, bool usePoison, int seed, string settings)
    {
        _lifecycles++;
        _rows += first.Length + second.Length;
        var where = $"lifecycle partitions={partitions} fileTarget={fileTarget} pending={pending} mask=0x{projectionMask:x} {settings}";
        Dictionary<string, byte[]> Session(IParquetBufferPool pool, uint parallelism)
        {
            var store = new InMemoryFileStore();
            var session = 0;
            foreach (var rows in new[] { first, second })
            {
                var tag = session++;
                var files = Enumerable.Range(0, 3).Select(_ => new InMemoryDatasetFile(store)).ToArray();
                var writerOptions = new ParquetWriterOptions
                {
                    RowApiInitialRowCapacity = capacity, TargetRowGroupSizeBytes = target, RowApiMaxParallelism = parallelism,
                    BufferPool = pool, TargetFileSizeBytes = fileTarget,
                };
                var options = new Plank.Dataset.DatasetWriterOptions { WriterOptions = writerOptions, PendingRowCapacity = pending };
                RowFuzzWide.Route route = (RowFuzzWide row, IParquetBufferPool _, out ParquetBuffer? allocation) =>
                {
                    allocation = null;
                    return PartitionKeys[PartitionOf(row, partitions)];
                };
                Plank.Dataset.DatasetFilePath path = (ReadOnlySpan<byte> key, ulong index, IParquetBufferPool _, out ParquetBuffer? allocation) =>
                {
                    allocation = null;
                    return System.Text.Encoding.UTF8.GetBytes($"{System.Text.Encoding.UTF8.GetString(key)}/s{tag}-{index:D6}");
                };
                using var writer = RowFuzzWide.CreateDatasetWriter(route, path, files, options);
                foreach (var row in rows)
                    writer.Queue(row);
            }
            return store.Files.ToDictionary(f => f.Key, f => f.Value.ToArray());
        }

        Dictionary<string, byte[]> reference;
        try { reference = Session(DefaultParquetBufferPool.Shared, 1); }
        catch (Exception e) when (!e.Message.StartsWith("CON1", StringComparison.Ordinal))
        {
            Fail($"serial dataset threw {e.GetType().Name}: {e.Message} ({where})");
            return;
        }
        var schema = RowFuzzWide.Schema;
        for (var p = 0; p < partitions; p++)
        {
            var key = $"part{p}/";
            var want = first.Concat(second).Where(r => PartitionOf(r, partitions) == p).ToList();
            var parts = reference.Where(f => f.Key.StartsWith(key, StringComparison.Ordinal)).OrderBy(f => f.Key, StringComparer.Ordinal).ToList();
            if (want.Count == 0)
            {
                if (parts.Count != 0) Fail($"partition {p} has {parts.Count} files but no rows ({where})");
                continue;
            }
            var seen = 0;
            foreach (var (name, bytes) in parts)
            {
                _parts++;
                FullValueOracle.VerifyWritten(bytes);
                using var reader = RowFuzzWide.CreateRowReader(new MemoryStream(bytes, writable: false));
                while (reader.MoveNext())
                {
                    if (seen >= want.Count) Fail($"partition {p} part '{name}': extra row ({where})");
                    if (RowFuzzWideOps.Compare(reader.Current, want[seen], (1 << RowFuzzWideOps.ColumnCount) - 1) is { } bad)
                        Fail($"partition {p} part '{name}' row {seen}: {bad} differs ({where})");
                    seen++;
                }
            }
            if (seen != want.Count) Fail($"partition {p}: parts hold {seen} rows, {want.Count} queued ({where})");

            // Merge the parts into one file.
            byte[] merged;
            try
            {
                var destination = new InMemoryFileStore();
                var target2 = new InMemoryDatasetFile(destination);
                target2.Open("merged"u8, FileMode.Create);
                var merger = schema.CreateMerger(new Plank.Reading.MemoryReadSource(parts[0].Value), target2);
                foreach (var (_, bytes) in parts.Skip(1))
                    merger.AppendFile(new Plank.Reading.MemoryReadSource(bytes));
                merger.CloseFile();
                merged = destination.Files["merged"].ToArray();
            }
            catch (Exception e) when (!e.Message.StartsWith("CON1", StringComparison.Ordinal))
            {
                Fail($"merging partition {p}'s {parts.Count} parts threw {e.GetType().Name}: {e.Message} ({where})");
                return;
            }
            _merged++;
            FullValueOracle.VerifyWritten(merged);
            foreach (var mask in new[] { (1 << RowFuzzWideOps.ColumnCount) - 1, projectionMask & ((1 << RowFuzzWideOps.ColumnCount) - 1) })
            {
                using var reader = RowFuzzWide.CreateRowReader(new MemoryStream(merged, writable: false), RowFuzzWideOps.Project(mask));
                var i = 0;
                while (reader.MoveNext())
                {
                    if (i >= want.Count) Fail($"merged partition {p}: extra row (mask 0x{mask:x}) ({where})");
                    if (RowFuzzWideOps.Compare(reader.Current, want[i], mask) is { } bad)
                        Fail($"merged partition {p} row {i}: {bad} differs (mask 0x{mask:x}) ({where})");
                    i++;
                }
                if (i != want.Count) Fail($"merged partition {p}: {i} rows, {want.Count} queued (mask 0x{mask:x}) ({where})");
            }
        }

        for (var iteration = 0; iteration < Iterations; iteration++)
        {
            using var poison = usePoison ? new LifetimeSurfaceCases.PoisonPool() : null;
            IParquetBufferPool pool = poison is null ? DefaultParquetBufferPool.Shared : poison;
            var failures = new System.Collections.Concurrent.ConcurrentQueue<string>();
            var threads = Enumerable.Range(0, writers).Select(index => new Thread(() =>
            {
                try
                {
                    var parallelism = (uint)new Random(seed ^ (iteration * 37 + index)).Next(1, 17);
                    var store = Session(pool, parallelism);
                    if (store.Count != reference.Count || store.Any(f => !reference.TryGetValue(f.Key, out var r) || !r.AsSpan().SequenceEqual(f.Value)))
                        failures.Enqueue($"lifecycle writer {index} (parallelism {parallelism}) produced files that differ from the serial ones");
                    Interlocked.Increment(ref _writes);
                }
                catch (Exception e) { failures.Enqueue($"lifecycle writer {index} threw {e.GetType().Name}: {e.Message}"); }
            })).ToList();
            foreach (var t in threads) t.Start();
            foreach (var t in threads)
                if (!t.Join(TimeSpan.FromMinutes(5)))
                    failures.Enqueue("a lifecycle writer thread did not finish within 5 minutes (deadlock?)");
            if (!failures.IsEmpty)
                Fail($"iteration {iteration}: {string.Join(" | ", failures.Take(4))} ({where})");
            if (poison is not null && poison.Outstanding != 0)
                Fail($"iteration {iteration}: {poison.Outstanding} pooled buffers not returned ({where})");
        }
    }

    static byte[] WriteOnce<TRow>(Schema<TRow> schema, TRow[] rows, ParquetWriterOptions options, Stream stream, bool append, Random random,
        Action<int>? onFlush)
    {
        var writer = schema.CreateWriter(stream, options, onFlush);
        try
        {
            var i = 0;
            while (i < rows.Length)
            {
                if (append && random.Next(2) == 0)
                {
                    var n = Math.Min(rows.Length - i, random.Next(1, 600));
                    schema.Append(writer, rows[i..(i + n)]);
                    i += n;
                }
                else
                    schema.WriteRow(writer, rows[i++]);
            }
            schema.Complete(writer);
        }
        finally
        {
            writer.Dispose();
        }
        return ((MemoryStream)stream).ToArray();
    }

    static void Run<TRow>(Schema<TRow> schema, TRow[] rows, int capacity, ulong target, int writers, int readers,
        bool usePoison, bool useAppend, bool pressure, int seed, string settings)
    {
        _rows += rows.Length;
        var where = $"{schema.Name} {settings}";
        ParquetWriterOptions Options(uint parallelism, IParquetBufferPool pool) => new()
        {
            RowApiInitialRowCapacity = capacity,
            TargetRowGroupSizeBytes = target,
            RowApiMaxParallelism = parallelism,
            BufferPool = pool,
        };
        byte[] reference;
        try
        {
            reference = WriteOnce(schema, rows, Options(1, DefaultParquetBufferPool.Shared), new MemoryStream(), false, new Random(seed), null);
        }
        catch (Exception e) when (!e.Message.StartsWith("CON1", StringComparison.Ordinal))
        {
            Fail($"single-threaded writer threw {e.GetType().Name}: {e.Message} ({where})");
            return;
        }
        FullValueOracle.VerifyWritten(reference);
        var wantRows = rows.ToList();
        if (schema.ReadAndCompare(reference, new RowReaderOptions { Execution = new ParquetExecutionOptions { WorkerCount = 1 } }, wantRows) is { } refProblem)
            Fail($"reference read back: {refProblem} ({where})");

        for (var iteration = 0; iteration < Iterations; iteration++)
        {
            using var poison = usePoison ? new LifetimeSurfaceCases.PoisonPool() : null;
            IParquetBufferPool pool = poison is null ? DefaultParquetBufferPool.Shared : poison;
            using var stop = new CancellationTokenSource();
            var burners = pressure
                ? Enumerable.Range(0, 4).Select(_ => Task.Run(() =>
                {
                    while (!stop.IsCancellationRequested) Thread.SpinWait(2000);
                })).ToArray()
                : [];
            var failures = new System.Collections.Concurrent.ConcurrentQueue<string>();
            var threads = new List<Thread>();
            for (var w = 0; w < writers; w++)
            {
                var index = w;
                threads.Add(new Thread(() =>
                {
                    try
                    {
                        var random = new Random(seed ^ (iteration * 131 + index));
                        var parallelism = (uint)random.Next(1, 17);
                        var flushed = 0L;
                        var bytes = WriteOnce(schema, rows, Options(parallelism, pool), new JitterStream(seed + index), useAppend, random,
                            n => { Interlocked.Add(ref flushed, n); if (random.Next(8) == 0) Thread.Yield(); });
                        Interlocked.Increment(ref _writes);
                        if (!bytes.AsSpan().SequenceEqual(reference))
                            failures.Enqueue($"writer {index} (parallelism {parallelism}) produced {bytes.Length} bytes that differ from the single-threaded {reference.Length}");
                        else if (Interlocked.Read(ref flushed) != rows.Length)
                            failures.Enqueue($"writer {index} onFlush reported {flushed} rows, {rows.Length} written");
                    }
                    catch (Exception e) { failures.Enqueue($"writer {index} threw {e.GetType().Name}: {e.Message}"); }
                }));
            }
            for (var r = 0; r < readers; r++)
            {
                var index = r;
                threads.Add(new Thread(() =>
                {
                    try
                    {
                        var random = new Random(seed ^ (iteration * 977 + index));
                        var options = new RowReaderOptions
                        {
                            BufferPool = pool,
                            MaxReadAheadRowGroups = random.Next(0, 2),
                            Execution = new ParquetExecutionOptions { WorkerCount = random.Next(1, 17) },
                        };
                        if (schema.ReadAndCompare(reference, options, wantRows) is { } problem)
                            failures.Enqueue($"reader {index} (workers {options.Execution.WorkerCount}, read-ahead {options.MaxReadAheadRowGroups}): {problem}");
                        Interlocked.Increment(ref _reads);
                    }
                    catch (Exception e) { failures.Enqueue($"reader {index} threw {e.GetType().Name}: {e.Message}"); }
                }));
            }
            foreach (var t in threads) t.Start();
            foreach (var t in threads)
                if (!t.Join(TimeSpan.FromMinutes(5)))
                    failures.Enqueue("a writer/reader thread did not finish within 5 minutes (deadlock?)");
            stop.Cancel();
            Task.WaitAll(burners);
            if (!failures.IsEmpty)
                Fail($"iteration {iteration}: {string.Join(" | ", failures.Take(4))} ({where})");
            if (poison is not null && poison.Outstanding != 0)
                Fail($"iteration {iteration}: {poison.Outstanding} pooled buffers not returned ({where})");
        }
    }
}
