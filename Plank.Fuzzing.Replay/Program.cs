using System.Diagnostics;

namespace Plank.Fuzzing.Replay;

// Replays fuzz inputs through the targets in-process, without AFL and without
// SharpFuzz instrumentation.
//
// Why this exists: the fleet reports AFL's own bitmap coverage, which says how
// much of the *instrumented edge space* it has hit — a number that keeps
// climbing while entire decoders sit at zero. The only way to tell which Plank
// code a corpus actually reaches is to run a coverage profiler over it, and a
// profiler cannot attach to the AFL harness (it is a fork server, and the
// assemblies are already rewritten by SharpFuzz). So this project references
// the same targets from a plain console app that a profiler can wrap:
//
//     coverlet <replay dll> --target dotnet --targetargs "<replay dll> reader <corpus>" \
//         --format cobertura --include "[Plank]*"
//
// Exceptions are swallowed by design: a corpus is mostly malformed files, and
// the point is which code ran, not whether it liked the input.
static class Program
{
    static int Main(string[] args)
    {
        // verdict <file>...: Plank's verdict per column (file-schema physical read), with the exception, for triage.
        if (args.Length >= 2 && args[0] == "verdict")
        {
            foreach (var path in args[1..])
            {
                var bytes = File.ReadAllBytes(path);
                if (bytes.Length > 5 && !bytes.AsSpan(0, 4).SequenceEqual("PAR1"u8) && bytes.AsSpan(1, 4).SequenceEqual("PAR1"u8))
                    bytes = bytes[1..];
                try
                {
                    using var reader = new Plank.Reading.Logical.ParquetReader();
                    reader.Reset(new Plank.Reading.MemoryReadSource(bytes));
                    for (var g = 0; g < reader.RowGroups.Count; g++)
                        for (var c = 0; c < reader.Schema.LeafColumns.Length; c++)
                        {
                            try
                            {
                                var trace = ColumnTrace.CapturePlank(reader.RowGroups[g], reader.Schema.LeafColumns[c]);
                                Console.WriteLine($"VERDICT\t{path}\t{g}\t{c}\taccept\t{trace.EntryCount} entries");
                            }
                            catch (Exception e)
                            {
                                Console.WriteLine($"VERDICT\t{path}\t{g}\t{c}\t{e.GetType().Name}\t{e.Message}");
                                Console.WriteLine(e.StackTrace?.Split('\n').FirstOrDefault(static l => l.Contains("Plank.", StringComparison.Ordinal) && !l.Contains("Fuzzing", StringComparison.Ordinal))?.Trim());
                            }
                        }
                }
                catch (Exception e)
                {
                    Console.WriteLine($"VERDICT\t{path}\tfile\t{e.GetType().Name}\t{e.Message}");
                }
            }
            return 0;
        }

        // Structure-aware page mutation (StructuredPageMutator): structured <per-seed> <rng-seed> <dump-dir> <file|dir>...
        if (args.Length >= 5 && args[0] == "structured")
        {
            var seeds = new List<string>();
            foreach (var input in args[4..])
                if (File.Exists(input)) seeds.Add(input);
                else if (Directory.Exists(input)) seeds.AddRange(Directory.EnumerateFiles(input, "*", SearchOption.AllDirectories));
            StructuredPageMutator.Run(seeds, int.Parse(args[1], System.Globalization.CultureInfo.InvariantCulture),
                int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture), args[3], Console.Out);
            return 0;
        }

        // Cross-writer seeds (Arrow-written plans) without building the instrumented writer target.
        if (args is ["--generate-cross-writer", var crossDirectory])
        {
            Console.WriteLine($"wrote {CrossWriterCorpusGenerator.Generate(crossDirectory)} cross-writer seeds");
            return 0;
        }

        if (args.Length < 2)
        {
            Console.Error.WriteLine("usage: Plank.Fuzzing.Replay <reader|writer|merger|both> <dir> [<dir>...]");
            return 2;
        }

        // Plank-written seeds across the writer option matrix (for `structured`): writer-matrix <dir> <count> <seed>
        if (args.Length >= 4 && args[0] == "writer-matrix")
        {
            var count = WriterMatrixSeeds.Write(args[1], int.Parse(args[2], System.Globalization.CultureInfo.InvariantCulture),
                int.Parse(args[3], System.Globalization.CultureInfo.InvariantCulture));
            Console.WriteLine($"writer-matrix: {count} files in {args[1]}");
            return 0;
        }

        if (args[0] == "guard-selftest")
            return GuardSelfTest.Run(args[1]);

        var target = args[0];
        var files = new List<string>();
        foreach (var directory in args[1..])
        {
            if (File.Exists(directory))
            {
                files.Add(directory);
                continue;
            }

            if (!Directory.Exists(directory))
            {
                Console.Error.WriteLine($"no such input: {directory}");
                return 2;
            }

            // AFL queues nest one directory per worker, so recurse; skip the
            // bookkeeping files AFL writes alongside the inputs.
            foreach (var file in Directory.EnumerateFiles(directory, "*", SearchOption.AllDirectories))
            {
                var name = Path.GetFileName(file);
                if (name.StartsWith('.') || name is "fuzzer_stats" or "fuzz_bitmap" or "plot_data" or "cmdline")
                    continue;
                files.Add(file);
            }
        }

        Console.WriteLine($"replaying {files.Count} inputs through '{target}'"
            + (GuardMemory.Enabled ? $" (PLANK_FUZZ_GUARD={GuardMemory.ModeName}: page-guarded inputs and buffers)" : ""));
        var stopwatch = Stopwatch.StartNew();
        var faulted = 0;
        var mismatches = 0;
        for (var i = 0; i < files.Count; i++)
        {
            byte[] data;
            try
            {
                data = File.ReadAllBytes(files[i]);
                ReadApiMatrix.CurrentFile = Path.GetFileName(files[i]);
            }
            catch (IOException)
            {
                // A live fleet rewrites its queue underneath us; a vanished
                // input is not worth aborting a measurement run over.
                continue;
            }

            try
            {
                if (!Replay(target, data, files[i]))
                    faulted++;
            }
            catch (ReaderAcceptanceMismatchException mismatch)
            {
                // The fleet buckets these; a coverage measurement has to keep
                // going or it only measures the queue up to the first finding.
                mismatches++;
                // Both messages: the outer one says which check fired (and which side
                // rejected), the inner one is the reader's own diagnostic.
                var detail = mismatch.InnerException is { } inner
                    ? $"{inner.Message} | {mismatch.Message}"
                    : mismatch.Message;
                Console.Error.WriteLine($"MISMATCH\t{files[i]}\t{detail.Replace('\n', ' ')}");
            }
            catch (Exception error)
            {
                // The fleet would record this input as a crash; name it before the process dies.
                Console.Error.WriteLine($"CRASH\t{files[i]}\t{error.GetType().FullName}\t{error.Message.Replace('\n', ' ')}");
                // Coverage measurements need to reach later queue entries even
                // when an older saved input still triggers a library defect.
                // Keep the default replay behavior fatal for ordinary triage.
                if (Environment.GetEnvironmentVariable("PLANK_FUZZ_CONTINUE_ON_CRASH") != "1")
                    throw;
                faulted++;
            }

            if ((i + 1) % 2000 == 0)
                Console.WriteLine($"  {i + 1}/{files.Count} ({stopwatch.Elapsed.TotalSeconds:F0}s)");
        }

        Console.WriteLine($"done: {files.Count} inputs, {faulted} threw outside the expected set, {mismatches} oracle mismatches, "
            + $"{ColumnTrace.ComparedColumns} columns / {ColumnTrace.ComparedValues} values compared with Arrow, {LogicalOracle.ComparedValues} logical values checked, "
            + $"{stopwatch.Elapsed.TotalSeconds:F0}s");
        Console.WriteLine($"full-value oracle: {FullValueOracle.CheckedFiles} accepted + {FullValueOracle.CheckedWrittenFiles} written files, "
            + $"{FullValueOracle.CheckedStatistics} chunk statistics vs Arrow, {FullValueOracle.CheckedPages} pages, "
            + $"{FullValueOracle.CheckedBloomValues} bloom values, {FullValueOracle.CheckedSortedRows} sorted-row pairs, {FullValueOracle.CheckedNestedLogicalValues} nested logical values");
        Console.WriteLine($"read-API matrix: {ReadApiMatrix.Reads} column reads + {ReadApiMatrix.RowReads} row-reader passes, {ReadApiMatrix.Values} values, {ReadApiMatrix.Refusals} refusals, {ReadApiMatrix.Pages} pages, {ReadApiMatrix.KnownUnsignedWraps} out-of-range annotated unsigned wraps, {ReadApiMatrix.ConverterReads} converter reads");
        return 0;
    }

    static readonly bool EchoInputs = Environment.GetEnvironmentVariable("PLANK_REPLAY_ECHO") == "1";

    static bool Replay(string target, byte[] data, string file)
    {
        // PLANK_FUZZ_GUARD=end|start: an out-of-bounds access kills the process with a fatal AccessViolation and its
        // managed stack; this line names the input first. The input bytes are handed over in a page-guarded array,
        // released (PROT_NONE) when the input is done.
        // PLANK_REPLAY_ECHO=1 names every input the same way without guard mode (checked-access replays attribute
        // PLANK-OOB lines and deaths to the input, fuzz/tools/checked-replay.py).
        if (GuardMemory.Enabled || EchoInputs)
            Console.Error.WriteLine($"GUARD-INPUT\t{file}");
        using var guardScope = GuardScope.Begin();
        if (GuardMemory.Enabled)
            data = GuardMemory.ToArray(data);
        try
        {
            switch (target)
            {
                case "reader":
                    PlankReaderFuzzTarget.Execute(data);
                    break;
                case "writer":
                    PlankWriterFuzzTarget.Execute(data);
                    break;
                case "merger":
                    PlankMergerFuzzTarget.Execute(data);
                    break;
                case "both":
                    PlankReaderFuzzTarget.Execute(data);
                    PlankWriterFuzzTarget.Execute(data);
                    break;
                default:
                    throw new ArgumentException($"unknown target '{target}'", nameof(target));
            }

            return true;
        }
        catch (ArgumentException)
        {
            throw;
        }
        catch (ReaderAcceptanceMismatchException)
        {
            throw;
        }
        catch (Exception error)
        {
            // Everything else is the corpus doing its job.
            Console.Error.WriteLine($"FAULT\t{file}\t{error.GetType().FullName}\t{error.Message.Replace('\n', ' ')}");
            if (Environment.GetEnvironmentVariable("PLANK_REPLAY_TRACE") == "1")
                Console.Error.WriteLine(error.ToString());
            return false;
        }
    }
}
