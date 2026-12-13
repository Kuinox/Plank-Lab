using System.Text;

namespace Plank.Fuzzing.Harness;

// Recognises faults that are already documented library findings (fuzz/FINDINGS.md), by their
// precise signature, so that an AFL build can keep exploring instead of re-finding them.
//
// PLANK_FUZZ_KNOWN_FINDINGS = comma-separated ids, or "all". Unset (the default, and always for the
// replay driver) means nothing is recognised. A recognised fault is NOT reported to AFL as a crash;
// it is counted in $PLANK_FUZZ_CRASH_DIR/known-findings-<target>-<pid>.txt instead.
//
// Every signature is matched against exception.ToString() (the whole chain with inner exceptions and stack
// traces) and is deliberately narrow: a different message or call site stays a crash.
internal static class KnownFindings
{
    // Every library finding that used to be listed here (#276, distinct-count-zero-unordered, uint-ulong-signed-stats,
    // chunk-info-equality, decimal-without-annotation, page-size-int-max, dataset-append-latest-converter,
    // stale-scalar-slot-reuse, negative-workercount, pending-row-capacity-oom, default-struct-nre,
    // page-metadata-scan-overflow) is fixed on Plank master b822735 (#276, #279-#299): their signatures were removed
    // on 2026-12-12 so that a reappearance is reported as a crash (a regression), even under "all".
    internal static readonly string[] AllIds =
    [
        "writer-oom-memory-cap",                // not a library finding: the writer target's drawn buffer options need a few GB;
                                                // under a container memory cap (heap limit = 75%) a long-lived worker OOMs. Writer only:
                                                // an OOM while reading an untrusted file would be a real finding.
        "page-scan-32bit-chunk",                // open (round 2): PageMetadataReader.ScanPageLocations keeps 32-bit arithmetic after #292
                                                // (repros/page-scan-64bit-chunk), as reported by the HCK1 route only.
        "oversize-page-buffer",                 // open (round 2, minor): a legal page of 2147479489..2^31-1 bytes hits the pool's
                                                // ArgumentOutOfRangeException, as reported by the HCK1 route only.
        "dictionary-literal-group-overflow",    // open (round 2, THE canary, repros/dictionary-literal-group-overflow): the generic
                                                // DecodeDictionaryIndexesIntoBuffer<T> literal branch wraps (header>>1)*8U; reported as
                                                // an AOORE/IOORE from DecodeDictionaryLiteralIndexes or a checked-build PLANK-OOB.
        "rre1-missing-group-default",            // probable oracle gap (round 2, repros/row-evolution-renamed-nested-lost): RRE1 expects `new Group()` for a
                                                // group column absent from the file under MaterializeDefault; the documented behaviour is the CLR default (null).
        "index-page-unpruned",                  // open (round 2, repros/logical-reader-index-page): unpruned Column<T> refuses INDEX_PAGE.
    ];

    static readonly HashSet<string> Enabled = Parse(Environment.GetEnvironmentVariable("PLANK_FUZZ_KNOWN_FINDINGS"));
    static readonly Dictionary<string, long> Counts = new();
    static readonly object Gate = new();
    static long _hits;

    internal static bool Active => Enabled.Count > 0;

    static HashSet<string> Parse(string? value)
    {
        var set = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(value))
            return set;
        foreach (var part in value.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (part == "all")
                foreach (var id in AllIds)
                    set.Add(id);
            else
                set.Add(part);
        }
        return set;
    }

    /// <summary>Returns the id of the known finding the exception matches, or null (also when none is enabled).</summary>
    internal static string? Match(Exception exception, IReadOnlySet<string>? enabled = null, string? targetName = null)
    {
        enabled ??= Enabled;
        if (enabled.Count == 0)
            return null;
        var text = exception.ToString();
        foreach (var id in AllIds)
            if (enabled.Contains(id) && Matches(id, exception, text, targetName))
                return id;
        return null;
    }

    internal static IReadOnlySet<string> ParseIds(string value) => Parse(value);

    static bool Matches(string id, Exception e, string t, string? targetName)
    {
        bool Chain<T>() where T : Exception
        {
            for (Exception? x = e; x is not null; x = x.InnerException)
                if (x is T) return true;
            return false;
        }

        switch (id)
        {
            case "writer-oom-memory-cap":
                return targetName == "writer" && Chain<OutOfMemoryException>();
            case "page-scan-32bit-chunk":
                return t.Contains("HCK1: OpenPages rg", StringComparison.Ordinal) &&
                       (t.Contains("CorruptParquetException: Page size exceeds the remaining column chunk.", StringComparison.Ordinal) ||
                        t.Contains("OverflowException: Arithmetic operation resulted in an overflow.", StringComparison.Ordinal) ||
                        // case C: the wrapped page size sends the scan offset below zero (read at 2^64 - ~2^31)
                        t.Contains("EndOfStreamException: virtual read [184467440715", StringComparison.Ordinal));
            case "oversize-page-buffer":
                return t.Contains("HCK1: ", StringComparison.Ordinal) &&
                       t.Contains("ArgumentOutOfRangeException: Buffer length must be <= 2147479488.", StringComparison.Ordinal);
            case "dictionary-literal-group-overflow":
                return t.Contains("ColumnChunkReader.DecodeDictionaryLiteralIndexes", StringComparison.Ordinal) ||
                       (t.Contains("ColumnChunkReader.DecodeDictionaryIndexesIntoBuffer", StringComparison.Ordinal) &&
                        (Chain<ArgumentOutOfRangeException>() || Chain<IndexOutOfRangeException>()));
            case "rre1-missing-group-default":
                return t.Contains("evolved read lost 'P", StringComparison.Ordinal) &&
                       t.Contains("miss=MaterializeDefault", StringComparison.Ordinal) &&
                       System.Text.RegularExpressions.Regex.IsMatch(t, @"evolved read lost 'P\d+' \(Rnd\d+_R\d+\)");
            case "index-page-unpruned":
                return t.Contains("Page type 'IndexPage' with encoding", StringComparison.Ordinal) &&
                       t.Contains("cannot be decoded into pooled values", StringComparison.Ordinal);
            default:
                return false;
        }
    }

    /// <summary>Counts a recognised fault; the counts are written beside the crash dir (or /tmp).</summary>
    internal static void Record(string targetName, string id)
    {
        lock (Gate)
        {
            Counts[id] = Counts.GetValueOrDefault(id) + 1;
            // Write on the first sighting of an id and then every 64 hits, not on every execution.
            if (Counts[id] != 1 && (++_hits & 63) != 0)
                return;
            try
            {
                var dir = Environment.GetEnvironmentVariable("PLANK_FUZZ_CRASH_DIR");
                if (string.IsNullOrEmpty(dir)) dir = "/tmp";
                Directory.CreateDirectory(dir);
                var sb = new StringBuilder();
                foreach (var kv in Counts.OrderBy(k => k.Key, StringComparer.Ordinal))
                    sb.Append(kv.Key).Append('\t').Append(kv.Value).Append('\n');
                File.WriteAllText(Path.Combine(dir, $"known-findings-{targetName}-{Environment.ProcessId}.txt"), sb.ToString());
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }
}
