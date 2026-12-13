using Plank.Fuzzing;
using Plank.Fuzzing.Harness;

namespace Plank.Lab.Tests.Harness;

// PLANK_FUZZ_KNOWN_FINDINGS recognises only the writer OOM artifact: every library finding it used to recognise is fixed
// on Plank master b822735, so the inputs that reproduced them must now run clean, and their old fault texts must not be
// recognised any more (a reappearance is a regression and must reach AFL as a crash).
[NotInParallel]
public class KnownFindingsTests
{
    [Test]
    [Arguments("repros/rowapi-unset-column-stale-value/RUS1-stale-id.bin")]                                              // #282
    [Arguments("writer-gap-seeds/delta-binary-packed-int32/public-generic-dispatch.bin")]                                 // #289
    [Arguments("repros/statistics-ulong-in-signed-int64-order/wtm1-converter-uint-physical-in-signed-int32-delta.bin")]  // #289
    [Arguments("repros/statistics-ulong-in-signed-int64-order/wtm1-converter-ulong-physical-in-signed-int64-plain.bin")] // #289
    [Arguments("corpus/encoding-plain-int96.bin")]                                                                        // #290
    [Arguments("repros/statistics-distinct-count-zero-unordered/append-sorting-geometry-key.bin")]                       // #290
    public async Task ReproInputOfAFixedFindingRunsClean(string relativePath)
    {
        var data = File.ReadAllBytes(Path.Combine(FuzzDirectory(), relativePath));
        Exception? fault = null;
        try { PlankWriterFuzzTarget.Execute(data); }
        catch (Exception ex) { fault = ex; }

        await Assert.That(fault?.ToString()).IsNull();
    }

    [Test]
    public async Task FixedFindingsAreNoLongerRecognised()
    {
        var all = KnownFindings.ParseIds("all");
        await Assert.That(KnownFindings.AllIds).IsEquivalentTo(new[] { "writer-oom-memory-cap", "page-scan-32bit-chunk", "oversize-page-buffer", "dictionary-literal-group-overflow", "rre1-missing-group-default", "index-page-unpruned" });
        await Assert.That(KnownFindings.Match(new InvalidOperationException("Row API round trip lost 'No more row slots are available.'"), all)).IsNull();
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "written: statistics distinct_count differs from the values — row group 0, column 0 'x' (Int96, None, def=0, rep=0): distinct_count=0, actual=3"), all)).IsNull();
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "Column 'Tag' uses a converter for 'Plank.Fuzzing.RowFuzzId' and cannot be read as 'System.Int32'."), all)).IsNull();
        await Assert.That(KnownFindings.Match(new OutOfMemoryException("Array dimensions exceeded supported range.",
            new InvalidOperationException("at DatasetWriter.Enqueue")), all, "reader")).IsNull();
        await Assert.That(KnownFindings.Match(new InvalidOperationException("boom"), all)).IsNull();
    }

    [Test]
    public async Task OpenRound2FindingsAreRecognisedOnlyOnTheirRoute()
    {
        var all = KnownFindings.ParseIds("all");
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "HCK1: OpenPages rg0 c0 threw CorruptParquetException: Page size exceeds the remaining column chunk. (boundary=4294967296)"), all))
            .IsEqualTo("page-scan-32bit-chunk");
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "HCK1: OpenPages rg0 c0 threw OverflowException: Arithmetic operation resulted in an overflow. (boundary=2147483648)"), all))
            .IsEqualTo("page-scan-32bit-chunk");
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "HCK1: OpenPages rg0 c0 threw EndOfStreamException: virtual read [18446744071562068298, +1) beyond 4294908672"), all))
            .IsEqualTo("page-scan-32bit-chunk");
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "HCK1: values rg0 c0 threw ArgumentOutOfRangeException: Buffer length must be <= 2147479488. (Parameter 'minimumByteLength')"), all))
            .IsEqualTo("oversize-page-buffer");
        // The same exceptions outside HCK1, or another HCK1 failure, stay crashes.
        await Assert.That(KnownFindings.Match(new Plank.CorruptParquetException("Page size exceeds the remaining column chunk."), all)).IsNull();
        await Assert.That(KnownFindings.Match(new InvalidOperationException(
            "HCK1: values rg0 c0: value 3 is 7, expected 0 (zero filler page at 4)"), all)).IsNull();
    }

    [Test]
    public async Task OutOfMemoryIsOnlyAnArtifactForTheWriterTarget()
    {
        var all = KnownFindings.ParseIds("all");
        await Assert.That(KnownFindings.Match(new OutOfMemoryException(), all, "writer")).IsEqualTo("writer-oom-memory-cap");
        await Assert.That(KnownFindings.Match(new OutOfMemoryException(), all, "reader")).IsNull();
        await Assert.That(KnownFindings.Match(new InvalidOperationException("x", new OutOfMemoryException()), all, "writer")).IsEqualTo("writer-oom-memory-cap");
        await Assert.That(KnownFindings.Match(new OutOfMemoryException(), KnownFindings.ParseIds(""), "writer")).IsNull();
    }

    static string FuzzDirectory()
    {
        for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory is not null; directory = directory.Parent)
        {
            var fuzz = Path.Combine(directory.FullName, "fuzz");
            if (Directory.Exists(Path.Combine(fuzz, "corpus")))
                return fuzz;
        }
        throw new DirectoryNotFoundException("fuzz directory not found above " + AppContext.BaseDirectory);
    }
}
