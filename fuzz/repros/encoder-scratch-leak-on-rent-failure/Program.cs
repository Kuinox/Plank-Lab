using System.Collections.Immutable;
using System.Runtime.InteropServices;
using Plank;
using Plank.Schema;
using Plank.Writing;

// Plank master b822735 (agent delta, RGL1 "faults" kind): when IParquetBufferPool.Rent throws, the DELTA_BYTE_ARRAY and
// ALP encoders leak the scratch buffer they rented just before. DeltaByteArrayEncoding rents the prefix-length and the
// suffix-length scratch buffers back to back *before* its try/finally (three call sites), and AlpEncoding rents the vector
// offsets, then the encoded-values buffer and a page buffer writer before its try: a failure of the second rent leaves the
// first one rented forever. Other encoders (PLAIN, RLE_DICTIONARY, DELTA_LENGTH_BYTE_ARRAY, BYTE_STREAM_SPLIT, ...) return
// every buffer when the same rent fails. Expected: after the writer has failed and been disposed, every rented buffer is
// returned (Outstanding == 0) whichever rent failed.
var total = 0;
foreach (var (name, encoding, type, optional) in new (string, EncodingKind, ParquetPhysicalType, bool)[]
{
    ("DELTA_BYTE_ARRAY required", EncodingKind.DeltaByteArray, ParquetPhysicalType.ByteArray, false),
    ("DELTA_BYTE_ARRAY optional", EncodingKind.DeltaByteArray, ParquetPhysicalType.ByteArray, true),
    ("DELTA_LENGTH_BYTE_ARRAY  ", EncodingKind.DeltaLengthByteArray, ParquetPhysicalType.ByteArray, false),
    ("PLAIN byte array         ", EncodingKind.Plain, ParquetPhysicalType.ByteArray, false),
    ("ALP double (8192 values) ", EncodingKind.Alp, ParquetPhysicalType.Double, false),
    ("ALP double (400k values, one page)", EncodingKind.Alp, ParquetPhysicalType.Double, false),
})
{
    var count = name.Contains("400k") ? 400_000 : 8192;
    var leaks = new List<string>();
    for (var failAt = 1; failAt <= 400; failAt++)
    {
        var pool = new CountingPool(failAt);
        var schema = new ParquetSchema([ColumnDefinition.Leaf("c", type,
            new ColumnOptions(optional ? ParquetRepetition.Optional : ParquetRepetition.Required, ImmutableArray.Create(encoding)))]);
        try
        {
            using var stream = new MemoryStream();
            using var writer = schema.CreateWriter(stream, new ParquetWriterOptions { BufferPool = pool, TargetDataPageSizeBytes = 64u << 20 });
            var group = writer.StartRowGroup();
            if (type == ParquetPhysicalType.Double)
            {
                var column = group.CreateSerializedColumn<double>(schema.LeafColumns[0]);
                column.Serialize(Enumerable.Range(0, count).Select(i => i * 0.25).ToArray());
                group.Write(column);
            }
            else if (optional)
            {
                var column = group.CreateSerializedColumn<string?>(schema.LeafColumns[0]);
                column.Serialize(Enumerable.Range(0, count).Select(i => i % 3 == 0 ? null : "value-" + i).ToArray());
                group.Write(column);
            }
            else
            {
                var column = group.CreateSerializedColumn<string>(schema.LeafColumns[0]);
                column.Serialize(Enumerable.Range(0, count).Select(i => "value-" + i).ToArray());
                group.Write(column);
            }
            writer.CloseFile();
        }
        catch (InjectedRentFailure)
        {
        }
        if (!pool.Fired)
            break; // every rent of the write has been failed once
        if (pool.Outstanding != 0)
            leaks.Add($"rent #{failAt} failed -> {pool.Outstanding} buffer(s) never returned, rented by {pool.LeakSites}");
    }
    total += leaks.Count;
    Console.WriteLine($"{name}: {(leaks.Count == 0 ? "no leak" : string.Join("; ", leaks.Take(4)) + (leaks.Count > 4 ? $" (+{leaks.Count - 4} more)" : ""))}");
}
Console.WriteLine(total == 0 ? "OK: every buffer returned" : $"BUG: {total} failing rents leaked pooled buffers");
return total == 0 ? 0 : 1;

sealed class InjectedRentFailure() : IOException("injected rent failure");

sealed class CountingPool(int failAt) : IParquetBufferPool
{
    readonly HashSet<nint> _live = [];
    readonly Dictionary<nint, string> _sites = [];
    // The innermost Plank frame that rented each live buffer.
    public string LeakSites { get { lock (_live) return string.Join(", ", _live.Select(a => _sites[a])); } }
    int _rents;
    public bool Fired;
    public int Outstanding { get { lock (_live) return _live.Count; } }

    public ParquetBuffer Rent(uint minimumByteLength)
    {
        if (Interlocked.Increment(ref _rents) == failAt) { Fired = true; throw new InjectedRentFailure(); }
        if (minimumByteLength == 0) return default;
        const int Offset = 64; // ParquetBuffer requires a 64-byte aligned payload offset
        var allocation = Marshal.AllocHGlobal((nint)minimumByteLength + Offset);
        var site = new System.Diagnostics.StackTrace(1).GetFrames()
            .Select(f => f.GetMethod()).FirstOrDefault(m => m?.DeclaringType?.Namespace?.StartsWith("Plank.Writing") == true && m.Name != "RentScratch");
        lock (_live) { _live.Add(allocation); _sites[allocation] = $"{site?.DeclaringType?.Name}.{site?.Name}"; }
        return ParquetBuffer.Create(allocation, (int)minimumByteLength + Offset, Offset, (int)minimumByteLength, a =>
        {
            lock (_live)
                if (!_live.Remove(a)) throw new InvalidOperationException("returned twice");
            Marshal.FreeHGlobal(a);
        });
    }
}
