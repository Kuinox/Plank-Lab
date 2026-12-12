using Parquet;
using Parquet.Serialization;
// Parquet.Net 6 writer across its options, for Plank's readers.
var dir = args[0]; Directory.CreateDirectory(dir);
var rnd = new Random(606);
var made = 0;
for (var n = 0; n < int.Parse(args[1]); n++)
{
    var rows = Enumerable.Range(0, rnd.Next(0, 300)).Select(i => new Rec
    {
        I = i * 7919 - 5, L = i % 5 == 0 ? null : i * 1_000_000_007L, D = i / 7.0, F = i % 3 == 0 ? null : i / 3f,
        S = i % 4 == 0 ? null : new string((char)('a' + i % 26), i % 20), B = i % 2 == 0,
        Dec = i * 1.25m, Dt = new DateTime(2000, 1, 1).AddMinutes(i * 37), G = new Guid(i, 0, 0, new byte[8]),
        Day = DateOnly.FromDayNumber(730000 + i), Time = TimeOnly.FromTimeSpan(TimeSpan.FromSeconds(i * 13)),
        Ints = i % 3 == 0 ? null : Enumerable.Range(0, i % 5).ToList(),
        Tags = i % 6 == 0 ? null : new Dictionary<string, int> { ["k" + i % 7] = i },
        Child = i % 4 == 1 ? null : new Sub { X = i, Y = i % 2 == 0 ? null : "y" + i },
    }).ToList();
    var opts = new ParquetOptions
    {
        CompressionMethod = new[] { CompressionMethod.None, CompressionMethod.Snappy, CompressionMethod.Gzip, CompressionMethod.Zstd, CompressionMethod.Brotli, CompressionMethod.Lz4Raw }[rnd.Next(6)],
        RowGroupSize = new int?[] { null, 1, 7, 100 }[rnd.Next(4)],
        DictionaryEncodingThreshold = new[] { 0.0, 0.8, 1.0 }[rnd.Next(3)],
        DictionaryEncodingSampleSize = new[] { 1, 100, 1000 }[rnd.Next(3)],
        UseDateOnlyTypeForDates = rnd.Next(2) == 0,
        UseTimeOnlyTypeForTimeMicros = rnd.Next(2) == 0,
    };
    var path = Path.Combine(dir, $"parquetnet-{n:D4}-{opts.CompressionMethod}-{opts.RowGroupSize?.ToString() ?? "all"}.parquet");
    try { await ParquetSerializer.SerializeAsync(rows, path, opts, null, default); made++; }
    catch (Exception e) { Console.Error.WriteLine($"skip: {e.GetType().Name}: {e.Message}"); }
}
Console.WriteLine($"wrote {made}");
class Sub { public int X { get; set; } public string? Y { get; set; } }
class Rec
{
    public int I { get; set; }
    public long? L { get; set; }
    public double D { get; set; }
    public float? F { get; set; }
    public string? S { get; set; }
    public bool B { get; set; }
    public decimal Dec { get; set; }
    public DateTime Dt { get; set; }
    public Guid G { get; set; }
    public DateOnly Day { get; set; }
    public TimeOnly Time { get; set; }
    public List<int>? Ints { get; set; }
    public Dictionary<string, int>? Tags { get; set; }
    public Sub? Child { get; set; }
}
