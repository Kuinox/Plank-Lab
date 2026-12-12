// Parquet.Net 6 over every file in a directory: open, schema, every row group, every column, statistics.
var errors = new Dictionary<string, List<string>>();
var ok = 0;
foreach (var path in Directory.GetFiles(args[0], "*.parquet").Order())
{
    try
    {
        using var stream = File.OpenRead(path);
        await using var reader = await Parquet.ParquetReader.CreateAsync(stream);
        long rows = 0;
        for (var g = 0; g < reader.RowGroupCount; g++)
        {
            using var rg = reader.OpenRowGroupReader(g);
            rows += rg.RowCount;
            foreach (var field in reader.Schema.DataFields)
            {
                _ = rg.GetStatistics(field);
            }
        }
        stream.Position = 0;
        var untyped = await Parquet.Serialization.ParquetSerializer.DeserializeUntypedAsync(stream);
        long values = untyped.Data.Count;
        if (values != rows) throw new InvalidDataException($"untyped deserialization returned {values} rows, metadata {rows}");
        ok++;
    }
    catch (Exception e)
    {
        var inner = e; while (inner.InnerException is not null) inner = inner.InnerException;
        var key = $"{inner.GetType().Name}: {System.Text.RegularExpressions.Regex.Replace(inner.Message, @"\d+", "N")}";
        if (key.Length > 160) key = key[..160];
        (errors.TryGetValue(key, out var l) ? l : errors[key] = []).Add(Path.GetFileName(path));
    }
}
Console.WriteLine($"Parquet.Net read {ok} files fully");
foreach (var (k, v) in errors.OrderByDescending(e => e.Value.Count))
    Console.WriteLine($"{v.Count}\t{k}\t{v[0]}");
static class Api { }
