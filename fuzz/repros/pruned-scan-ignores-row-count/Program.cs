using Plank.Reading;
using Plank.Reading.Logical;
var bytes = File.ReadAllBytes(args[0]);
var g = int.Parse(args[1]); var c = int.Parse(args[2]); var mask = Convert.ToInt32(args[3], 16);
using (var r0 = new ParquetReader()) { r0.Reset(new MemoryReadSource(bytes)); Console.WriteLine($"rg{g} num_rows={r0.RowGroups[g].RowCount}"); }
try { using var r = new ParquetReader(); r.Reset(new MemoryReadSource(bytes)); var n = 0; foreach (var b in r.RowGroups[g].Column<long?>(c)) n += b.Count; Console.WriteLine($"unpruned: {n} values"); }
catch (Exception e) { Console.WriteLine($"unpruned: {e.GetType().Name}: {e.Message}"); }
try
{
    using var r = new ParquetReader();
    var kept = new List<string>();
    r.Reset(new MemoryReadSource(bytes), (in ParquetDataPageMetadata p) => { var keep = (mask >> (p.PageOrdinal % 12) & 1) != 0; if (p.RowGroupIndex == g) kept.Add($"#{p.PageOrdinal}@{p.Offset} rows={p.RowCount} first={p.FirstRowIndex} keep={keep}"); return keep; });
    var n = 0; foreach (var b in r.RowGroups[g].Column<long?>(c)) n += b.Count;
    Console.WriteLine($"pruned mask 0x{mask:x}: {n} values; pages seen: {string.Join(" | ", kept)}");
}
catch (Exception e) { Console.WriteLine($"pruned: {e.GetType().Name}: {e.Message}"); }
