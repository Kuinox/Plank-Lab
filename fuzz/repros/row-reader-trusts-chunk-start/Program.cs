using Plank.Fuzzing;
using Plank.Reading;
using Plank.Reading.Logical;
var bytes = File.ReadAllBytes(args[0]);
void T(string n, Func<string> f) { try { Console.WriteLine($"{n}: {f()}"); } catch (Exception e) { Console.WriteLine($"{n}: {e.GetType().Name}: {e.Message}"); } }
for (var g = 0; g < 3; g++)
{
    var gg = g;
    T($"Column<long?> rg{g} b", () => { using var r = new ParquetReader(); r.Reset(new MemoryReadSource(bytes)); var l = new List<long?>(); foreach (var b in r.RowGroups[gg].Column<long?>(1)) l.AddRange(b.Values.ToArray()); return $"{l.Count} values, last {string.Join(",", l.TakeLast(3))}"; });
    T($"NestedColumn<long> rg{g} b", () => { using var r = new ParquetReader(); r.Reset(new MemoryReadSource(bytes)); var n = 0; foreach (var b in r.RowGroups[gg].NestedColumn<long>(1)) n += b.DefinitionLevels.Length; return $"{n} levels"; });
}
T("row reader", () => { using var r = MetRow.CreateRowReader(new MemoryReadSource(bytes)); var n = 0; var tail = new List<long?>(); while (r.MoveNext()) { n++; tail.Add(r.Current.B); } return $"{n} rows, b tail {string.Join(",", tail.TakeLast(5))}"; });
T("row reader 1 worker", () => { using var r = MetRow.CreateRowReader(new MemoryReadSource(bytes), options: new Plank.RowApi.RowReaderOptions { Execution = new Plank.ParquetExecutionOptions { WorkerCount = 1 }, MaxReadAheadRowGroups = 0 }); var n = 0; while (r.MoveNext()) n++; return $"{n} rows"; });
