using Plank.Reading;
using Plank.Reading.Logical;

// Plank master b822735 (agent delta, logical-limits check): the same instant before 1970 with a sub-tick nanosecond part
// becomes a different DateTime depending on how the file stores it. An INT64 TIMESTAMP(NANOS) value is converted with
// raw / 100 (truncation toward zero: ColumnChunkReader.Timestamps.cs NanosTimestamp.ToTicks, "Preserve truncation toward
// zero, including negative sub-tick timestamps"), while INT96 (julian day + non-negative nanoseconds of the day) is
// floored. Both files below were written by pyarrow 26 from the same nanosecond values; pyarrow reads both as the same
// instants (-1 ns is 1969-12-31 23:59:59.999999999), and floors when it converts to coarser units.
// Expected: one rule for both encodings (floor keeps an instant before the epoch before it, and matches INT96 and pyarrow).
var int64Nanos = Convert.FromBase64String("UEFSMRUEFXAVcEwVDhUAEgAA//////////+d/////////5v/////////av////////8BAAAAAAAAgAEAAAAAAAAAAAAAAAAAAAAVABUWFRYsFQ4VEBUGFQYcGAgBAAAAAAAAABgIAQAAAAAAAIAWACgIAQAAAAAAAAAYCAEAAAAAAACAEREAAAACAAAADgEDA4jGGhUEGSw1ABgGc2NoZW1hFQIAFQQlAhgCbnNsjBIcPAAAAAAAFg4ZHBkcJgAcFQQZNQAGEBkYAm5zFQAWDhagAhagAiaUASYIHBgIAQAAAAAAAAAYCAEAAAAAAACAFgAoCAEAAAAAAAAAGAgBAAAAAAAAgBERABksFQQVABUCABUAFRAVAgA8KQYZJgAOAAAAFqACFg4mCBagAgAZHBgMQVJST1c6c2NoZW1hGKwBLy8vLy8zZ0FBQUFRQUFBQUFBQUtBQXdBQmdBRkFBZ0FDZ0FBQUFBQkJBQU1BQUFBQ0FBSUFBQUFCQUFJQUFBQUJBQUFBQUVBQUFBVUFBQUFFQUFVQUFnQUJnQUhBQXdBQUFBUUFCQUFBQUFBQUFFS0VBQUFBQndBQUFBRUFBQUFBQUFBQUFJQUFBQnVjd0FBQUFBR0FBZ0FCZ0FHQUFBQUFBQURBQUFBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjYuMC4xGRwcAAAAggEAAFBBUjE=");
var int96 = Convert.FromBase64String("UEFSMRUEFagBFagBTBUOFQASAAD//06RlE4AAIs9JQCd/06RlE4AAIs9JQCb/06RlE4AAIs9JQBq/06RlE4AAIs9JQABAACvsQAAAIycIwABAAAAAAAAAIw9JQAAAAAAAAAAAIw9JQAVABUWFRYsFQ4VEBUGFQYcAAAAAgAAAA4BAwOIxhoVBBksNQAYBnNjaGVtYRUCABUGJQIYBWludDk2ABYOGRwZHCYAHBUGGTUABhAZGAVpbnQ5NhUAFg4WhAIWhAIm0AEmCCksFQQVABUCABUAFRAVAgA8KQYZJgAOAAAAFoQCFg4mCBaEAgAZHBgMQVJST1c6c2NoZW1hGKwBLy8vLy8zZ0FBQUFRQUFBQUFBQUtBQXdBQmdBRkFBZ0FDZ0FBQUFBQkJBQU1BQUFBQ0FBSUFBQUFCQUFJQUFBQUJBQUFBQUVBQUFBVUFBQUFFQUFVQUFnQUJnQUhBQXdBQUFBUUFCQUFBQUFBQUFFS0VBQUFBQndBQUFBRUFBQUFBQUFBQUFVQUFBQnBiblE1TmdBR0FBZ0FCZ0FHQUFBQUFBQURBQUFBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjYuMC4xGRwcAAAAUQEAAFBBUjE=");
long[] raw = [-1, -99, -101, -150, -9223372036854775807, 1, 0];
var a = Read(int64Nanos);
var b = Read(int96);
var differ = 0;
Console.WriteLine($"{"raw ns",22} {"INT64 NANOS -> ticks",22} {"INT96 -> ticks",22}");
for (var i = 0; i < raw.Length; i++)
{
    var ta = (a[i] - DateTime.UnixEpoch).Ticks;
    var tb = (b[i] - DateTime.UnixEpoch).Ticks;
    if (ta != tb) differ++;
    Console.WriteLine($"{raw[i],22} {ta,22} {tb,22}{(ta != tb ? "   <- differ" : "")}");
}
Console.WriteLine(differ == 0 ? "OK: same DateTime from both encodings" : $"BUG: {differ} instants read differently from INT64 NANOS and INT96");
return differ == 0 ? 0 : 1;

static List<DateTime> Read(byte[] file)
{
    using var reader = new ParquetReader();
    reader.Reset(new MemoryReadSource(file));
    var values = new List<DateTime>();
    foreach (var buffer in reader.RowGroups[0].Column<DateTime?>(0))
        foreach (var v in buffer.Values) values.Add(v!.Value);
    return values;
}
