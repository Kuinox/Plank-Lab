using Plank.Reading;
using Plank.Reading.Logical;

// Plank master b822735 (agent delta, logical-limits refusal log): NestedColumn<decimal> refuses every DECIMAL stored as
// FIXED_LEN_BYTE_ARRAY (Plank's own documented mapping for decimal, and the default of pyarrow and DuckDB) with
// NotSupportedException "Page type 'DataPage' with encoding 'Plain' for nested column ... cannot be decoded into pooled
// values of type 'System.Decimal'", while the same column type is read as decimal by the flat Column<decimal?> and the
// INT32-stored decimal by NestedColumn<decimal>. Cause: ColumnChunkReader.TryDecodeNestedPageIntoNative declines when T is
// not BinaryValueDescriptor but the physical type is binary, and there is no decimal conversion on the nested path.
// Two pyarrow 26 files, same values (list<decimal(9,2)> 'l' and flat decimal(9,2) 'f'): FLBA (default) and INT32
// (store_decimal_as_integer).
var flba = Convert.FromBase64String("UEFSMRUEFRgVGEwVBhUAEgAAAAAAff///qI7msn/FQAVIhUiLBUMFRAVBhUGHBgEO5rJ/xgE///+ohYGKAQ7msn/GAT///6iEREAAAACAAAAAwYDAAAAA3sMAgMkABUEFRgVGEwVBhUAEgAAAAAAff///qI7msn/FQAVFBUULBUIFRAVBhUGHBgEO5rJ/xgE///+ohYCKAQ7msn/GAT///6iEREAAAACAAAAAw0CAyQAFQQZXDUAGAZzY2hlbWEVBAA1AhgBbBUCFQZMPAAAADUEGARsaXN0FQIAFQ4VCBUCGAdlbGVtZW50JQoVBBUSLFwVBBUSAAAAFQ4VCBUCGAFmJQoVBBUSLFwVBBUSAAAAFggZHBksJgAcFQ4ZNQAGEBk4AWwEbGlzdAdlbGVtZW50FQAWDBa0ARa0ASY8JggcGAQ7msn/GAT///6iFgYoBDuayf8YBP///qIREQAZLBUEFQAVAgAVABUQFQIAPCkmCAQZRgICAgYAAAAmABwVDhk1AAYQGRgBZhUAFggWpgEWpgEm8AEmvAEcGAQ7msn/GAT///6iFgIoBDuayf8YBP///qIREQAZLBUEFQAVAgAVABUQFQIAPCkGGSYCBgAAABbaAhYIJggW2gIAGRwYDEFSUk9XOnNjaGVtYRisAi8vLy8vOWdBQUFBUUFBQUFBQUFLQUF3QUJnQUZBQWdBQ2dBQUFBQUJCQUFNQUFBQUNBQUlBQUFBQkFBSUFBQUFCQUFBQUFJQUFBQTBBQUFBQkFBQUFLai8vLzhBQUFFSEVBQUFBQlFBQUFBRUFBQUFBQUFBQUFFQUFBQm1BQUFBbFAvLy93a0FBQUFDQUFBQTFQLy8vd0FBQVF3VUFBQUFIQUFBQUFRQUFBQUJBQUFBSkFBQUFBRUFBQUJzQUFBQUJBQUVBQVFBQUFBUUFCUUFDQUFHQUFjQURBQUFBQkFBRUFBQUFBQUFBUWNRQUFBQUlBQUFBQVFBQUFBQUFBQUFCQUFBQUdsMFpXMEFBQUFBQ0FBTUFBUUFDQUFJQUFBQUNRQUFBQUlBQUFBPQAYIHBhcnF1ZXQtY3BwLWFycm93IHZlcnNpb24gMjYuMC4xGSwcAAAcAAAAlwIAAFBBUjE=");
var int32 = Convert.FromBase64String("UEFSMRUEFRgVGEwVBhUAEgAAfQAAAKL+////yZo7FQAVIhUiLBUMFRAVBhUGHBgE/8maOxgEov7//xYGKAT/yZo7GASi/v//EREAAAACAAAAAwYDAAAAA3sMAgMkABUEFRgVGEwVBhUAEgAAfQAAAKL+////yZo7FQAVFBUULBUIFRAVBhUGHBgE/8maOxgEov7//xYCKAT/yZo7GASi/v//EREAAAACAAAAAw0CAyQAFQQZXDUAGAZzY2hlbWEVBAA1AhgBbBUCFQZMPAAAADUEGARsaXN0FQIAFQIlAhgHZWxlbWVudCUKFQQVEixcFQQVEgAAABUCJQIYAWYlChUEFRIsXBUEFRIAAAAWCBkcGSwmABwVAhk1AAYQGTgBbARsaXN0B2VsZW1lbnQVABYMFrQBFrQBJjwmCBwYBP/JmjsYBKL+//8WBigE/8maOxgEov7//xERABksFQQVABUCABUAFRAVAgA8KSYIBBlGAgICBgAAACYAHBUCGTUABhAZGAFmFQAWCBamARamASbwASa8ARwYBP/JmjsYBKL+//8WAigE/8maOxgEov7//xERABksFQQVABUCABUAFRAVAgA8KQYZJgIGAAAAFtoCFggmCBbaAgAZHBgMQVJST1c6c2NoZW1hGKwCLy8vLy85Z0FBQUFRQUFBQUFBQUtBQXdBQmdBRkFBZ0FDZ0FBQUFBQkJBQU1BQUFBQ0FBSUFBQUFCQUFJQUFBQUJBQUFBQUlBQUFBMEFBQUFCQUFBQUtqLy8vOEFBQUVIRUFBQUFCUUFBQUFFQUFBQUFBQUFBQUVBQUFCbUFBQUFsUC8vL3drQUFBQUNBQUFBMVAvLy93QUFBUXdVQUFBQUhBQUFBQVFBQUFBQkFBQUFKQUFBQUFFQUFBQnNBQUFBQkFBRUFBUUFBQUFRQUJRQUNBQUdBQWNBREFBQUFCQUFFQUFBQUFBQUFRY1FBQUFBSUFBQUFBUUFBQUFBQUFBQUJBQUFBR2wwWlcwQUFBQUFDQUFNQUFRQUNBQUlBQUFBQ1FBQUFBSUFBQUE9ABggcGFycXVldC1jcHAtYXJyb3cgdmVyc2lvbiAyNi4wLjEZLBwAABwAAACTAgAAUEFSMQ==");
var bad = 0;
foreach (var (name, file) in new[] { ("FLBA ", flba), ("INT32", int32) })
{
    using var reader = new ParquetReader();
    reader.Reset(new MemoryReadSource(file));
    var group = reader.RowGroups[0];
    Console.WriteLine($"{name} flat   Column<decimal?>      : {Try(() => { var l = new List<string>(); foreach (var b in group.Column<decimal?>(reader.Schema.LeafColumns[1])) foreach (var v in b.Values) l.Add(v?.ToString() ?? "null"); return string.Join(", ", l); })}");
    var nested = Try(() => { var l = new List<string>(); foreach (var b in group.NestedColumn<decimal>(reader.Schema.LeafColumns[0])) foreach (var v in b.Values.Values) l.Add(v.ToString()); return string.Join(", ", l); });
    Console.WriteLine($"{name} nested NestedColumn<decimal> : {nested}");
    if (nested.StartsWith("NotSupported")) bad++;
}
Console.WriteLine(bad == 0 ? "OK" : "BUG: NestedColumn<decimal> refuses FIXED_LEN_BYTE_ARRAY decimals the flat API reads");
return bad == 0 ? 0 : 1;

static string Try(Func<string> f)
{
    try { return f(); }
    catch (Exception e) { return $"{e.GetType().Name.Replace("Exception", "")}: {e.Message}"; }
}
