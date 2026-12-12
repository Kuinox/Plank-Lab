using System.Collections.Immutable;
using Plank.Schema;

// Plank master b822735 (agent sweep, PTY1): a BYTE_ARRAY column annotated DECIMAL accepts the DELTA_LENGTH_BYTE_ARRAY and
// DELTA_BYTE_ARRAY encodings, and Serialize(decimal[]) works with PLAIN and RLE_DICTIONARY, but with either delta encoding
// it throws InvalidOperationException "Column 'd' expects 'ByteArray' values, but got 'System.Decimal'" (the delta
// byte-array encoders only accept byte[] / ReadOnlyMemory<byte>; the decimal-to-bytes conversion the PLAIN path applies is
// missing). Expected: either encode the decimals (the encodings are valid for any BYTE_ARRAY) or reject the column options.
foreach (var encoding in new[] { EncodingKind.Plain, EncodingKind.RleDictionary, EncodingKind.DeltaLengthByteArray, EncodingKind.DeltaByteArray })
{
    foreach (var optional in new[] { false, true })
    {
        var schema = new ParquetSchema([ColumnDefinition.Leaf("d", ParquetPhysicalType.ByteArray,
            new ColumnOptions(optional ? ParquetRepetition.Optional : ParquetRepetition.Required, ImmutableArray.Create(encoding)),
            new LogicalType.Decimal(9, 2))]);
        using var stream = new MemoryStream();
        string outcome;
        try
        {
            using var writer = schema.CreateWriter(stream);
            var group = writer.StartRowGroup();
            if (optional)
            {
                var column = group.CreateSerializedColumn<decimal?>(schema.LeafColumns[0]);
                column.Serialize([1.25m, null, -3.50m]);
                group.Write(column);
            }
            else
            {
                var column = group.CreateSerializedColumn<decimal>(schema.LeafColumns[0]);
                column.Serialize([1.25m, 2.00m, -3.50m]);
                group.Write(column);
            }
            writer.CloseFile();
            outcome = $"ok, {stream.ToArray().Length} bytes";
        }
        catch (Exception e)
        {
            outcome = $"{e.GetType().Name}: {e.Message}";
        }
        Console.WriteLine($"{encoding,-22} optional={optional,-5} -> {outcome}");
    }
}
