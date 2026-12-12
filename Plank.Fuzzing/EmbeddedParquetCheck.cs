using Plank.Reading;

namespace Plank.Fuzzing;

/// <summary>
/// Writer routes that take a whole Parquet file from the input (IMV1 import validation, LGR1 external append source) are
/// fed byte-mutated files by AFL and guard-mutate-writer.py. A rejection there is only invalid input when Plank's plain
/// reader independently rejects the same bytes (footer, metadata and every value of every row group read as int, the
/// routes' only physical type). If the reader accepts the file, the route's own expectation stays a fault.
/// </summary>
internal static class EmbeddedParquetCheck
{
    internal static bool RejectedByReader(byte[] bytes, out string? reason) => RejectedByReader(bytes, out reason, out _);

    /// <summary>Also returns the int values of the first leaf, per row group, as Plank read them.</summary>
    internal static bool RejectedByReader(byte[] bytes, out string? reason, out List<int[]> firstLeafGroups)
    {
        reason = null;
        firstLeafGroups = [];
        try
        {
            using var reader = new Plank.Reading.Logical.ParquetReader();
            reader.Reset(new MemoryReadSource(bytes));
            var first = true;
            foreach (var leaf in reader.Schema.LeafColumns)
            {
                for (var g = 0; g < reader.RowGroups.Count; g++)
                {
                    var values = new List<int>();
                    foreach (var buffer in reader.RowGroups[g].Column<int>(leaf))
                        values.AddRange(buffer.Values.ToArray());
                    if (first)
                        firstLeafGroups.Add([.. values]);
                }
                first = false;
            }
            return false;
        }
        catch (Exception error) when (error is CorruptParquetException or NotSupportedException or EndOfStreamException)
        {
            reason = error.Message;
            return true;
        }
        catch (InvalidOperationException error)
        {
            // A column the mutation retyped cannot be read as int: the file is not this route's fixture.
            reason = error.Message;
            return true;
        }
    }
}
