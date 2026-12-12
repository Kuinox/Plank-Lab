using Plank.Writing;

namespace Plank.Fuzzing;

public static partial class PlankRowApiFuzzTarget
{
    /// <summary>
    /// RGL1 "nested row groups" (#304): the generated nested writer over <c>RowGroupWriter</c> creates row-group scoped
    /// SerializedColumns (repeated columns go through SerializeNestedLevels) once per row group; 1-5 row groups per file,
    /// 1-2 files through ParquetWriter.Reset, drawn slot capacity and page size, default or poisoning pool. Every row
    /// must read back, and every pooled buffer must come back.
    /// </summary>
    internal static void RunNestedRowGroups(ReadOnlySpan<byte> data, LifetimeSurfaceCases.PoisonPool? pool)
    {
        var cursor = new Cursor(data);
        var files = cursor.NextInt(1, 3);
        var options = new ParquetWriterOptions
        {
            RowApiInitialRowCapacity = cursor.NextInt(1, 9),
            TargetDataPageSizeBytes = (uint)(64 << cursor.NextInt(0, 6)),
            BufferPool = pool is null ? DefaultParquetBufferPool.Shared : pool,
        };
        var written = new List<List<RowFuzzNested>>();
        var outputs = new List<byte[]>();
        var stream = new MemoryStream();
        using (var parquetWriter = RowFuzzNested.Schema.CreateWriter(stream, options))
        {
            for (var f = 0; f < files; f++)
            {
                if (f > 0)
                {
                    stream = new MemoryStream();
                    parquetWriter.Reset(stream);
                }
                var rows = new List<RowFuzzNested>();
                var groups = cursor.NextInt(1, 6);
                for (var g = 0; g < groups; g++)
                {
                    var rowGroupWriter = RowFuzzNested.CreateRowWriter(parquetWriter.StartRowGroup(), options);
                    var count = cursor.NextInt(0, MaxNestedRows + 1);
                    var shapeOffset = cursor.NextInt(0, 4);
                    for (var i = 0; i < count; i++)
                    {
                        var want = CreateNestedRow(ref cursor, rows.Count, (i + shapeOffset) % 4);
                        rows.Add(want);
                        var row = rowGroupWriter.GetRow();
                        row.Sequence = want.Sequence;
                        row.CorrelationId = want.CorrelationId;
                        row.Label = want.Label;
                        row.Values = want.Values;
                        row.Scores = want.Scores;
                        row.Location = want.Location;
                        row.Items = want.Items;
                        row.Names = want.Names;
                        row.Identifiers = want.Identifiers;
                        row.Dates = want.Dates;
                        row.Times = want.Times;
                        row.Timestamps = want.Timestamps;
                        row.Instants = want.Instants;
                    }
                    rowGroupWriter.Write();
                }
                parquetWriter.CloseFile();
                outputs.Add(stream.ToArray());
                written.Add(rows);
            }
        }

        for (var f = 0; f < outputs.Count; f++)
        {
            var index = 0;
            var expected = written[f];
            using var reader = RowFuzzNested.CreateRowReader(new MemoryStream(FullValueOracle.Checked(outputs[f]), writable: false));
            while (reader.MoveNext())
            {
                Check(index < expected.Count, "nested row groups: extra row", index);
                var row = reader.Current;
                var want = expected[index];
                Check(row.Sequence == want.Sequence, "nested row groups: Sequence", index);
                Check(row.CorrelationId == want.CorrelationId, "nested row groups: CorrelationId", index);
                Check(string.Equals(row.Label, want.Label, StringComparison.Ordinal), "nested row groups: Label", index);
                Check(NestedValuesMatch(row.Values, want.Values), "nested row groups: Values", index);
                Check(NestedScoresMatch(row.Scores, want.Scores), "nested row groups: Scores", index);
                Check(row.Location == want.Location, "nested row groups: Location", index);
                Check(NestedItemsMatch(row.Items, want.Items), "nested row groups: Items", index);
                Check(NestedListMatches(row.Names, want.Names), "nested row groups: Names", index);
                Check(NestedListMatches(row.Identifiers, want.Identifiers), "nested row groups: Identifiers", index);
                Check(NestedListMatches(row.Dates, want.Dates), "nested row groups: Dates", index);
                Check(NestedListMatches(row.Times, want.Times), "nested row groups: Times", index);
                Check(NestedListMatches(row.Timestamps, want.Timestamps), "nested row groups: Timestamps", index);
                Check(NestedListMatches(row.Instants, want.Instants), "nested row groups: Instants", index);
                index++;
            }
            Check(index == expected.Count, "nested row groups: row count", index);
        }
        if (pool is not null && pool.Outstanding != 0)
            throw new RowApiRoundTripException($"nested row groups: {pool.Outstanding} pooled buffers not returned after Dispose");
    }
}
