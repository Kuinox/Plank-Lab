using System.Collections.Immutable;
using Plank.Reading;
using Plank.RowApi;
using Plank.Schema;

// Plank master b822735 (agent sweep, EVF1). The generated row reader's schema-evolution policy, against its XML docs.
// 1. RepetitionEvolutionBehavior.AllowRequiredToOptionalAndOptionalToRequired is documented as "Allow required-to-optional
//    and optional-to-required repetition changes", but an OPTIONAL file column (even with no null) is always rejected for a
//    required property ("became optional, but row API non-null materialization is not safe"): the value behaves exactly like
//    AllowRequiredToOptional.
// 2. SchemaTypeEvolutionBehavior.AllowCompatible on MaterializedTypes changes nothing: every physical change is rejected by
//    the physical check first (only INT96 into a timestamp passes, and that needs PhysicalTypes, not MaterializedTypes).
// 3. (interop, design) a DateTime property is TIMESTAMP(MICROS, isAdjustedToUTC = true): naive timestamps (pyarrow's and
//    DuckDB's default), MILLIS and NANOS (pandas) are rejected under every policy, as are DECIMAL columns stored as INT32 /
//    INT64 (DuckDB, Spark) for a decimal property (FIXED_LEN_BYTE_ARRAY).
byte[] Write(ColumnDefinition column, Action<RowGroupWriterProxy> fill)
{
    var schema = new ParquetSchema([ColumnDefinition.RequiredLeaf("id", ParquetPhysicalType.Int64), column]);
    using var stream = new MemoryStream();
    using (var writer = schema.CreateWriter(stream))
    {
        var rg = writer.StartRowGroup();
        var id = rg.CreateSerializedColumn<long>(schema.LeafColumns[0]);
        id.Serialize([1, 2]);
        rg.Write(id);
        fill(new RowGroupWriterProxy(rg, schema.LeafColumns[1]));
        writer.CloseFile();
    }
    return stream.ToArray();
}

void Try(string what, byte[] file, ParquetSchemaEvolutionOptions policy)
{
    try
    {
        using var reader = Row.CreateRowReader(new MemoryReadSource(file), default, null, policy);
        var n = 0;
        while (reader.MoveNext()) n++;
        Console.WriteLine($"{what,-70} -> read {n} rows");
    }
    catch (Exception e)
    {
        Console.WriteLine($"{what,-70} -> {e.GetType().Name}: {e.Message}");
    }
}

var optionalNoNulls = Write(ColumnDefinition.OptionalLeaf("v", ParquetPhysicalType.Int32), p => p.Write<int?>([5, 6]));
Try("optional INT32 (no nulls) -> int, Repetition=AllowRequiredToOptionalAndOptionalToRequired", optionalNoNulls,
    new ParquetSchemaEvolutionOptions { Repetition = RepetitionEvolutionBehavior.AllowRequiredToOptionalAndOptionalToRequired });
var int64 = Write(ColumnDefinition.RequiredLeaf("v", ParquetPhysicalType.Int64), p => p.Write<long>([5, 6]));
Try("INT64 -> int, PhysicalTypes+MaterializedTypes=AllowCompatible", int64,
    new ParquetSchemaEvolutionOptions { PhysicalTypes = SchemaTypeEvolutionBehavior.AllowCompatible, MaterializedTypes = SchemaTypeEvolutionBehavior.AllowCompatible });

sealed class RowGroupWriterProxy(Plank.Writing.RowGroupWriter rg, LeafColumn leaf)
{
    public void Write<T>(T[] values)
    {
        var c = rg.CreateSerializedColumn<T>(leaf);
        c.Serialize(values);
        rg.Write(c);
    }
}

[ParquetSchema]
public sealed partial class Row
{
    [ParquetColumn("id")] public long Id { get; set; }
    [ParquetColumn("v")] public int V { get; set; }
}
