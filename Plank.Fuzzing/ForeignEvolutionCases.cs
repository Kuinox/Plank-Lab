using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using System.Text.Json;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.RowApi;
using Plank.Schema;

namespace Plank.Fuzzing;

/// <summary>EVF1 row type with nullable properties over the evolution vocabulary (fuzz/tools/evolution-foreign.py).</summary>
[ParquetSchema(AllowAllocatingValues = true)]
public sealed partial class EvfRowA
{
    [ParquetColumn("id")] public long? Id { get; set; }
    [ParquetColumn("i32")] public int? I32 { get; set; }
    [ParquetColumn("i64")] public long? I64 { get; set; }
    [ParquetColumn("f64")] public double? F64 { get; set; }
    [ParquetColumn("f32")] public float? F32 { get; set; }
    [ParquetColumn("s")] public string? S { get; set; }
    [ParquetColumn("ts")] public DateTime? Ts { get; set; }
    [ParquetColumn("tz")] public DateTimeOffset? Tz { get; set; }
    [ParquetColumn("d")] public DateOnly? D { get; set; }
    [ParquetColumn("dec", Precision = 9, Scale = 2)] public decimal? Dec { get; set; }
    [ParquetColumn("extra")] public int? Extra { get; set; }
}

/// <summary>EVF1 row type with required properties.</summary>
[ParquetSchema(AllowAllocatingValues = true)]
public sealed partial class EvfRowB
{
    [ParquetColumn("id")] public long Id { get; set; }
    [ParquetColumn("i32")] public int I32 { get; set; }
    [ParquetColumn("i64")] public long I64 { get; set; }
    [ParquetColumn("f64")] public double F64 { get; set; }
    [ParquetColumn("f32")] public float F32 { get; set; }
    [ParquetColumn("s")] public string S { get; set; } = "";
    [ParquetColumn("ts")] public DateTime Ts { get; set; }
    [ParquetColumn("tz")] public DateTimeOffset Tz { get; set; }
    [ParquetColumn("d")] public DateOnly D { get; set; }
    [ParquetColumn("dec", Precision = 9, Scale = 2)] public decimal Dec { get; set; }
}

/// <summary>
/// Route 0xDA "EVF1" (agent sweep, round 2): schema evolution of the source-generated row reader over files written by
/// pyarrow, DuckDB and polars (fuzz/tools/evolution-foreign.py): columns absent, nullable or not, narrower/wider integers,
/// float32/float64, binary instead of string, timestamps in ms/us/ns with or without a time zone or as INT96, decimals of
/// another precision/scale/physical layout. The input carries the file and a JSON sidecar of the values pyarrow reads.
/// Each file is read through a nullable and a required row type under the strict policy, the most permissive one and
/// random others. Expected outcome: the documented rules (ParquetSchemaEvolutionOptions XML docs, RowReaderCore): columns
/// match by path; a physical change is rejected except flat unannotated INT96 into a timestamp property with
/// PhysicalTypes = AllowCompatible; a logical change is rejected except an INT(32/64, signed) annotation where the property
/// has none with LogicalTypes = AllowCompatible; required to optional needs Repetition &gt;= AllowRequiredToOptional,
/// optional to required is rejected (although AllowRequiredToOptionalAndOptionalToRequired documents it as allowed: see
/// FINDINGS); a missing column is the CLR default with MissingColumns = MaterializeDefault. Accepted reads must return the
/// sidecar values (defaults for missing columns); a rejection must be InvalidOperationException / NotSupportedException.
/// </summary>
internal static class ForeignEvolutionCases
{
    internal const byte Marker = 0xDA;
    internal static ReadOnlySpan<byte> Magic => "EVF1"u8;

    static long _runs, _reads, _accepted, _rejectedAsExpected, _values;

    static ForeignEvolutionCases()
    {
        if (Environment.GetEnvironmentVariable("PLANK_ORACLE_COUNTERS") == "1")
            AppDomain.CurrentDomain.ProcessExit += (_, _) => Console.Error.WriteLine(
                $"EVF1 runs={_runs} reads={_reads} accepted={_accepted} rejectedAsExpected={_rejectedAsExpected} values={_values}");
    }

    sealed class EvfException(string message, Exception? inner = null) : InvalidOperationException(message, inner);

    enum Fate { Ok, Missing, Throw }

    static readonly bool Trace = Environment.GetEnvironmentVariable("PLANK_EVF1_TRACE") == "1";

    internal static void Execute(ReadOnlySpan<byte> data)
    {
        _runs++;
        if (data.Length < 4) return;
        var jsonLength = BinaryPrimitives.ReadInt32LittleEndian(data);
        if (jsonLength <= 0 || jsonLength > data.Length - 4) return;
        // A mutated sidecar (AFL / guard-mutate-writer) is invalid input: System.Text.Json throws JsonException,
        // InvalidOperationException (invalid UTF-8, wrong value kind) or KeyNotFoundException for it.
        var file = data[(4 + jsonLength)..].ToArray();
        Dictionary<string, string?[]> cols;
        string? writer;
        int rows;
        try
        {
            using var doc = JsonDocument.Parse(data.Slice(4, jsonLength).ToArray());
            cols = new Dictionary<string, string?[]>();
            foreach (var p in doc.RootElement.GetProperty("cols").EnumerateObject())
                cols[p.Name] = p.Value.EnumerateArray().Select(static v => v.ValueKind == JsonValueKind.Null ? null : v.GetString()).ToArray();
            writer = doc.RootElement.TryGetProperty("writer", out var w) ? w.GetString() : "?";
            rows = doc.RootElement.GetProperty("rows").GetInt32();
        }
        catch (Exception e) when (e is JsonException or InvalidOperationException or KeyNotFoundException or FormatException or ArgumentException)
        {
            return;
        }

        // The file's own schema. A file Plank rejects as corrupt (a mutated foreign file) is invalid input for this route:
        // reader robustness is MET1 / structured territory, EVF1 checks the evolution rules on readable files.
        ParquetSchema fileSchema;
        try
        {
            using var reader = new ParquetReader();
            reader.Reset(new MemoryReadSource(file));
            fileSchema = reader.Schema;
        }
        catch (Exception e) when (e is CorruptParquetException or NotSupportedException or EndOfStreamException)
        {
            return;
        }
        if (cols.Values.Any(c => c.Length != rows))
            return;
        var describe = string.Join(" ", fileSchema.LeafColumns.Select(static l =>
            $"{l.Path}:{l.PhysicalType}/{l.LogicalType?.ToString() ?? "-"}/{(l.MaxDefinitionLevel > 0 ? "opt" : "req")}"));
        var seed = data.Length > 0 ? data[^1] : 0;
        var rng = new Random(seed * 7919 + data.Length);
        var policies = new List<ParquetSchemaEvolutionOptions?> { null, new ParquetSchemaEvolutionOptions
        {
            MissingColumns = MissingColumnEvolutionBehavior.MaterializeDefault,
            Repetition = RepetitionEvolutionBehavior.AllowRequiredToOptionalAndOptionalToRequired,
            PhysicalTypes = SchemaTypeEvolutionBehavior.AllowCompatible,
            LogicalTypes = SchemaTypeEvolutionBehavior.AllowCompatible,
            MaterializedTypes = SchemaTypeEvolutionBehavior.AllowCompatible,
        } };
        for (var k = 0; k < 4; k++)
            policies.Add(new ParquetSchemaEvolutionOptions
            {
                MissingColumns = (MissingColumnEvolutionBehavior)rng.Next(2),
                Repetition = (RepetitionEvolutionBehavior)rng.Next(3),
                PhysicalTypes = (SchemaTypeEvolutionBehavior)rng.Next(2),
                LogicalTypes = (SchemaTypeEvolutionBehavior)rng.Next(2),
                MaterializedTypes = (SchemaTypeEvolutionBehavior)rng.Next(2),
            });
        foreach (var policy in policies)
        {
            var options = new RowReaderOptions { Execution = new ParquetExecutionOptions { WorkerCount = rng.Next(1, 3) }, MaxReadAheadRowGroups = rng.Next(0, 2) };
            var what = $"EVF1 {writer} [{describe}] policy={Show(policy)} workers={options.Execution.WorkerCount} ahead={options.MaxReadAheadRowGroups}";
            Check(what + " rowA", file, EvfRowA.Schema, fileSchema, policy, cols, rows, () => ReadA(file, options, policy));
            Check(what + " rowB", file, EvfRowB.Schema, fileSchema, policy, cols, rows, () => ReadB(file, options, policy));
        }
    }

    static string Show(ParquetSchemaEvolutionOptions? p)
        => p is null ? "strict" : $"miss={p.MissingColumns} rep={p.Repetition} phys={p.PhysicalTypes} log={p.LogicalTypes} mat={p.MaterializedTypes}";

    // ---- the rules ------------------------------------------------------------------------------------------------------

    static Fate FateOf(LeafColumn expected, ParquetSchema fileSchema, ParquetSchemaEvolutionOptions? p, out string why)
    {
        why = "";
        var actual = fileSchema.LeafColumns.FirstOrDefault(l => l.Path == expected.Path);
        if (actual is null)
        {
            why = "missing";
            return p?.MissingColumns == MissingColumnEvolutionBehavior.MaterializeDefault ? Fate.Missing : Fate.Throw;
        }
        var int96 = p?.PhysicalTypes == SchemaTypeEvolutionBehavior.AllowCompatible && actual.PhysicalType == ParquetPhysicalType.Int96
                    && actual.LogicalType is null && expected.PhysicalType == ParquetPhysicalType.Int64 && expected.LogicalType is LogicalType.Timestamp;
        if (!int96 && actual.PhysicalType != expected.PhysicalType)
        {
            why = $"physical {actual.PhysicalType} vs {expected.PhysicalType}";
            return Fate.Throw;
        }
        if (!int96 && !Equals(actual.LogicalType, expected.LogicalType)
            && !(p?.LogicalTypes == SchemaTypeEvolutionBehavior.AllowCompatible && expected.LogicalType is null
                 && actual.LogicalType is LogicalType.Int { IsSigned: true } i
                 && (expected.PhysicalType == ParquetPhysicalType.Int32 ? i.BitWidth == 32 : expected.PhysicalType == ParquetPhysicalType.Int64 && i.BitWidth == 64)))
        {
            why = $"logical {actual.LogicalType?.ToString() ?? "none"} vs {expected.LogicalType?.ToString() ?? "none"}";
            return Fate.Throw;
        }
        var actualOptional = actual.MaxDefinitionLevel > 0;
        var expectedOptional = expected.MaxDefinitionLevel > 0;
        if (actualOptional != expectedOptional && !(!actualOptional && expectedOptional && p?.Repetition >= RepetitionEvolutionBehavior.AllowRequiredToOptional))
        {
            why = $"repetition {(actualOptional ? "optional" : "required")} vs {(expectedOptional ? "optional" : "required")}";
            return Fate.Throw;
        }
        return Fate.Ok;
    }

    // ---- reading ----------------------------------------------------------------------------------------------------------

    static List<object?[]> ReadA(byte[] file, RowReaderOptions options, ParquetSchemaEvolutionOptions? policy)
    {
        var rows = new List<object?[]>();
        using var reader = EvfRowA.CreateRowReader(new MemoryReadSource(file), default, options, policy);
        while (reader.MoveNext())
        {
            var r = reader.Current;
            rows.Add([r.Id, r.I32, r.I64, r.F64, r.F32, r.S, r.Ts, r.Tz, r.D, r.Dec, r.Extra]);
        }
        return rows;
    }

    static List<object?[]> ReadB(byte[] file, RowReaderOptions options, ParquetSchemaEvolutionOptions? policy)
    {
        var rows = new List<object?[]>();
        using var reader = EvfRowB.CreateRowReader(new MemoryReadSource(file), default, options, policy);
        while (reader.MoveNext())
        {
            var r = reader.Current;
            rows.Add([r.Id, r.I32, r.I64, r.F64, r.F32, r.S, r.Ts, r.Tz, r.D, r.Dec]);
        }
        return rows;
    }

    static readonly string[] Names = ["id", "i32", "i64", "f64", "f32", "s", "ts", "tz", "d", "dec", "extra"];

    static void Check(string what, byte[] file, ParquetSchema rowSchema, ParquetSchema fileSchema, ParquetSchemaEvolutionOptions? policy,
        Dictionary<string, string?[]> cols, int rows, Func<List<object?[]>> read)
    {
        _reads++;
        var leaves = rowSchema.LeafColumns;
        var fates = new Fate[leaves.Length];
        var reasons = new List<string>();
        for (var i = 0; i < leaves.Length; i++)
        {
            fates[i] = FateOf(leaves[i], fileSchema, policy, out var why);
            if (fates[i] == Fate.Throw) reasons.Add($"{leaves[i].Path}: {why}");
        }
        var expectThrow = fates.Any(static f => f == Fate.Throw);
        List<object?[]> got;
        try
        {
            got = read();
        }
        catch (CorruptParquetException e) when (ColumnarRejects(file))
        {
            _ = e; // a corrupt (mutated) file: the columnar reader rejects it too
            return;
        }
        catch (Exception e) when (e is InvalidOperationException or NotSupportedException && e is not EvfException)
        {
            if (expectThrow)
            {
                _rejectedAsExpected++;
                if (Trace) Console.Error.WriteLine($"EVF1-REJECT	{string.Join("; ", reasons)}	{e.Message}");
                return;
            }
            throw new EvfException($"{what}: rejected ({e.GetType().Name}: {e.Message}) although the documented rules accept every column.", e);
        }
        if (expectThrow)
            throw new EvfException($"{what}: accepted although the documented rules reject: {string.Join("; ", reasons)}.");
        _accepted++;
        if (Trace) Console.Error.WriteLine($"EVF1-ACCEPT	{what}	{string.Join(",", fates.Select(static f => f.ToString()))}");
        if (got.Count != rows)
            throw new EvfException($"{what}: {got.Count} rows, the file has {rows}.");
        for (var c = 0; c < leaves.Length; c++)
        {
            var name = Names[c];
            for (var r = 0; r < got.Count; r++)
            {
                _values++;
                var value = got[r][c];
                if (fates[c] == Fate.Missing)
                {
                    if (!IsDefault(value))
                        throw new EvfException($"{what}: missing column '{name}' row {r} read as {value}, expected the CLR default.");
                    continue;
                }
                var want = cols.TryGetValue(name, out var column) ? column[r] : null;
                if (!Matches(value, want))
                    throw new EvfException($"{what}: column '{name}' row {r}: row reader {Describe(value)}, pyarrow {want ?? "null"}.");
            }
        }
    }

    /// <summary>Whether Plank's columnar reader rejects the file as corrupt (every leaf, every row group).</summary>
    static bool ColumnarRejects(byte[] file)
    {
        try
        {
            using var reader = new ParquetReader();
            reader.Reset(new MemoryReadSource(file));
            for (var g = 0; g < reader.RowGroups.Count; g++)
                foreach (var leaf in reader.Schema.LeafColumns)
                    switch (leaf.PhysicalType)
                    {
                        case ParquetPhysicalType.Int32: foreach (var b in reader.RowGroups[g].Column<int?>(leaf)) _ = b.Values.Length; break;
                        case ParquetPhysicalType.Int64: foreach (var b in reader.RowGroups[g].Column<long?>(leaf)) _ = b.Values.Length; break;
                        case ParquetPhysicalType.Float: foreach (var b in reader.RowGroups[g].Column<float?>(leaf)) _ = b.Values.Length; break;
                        case ParquetPhysicalType.Double: foreach (var b in reader.RowGroups[g].Column<double?>(leaf)) _ = b.Values.Length; break;
                        case ParquetPhysicalType.Boolean: foreach (var b in reader.RowGroups[g].Column<bool?>(leaf)) _ = b.Values.Length; break;
                        default: foreach (var b in reader.RowGroups[g].Column<byte>(leaf)) _ = b.Count; break;
                    }
            return false;
        }
        catch (CorruptParquetException) { return true; }
        catch (NotSupportedException) { return false; }
    }

    static bool IsDefault(object? v) => v switch
    {
        null => true,
        long x => x == 0, int x => x == 0, double x => BitConverter.DoubleToInt64Bits(x) == 0, float x => BitConverter.SingleToInt32Bits(x) == 0,
        string x => x.Length == 0, DateTime x => x == default, DateTimeOffset x => x == default, DateOnly x => x == default, decimal x => x == 0,
        _ => false
    };

    static string Describe(object? v) => v switch
    {
        null => "null",
        DateTime t => $"{t:O} ({t.Ticks})",
        DateTimeOffset t => $"{t:O} ({t.UtcTicks})",
        DateOnly d => $"{d:O} (day {d.DayNumber})",
        double d => $"{d.ToString("R", CultureInfo.InvariantCulture)} ({BitConverter.DoubleToInt64Bits(d):x16})",
        float f => $"{f.ToString("R", CultureInfo.InvariantCulture)} ({BitConverter.SingleToInt32Bits(f):x8})",
        _ => Convert.ToString(v, CultureInfo.InvariantCulture) ?? "?"
    };

    static bool Matches(object? value, string? want)
    {
        if (want is null)
            return value is null;
        return value switch
        {
            null => false,
            long x => x.ToString(CultureInfo.InvariantCulture) == want,
            int x => x.ToString(CultureInfo.InvariantCulture) == want,
            double x => BitConverter.DoubleToInt64Bits(x).ToString("x16") == want,
            float x => BitConverter.SingleToInt32Bits(x).ToString("x8") == want,
            string x => Convert.ToHexString(Encoding.UTF8.GetBytes(x)).Equals(want, StringComparison.OrdinalIgnoreCase),
            DateTime x => x.Ticks.ToString(CultureInfo.InvariantCulture) == want,
            DateTimeOffset x => x.UtcTicks.ToString(CultureInfo.InvariantCulture) == want,
            DateOnly x => x.DayNumber.ToString(CultureInfo.InvariantCulture) == want,
            decimal x => decimal.TryParse(want, NumberStyles.Float, CultureInfo.InvariantCulture, out var d) && d == x,
            _ => false
        };
    }
}
