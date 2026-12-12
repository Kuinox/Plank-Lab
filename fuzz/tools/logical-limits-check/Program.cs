using System.Text.Json;
using Plank.Reading;
using Plank.Reading.Logical;
using Plank.Schema;

// Reads every leaf of every file in a directory through each typed logical API Plank offers and prints one JSON line per
// (file, column, API): the values in a canonical integer/string form (null for absent entries), or the refusal
// (exception type + message). fuzz/tools/logical-limits.py compares them with pyarrow.
//   usage: logical-limits-check <dir>
var epoch = DateTime.UnixEpoch;
foreach (var path in Directory.EnumerateFiles(args[0], "*.parquet").Order())
{
    var bytes = File.ReadAllBytes(path);
    ParquetReader reader;
    try
    {
        reader = new ParquetReader();
        reader.Reset(new MemoryReadSource(bytes));
    }
    catch (Exception e)
    {
        Emit(path, "-", "open", null, e);
        continue;
    }
    using (reader)
    {
        var leaves = reader.Schema.LeafColumns;
        for (var c = 0; c < leaves.Length; c++)
        {
            var leaf = leaves[c];
            var nested = leaf.MaxRepetitionLevel > 0 || leaf.MaxDefinitionLevel > 1;
            void Try<T>(string api, Func<T, string> canon) where T : struct
            {
                var values = new List<string?>();
                try
                {
                    foreach (var group in reader.RowGroups)
                    {
                        if (nested)
                            foreach (var buffer in group.NestedColumn<T>(leaf))
                                foreach (var v in buffer.Values.Values) values.Add(canon(v));
                        else
                            foreach (var buffer in group.Column<T?>(leaf))
                                foreach (var v in buffer.Values) values.Add(v is { } x ? canon(x) : null);
                    }
                    Emit(path, leaf.Path, api, values, null);
                }
                catch (Exception e)
                {
                    Emit(path, leaf.Path, api, null, e);
                }
            }
            switch (leaf.PhysicalType)
            {
                case ParquetPhysicalType.Int32: Try<int>("int", v => v.ToString()); break;
                case ParquetPhysicalType.Int64: Try<long>("long", v => v.ToString()); break;
                case ParquetPhysicalType.Double: Try<double>("double", v => BitConverter.DoubleToInt64Bits(v).ToString()); break;
                case ParquetPhysicalType.Float: Try<float>("float", v => BitConverter.SingleToInt32Bits(v).ToString()); break;
            }
            Try<DateTime>("DateTime", v => ((v - epoch).Ticks).ToString() + ":" + v.Kind);
            Try<DateTimeOffset>("DateTimeOffset", v => ((v.UtcDateTime - epoch).Ticks).ToString() + ":" + v.Offset.Ticks);
            Try<DateOnly>("DateOnly", v => (v.DayNumber - DateOnly.FromDateTime(epoch).DayNumber).ToString());
            Try<TimeOnly>("TimeOnly", v => v.Ticks.ToString());
            Try<TimeSpan>("TimeSpan", v => v.Ticks.ToString());
            Try<decimal>("decimal", v => v.ToString(System.Globalization.CultureInfo.InvariantCulture));
            Try<Guid>("Guid", v => Convert.ToHexString(v.ToByteArray(bigEndian: true)).ToLowerInvariant());
            Try<ulong>("ulong", v => v.ToString());
            Try<uint>("uint", v => v.ToString());
            Try<Half>("Half", v => BitConverter.HalfToInt16Bits(v).ToString());
            Try<Int128>("Int128", v => v.ToString());
        }
    }
}

static void Emit(string path, string column, string api, List<string?>? values, Exception? error)
    => Console.WriteLine(JsonSerializer.Serialize(new
    {
        file = Path.GetFileName(path), column, api, values,
        error = error is null ? null : error.GetType().Name,
        message = error?.Message,
    }));
