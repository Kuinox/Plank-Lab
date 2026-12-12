using System.Buffers.Binary;

namespace Plank.Fuzzing;

/// <summary>
/// An independent ALP page decoder written from the Parquet specification (parquet-format AlpEncoding.md), not from
/// Plank's code, so a Plank-written ALP page can be judged by a second reader (no Arrow/ParquetSharp reader supports
/// ALP). Input: the page's value section (decompressed, levels removed). Returns the values as raw bit patterns
/// (ulong for DOUBLE, uint widened for FLOAT), or throws <see cref="AlpSpecException"/> for a layout the
/// specification does not allow.
/// </summary>
internal static class ReferenceAlp
{
    // Correctly rounded decimal literals, as the specification requires (no pow()).
    static readonly double[] PowersOf10 =
    [
        1e0, 1e1, 1e2, 1e3, 1e4, 1e5, 1e6, 1e7, 1e8, 1e9, 1e10, 1e11, 1e12, 1e13, 1e14, 1e15, 1e16, 1e17, 1e18,
    ];
    static readonly double[] NegativePowersOf10 =
    [
        1e0, 1e-1, 1e-2, 1e-3, 1e-4, 1e-5, 1e-6, 1e-7, 1e-8, 1e-9, 1e-10, 1e-11, 1e-12, 1e-13, 1e-14, 1e-15, 1e-16,
        1e-17, 1e-18,
    ];
    static readonly float[] PowersOf10F = [1e0f, 1e1f, 1e2f, 1e3f, 1e4f, 1e5f, 1e6f, 1e7f, 1e8f, 1e9f, 1e10f];
    static readonly float[] NegativePowersOf10F = [1e0f, 1e-1f, 1e-2f, 1e-3f, 1e-4f, 1e-5f, 1e-6f, 1e-7f, 1e-8f, 1e-9f, 1e-10f];

    static Exception Bad(string message) => new AlpSpecException("ALP (spec): " + message);

    internal class AlpSpecException(string message) : Exception(message);

    /// <summary>Writer-side rules (zero padding bits, no bytes after the last vector): a reader may tolerate them.</summary>
    internal sealed class WriterRuleException(string message) : AlpSpecException("ALP (spec, writer rule): " + message);

    internal static ulong[] Decode(ReadOnlySpan<byte> data, bool isDouble, bool lenient = false)
    {
        if (data.Length < 7)
            throw Bad($"page of {data.Length} bytes has no 7-byte header");
        if (data[0] != 0)
            throw Bad($"compression mode {data[0]} (only 0 = ALP is defined)");
        if (data[1] != 0)
            throw Bad($"integer encoding {data[1]} (only 0 = FOR + bit packing is defined)");
        var logVector = data[2];
        if (logVector is < 3 or > 15)
            throw Bad($"log2 vector size {logVector} outside 3..15");
        var count = BinaryPrimitives.ReadInt32LittleEndian(data[3..]);
        if (count < 0)
            throw Bad($"num_elements {count}");
        var vectorSize = 1 << logVector;
        var vectors = (int)(((long)count + vectorSize - 1) / vectorSize);
        var offsets = data[7..];
        if ((long)vectors * 4 > offsets.Length)
            throw Bad($"{vectors} offsets do not fit");
        var result = new ulong[count];
        var expectedOffset = (long)vectors * 4;
        for (var v = 0; v < vectors; v++)
        {
            var offset = BinaryPrimitives.ReadUInt32LittleEndian(offsets[(v * 4)..]);
            if (offset != expectedOffset)
                throw Bad($"vector {v} offset {offset}, expected {expectedOffset} (offsets are contiguous, no padding)");
            var n = v == vectors - 1 ? count - v * vectorSize : vectorSize;
            var vector = offsets[(int)offset..];
            var size = DecodeVector(vector, n, isDouble, result.AsSpan(v * vectorSize, n), lenient);
            expectedOffset += size;
        }
        if (7 + expectedOffset != data.Length && !lenient)
            throw new WriterRuleException($"page holds {data.Length} bytes, vectors end at {7 + expectedOffset}");
        return result;
    }

    static int DecodeVector(ReadOnlySpan<byte> v, int n, bool isDouble, Span<ulong> output, bool lenient)
    {
        var headerSize = isDouble ? 13 : 9;
        if (v.Length < headerSize)
            throw Bad("vector header truncated");
        int e = v[0], f = v[1];
        var exceptions = BinaryPrimitives.ReadUInt16LittleEndian(v[2..]);
        if (e > (isDouble ? 18 : 10) || f > e)
            throw Bad($"exponent {e} / factor {f} out of range");
        long reference = isDouble ? BinaryPrimitives.ReadInt64LittleEndian(v[4..]) : BinaryPrimitives.ReadInt32LittleEndian(v[4..]);
        int bitWidth = v[isDouble ? 12 : 8];
        if (bitWidth > (isDouble ? 64 : 32))
            throw Bad($"bit width {bitWidth}");
        if (exceptions > n)
            throw Bad($"{exceptions} exceptions in a vector of {n}");
        var packedBytes = (int)(((long)n * bitWidth + 7) / 8);
        var size = headerSize + packedBytes + exceptions * 2 + exceptions * (isDouble ? 8 : 4);
        if (v.Length < size)
            throw Bad($"vector needs {size} bytes, {v.Length} left");
        var packed = v.Slice(headerSize, packedBytes);
        // Unused high bits of the last byte must be zero.
        var usedBits = (long)n * bitWidth;
        if (!lenient && usedBits % 8 != 0 && (packed[^1] >> (int)(usedBits % 8)) != 0)
            throw new WriterRuleException("non-zero padding bits after the last packed value");
        for (var i = 0; i < n; i++)
        {
            ulong delta = 0;
            var bit = (long)i * bitWidth;
            for (var b = 0; b < bitWidth; b++, bit++)
                if ((packed[(int)(bit >> 3)] >> (int)(bit & 7) & 1) != 0)
                    delta |= 1UL << b;
            if (isDouble)
            {
                var encoded = unchecked((long)((ulong)reference + delta));
                var value = (double)encoded * PowersOf10[f] * NegativePowersOf10[e];
                output[i] = (ulong)BitConverter.DoubleToInt64Bits(value);
            }
            else
            {
                var encoded = unchecked((int)((uint)reference + (uint)delta));
                var value = (float)encoded * PowersOf10F[f] * NegativePowersOf10F[e];
                output[i] = (uint)BitConverter.SingleToInt32Bits(value);
            }
        }
        var positions = v.Slice(headerSize + packedBytes, exceptions * 2);
        var values = v[(headerSize + packedBytes + exceptions * 2)..];
        var previous = -1;
        for (var x = 0; x < exceptions; x++)
        {
            var position = BinaryPrimitives.ReadUInt16LittleEndian(positions[(x * 2)..]);
            if (position >= n)
                throw Bad($"exception position {position} outside a vector of {n}");
            if (position <= previous)
                Console.Error.WriteLine($"ALP (spec) note: exception positions not increasing ({previous} then {position})");
            previous = position;
            output[position] = isDouble
                ? BinaryPrimitives.ReadUInt64LittleEndian(values[(x * 8)..])
                : BinaryPrimitives.ReadUInt32LittleEndian(values[(x * 4)..]);
        }
        return size;
    }
}
