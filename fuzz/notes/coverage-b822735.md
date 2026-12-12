# Coverage of Plank b822735 (agent sweep, 2026-12-12)

Union of coverlet replays of every committed seed directory: writer (default, AVX2 off, scalar), reader (default, AVX2 off,
scalar), merger (default); Plank-Lab 7271c94 + GAP2 seeds. Produced by fuzz/tools/coverage-report.py (lines: covered by any
run; branches: per-line maximum, a lower bound).

| | lines | branches |
|---|---|---|
| 3a6a28a (round 1, notes/coverage-gaps-detail-master-3a6a28a.md) | 72.9% | 68.0% |
| b822735, round-2 routes, before GAP2 | 84.8% (23164/27319) | 77.4% (11088/14317) |
| b822735 + GAP2 (0xDC) | **87.6% (23928/27319)** | **78.7% (11274/14317)** |

Never-executed methods of >= 8 lines: 71 before GAP2, 43 after. GAP2 reached: all 83 generated DELTA_BINARY_PACKED
per-width decoders (23 had never run), Encoding.EncodeAllPresentOptional, Encoding.WriteBooleanDictionaryPage, the 11-bit
and wide (19/20-bit) INT64 dictionary index kernels (the wide one only with a forced dictionary).

## What is left, classified

- **Dead code (no production caller):** ColumnStatistics.RepeatedAccumulator (~200 lines: every REPEATED leaf goes through
  SerializeRepeated / SerializeNestedLevels, which compute their own statistics; ColumnStatistics.Create<T> is only called on
  non-repeated paths), RleBitPackingHybridEncoding.ValidateValues / Write / WriteWithBitWidthPrefix (only the Unchecked
  variants are called), DeltaBinaryPackedEncoding.WritePackedUnsignedValues, PlainEncoding.WriteByteValuesAsUInt32 /
  WriteUInt16ValuesAsUInt32 (byte/ushort are widened to int before encoding by both the columnar and the row writer),
  ColumnStatistics.CreateMemory / CreateByteArray.
- **Other ISA / platform:** AdvSimd and *Portable kernels (ARM only), MinMaxScan.*Vector128* and PlainEncoding.*Vector128Statistics
  (need AVX off), DeltaBinaryPackedDecoder.*Avx2 (taken only when BMI2 is off: add a DOTNET_EnableBMI2=0 tier),
  DecodeDictionaryLiteralInt64IndexesWide (gather variant; this host selects the scalar one), AVX-512 kernels (no AVX-512 on ovh).
- **Reachable real work still uncovered (next routes):** ColumnChunkReader.TryDecodeConvertedRequired(ByPhysicalType)
  (converter reads of REQUIRED columns), RowReaderCore.ValidateCollectionDefaults (a missing collection under
  MaterializeDefault), PageMetadataReader.IsIndexedEmptyDataPage, ParquetWriter.RestoreRetainedFooter,
  RowValueSizeEstimator.EstimateArray/EstimateObject, ColumnChunkReader.GatherDictionaryInt64, ZlibLibraryResolver system paths.
- Plank.K4os.LZ4 32.1% lines: the 32-bit engine (x32) is unreachable on 64-bit hosts; LZ4 HC encoders unused by Plank.

Full tables: agents/sweep/results/cov/ (raw cobertura) in the shared workspace.
