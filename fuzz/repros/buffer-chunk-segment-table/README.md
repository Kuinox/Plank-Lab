# A tiny BufferChunkSizeBytes makes every column BufferWriter allocate a ~1.3 GB segment table

Found 2026-12-12 by the sweep (agent sweep) on Plank master b822735: writer mutant `w208-867.bin`
(`guard-mutate-writer.py` seed 208, from a `WM` FuzzCase program) failed with `OutOfMemoryException` in the
checked-build writer replay (`DOTNET_GCHeapHardLimit=0x80000000`). It writes **20 values** (4 columns, 5 row groups).

## Cause

`ParquetWriterOptions { BufferChunkSizeBytes = 1 }` passes `Validate` (any value in 1..MaximumRentByteLength). The
column buffer writer is created with the default `InitialColumnBufferBytes` (40 MiB), and its constructor sizes the
segment table up front:

```
_segments = new Segment[GetInitialSegmentCapacity(initialBufferBytes, chunkSizeBytes)];   // BufferWriter.cs:30
// = ceil(40 MiB / 1 B) = 41,943,040 entries x 32 bytes (ParquetBuffer 24 + int, padded) = 1.34 GB
```

per dictionary column (`Encoding.AddDictionaryPage` -> `CreateColumnBufferWriter`). The table is zero-filled fresh
memory and never touched, so without a heap limit the process peaks at ~52 MB RSS and succeeds; under any managed
heap limit (container memory cap: the .NET default is 75 % of the cgroup limit) the reservation alone fails. The
same holds for `InitialPageBufferBytes` / the metadata writer with a small chunk. Memory ~ initial / chunk * 32 bytes,
independent of the data.

This is very likely the root cause of the `writer-oom-memory-cap` artifact that `PLANK_FUZZ_KNOWN_FINDINGS`
recognises ("the writer target's drawn buffer options need a few GB"). Low severity (a degenerate but accepted
option), but the amplification is 32x the requested initial buffer: either reject chunk sizes that make
initial/chunk huge in `Validate`, or grow the segment table lazily.

```
DOTNET_GCHeapHardLimit=0xC0000000 Plank.Fuzzing.Replay writer fuzz/repros/buffer-chunk-segment-table/w208-867.bin
# FAULT ... System.OutOfMemoryException  at Plank.Writing.BufferWriter..ctor (BufferWriter.cs:30)
#   <- BufferWriterFactory.CreateColumnBufferWriter <- Encoding.AddDictionaryPage
Plank.Fuzzing.Replay writer fuzz/repros/buffer-chunk-segment-table/w208-867.bin      # no limit: passes, 52 MB peak RSS
# PLANK_FUZZ_DESCRIBE=1 shows: chunk=1B ... initCol= (default 40 MiB), RleDictionary/PlainDictionary columns
```
