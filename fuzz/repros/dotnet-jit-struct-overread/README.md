# .NET JIT: by-value struct argument copy reads past the struct (not a Plank bug)

## Minimal repro (2026-11-29)

`Program.cs` is now the minimal form: a 132-byte struct (`[StructLayout(Size = 132)]`) ending exactly at a
PROT_NONE page, passed by value to a `NoInlining` method, crashes with `AccessViolationException` **with default
runtime settings** (tier0 and FullOpts). The JIT copies the stack-passed argument with the stack-slot-rounded size:
`mov ecx, 136; rep movsb` for a 132-byte struct, i.e. it reads 4 bytes past the source.

Measured on .NET 10.0.15, Linux x64 (Xeon E3-1230 v6), structs of N ints (size 4N):
- default settings: crashes for every size ≡ 4 (mod 8) from 132 bytes up (132, 140, 148, 156 …); smaller sizes are
  copied with SIMD/GPR moves of the exact size;
- `DOTNET_EnableHWIntrinsic=0` or `DOTNET_EnableAVX=0`: crashes for every size ≡ 4 (mod 8) from 68 bytes up;
- sizes that are multiples of 8 never over-read. Not tested on Windows x64 or ARM64.

Impact: read-only over-read of up to 4 bytes into the callee's argument padding (never observed by managed code);
it only matters when the struct ends at the end of a mapping (native buffers, memory-mapped files, interop memory),
where it turns into an uncatchable AccessViolation.

## Original finding

Found by the guard-page allocator (`PLANK_FUZZ_GUARD=end`) in the scalar tier: 646 reader seeds died with an
`AccessViolationException` in `ParquetFileMetadata.SchemaNodeNameUtf8`, which passes a `ParquetSchemaNodeInfo`
(92 bytes) by value out of an exactly sized native buffer. The same happens with no Plank code at all:

```
dotnet build -c Release
./bin/Release/net10.0/JitStructOverread s                              # survives
DOTNET_EnableHWIntrinsic=0 ./bin/Release/net10.0/JitStructOverread s   # AccessViolation
DOTNET_EnableHWIntrinsic=0 ./bin/Release/net10.0/JitStructOverread p   # 96-byte struct: survives
```

`S` is 68 bytes (4 mod 8), placed so it ends exactly at a PROT_NONE page and passed by value to a NoInlining
method. With hardware intrinsics disabled the JIT's block copy reads 4 bytes past the end (an 8-byte load for the
tail, presumably); with SIMD on, or a struct size that is a multiple of 8, it does not. Runtime
10.0.1526.53008 (commit 8e0f8ed2), x64, Linux. Harmless in practice (the extra bytes are never used, and a struct
inside a larger allocation never sits at a page end) and only when `DOTNET_EnableHWIntrinsic=0`.

Consequence for the guard runs: the scalar tier sets `PLANK_FUZZ_GUARD_SLACK=8` (buffers end 8 bytes before the
guard page), so overruns of 8 bytes or fewer are not caught in that tier only. Worth reporting to
dotnet/runtime.
