# BYTE_ARRAY DECIMAL + DELTA_(LENGTH_)BYTE_ARRAY: column accepted, Serialize(decimal[]) throws

Found 2026-12-12 by the typed pruning route PTY1 (agent sweep) on Plank master b822735. A `ByteArray` leaf with
`LogicalType.Decimal` and encoding `DeltaLengthByteArray` or `DeltaByteArray` is accepted by the schema and the writer,
but `SerializedColumn<decimal>.Serialize` (required or optional) throws

    InvalidOperationException: Column 'd' expects 'ByteArray' values, but got 'System.Decimal'.

from `DeltaLengthByteArrayEncoding.WriteValues` / `DeltaByteArrayEncoding.WriteValues`, which only take `byte[]` and
`ReadOnlyMemory<byte>`; PLAIN and RLE_DICTIONARY convert the decimals. Either encoding is valid for any BYTE_ARRAY column in
the specification. Low severity (a late, misleading error for an accepted configuration; no wrong data).

    dotnet run --project fuzz/repros/decimal-bytearray-delta-encodings
    # Plain / RleDictionary -> ok; DeltaLengthByteArray / DeltaByteArray -> InvalidOperationException (required and optional)

PTY1 no longer draws those encodings for BYTE_ARRAY decimals (so the finding cannot mask others); remove the restriction
in `TypedPruningCases.DecimalCase` once fixed.
