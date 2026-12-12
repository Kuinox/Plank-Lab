# Generated row reader: schema-evolution policy vs its documentation; interop limits

Found 2026-12-12 by EVF1 (schema evolution of generated row readers over pyarrow / DuckDB / polars files, agent sweep) on
Plank master b822735.

1. **`RepetitionEvolutionBehavior.AllowRequiredToOptionalAndOptionalToRequired` does not allow optional-to-required.** Its XML
   doc says "Allow required-to-optional and optional-to-required repetition changes"; `RowReaderCore.ValidateRepetition`
   always throws for an OPTIONAL file column read into a required property ("became optional, but row API non-null
   materialization is not safe"), even when the column holds no null. The value behaves exactly like
   `AllowRequiredToOptional` (low: documentation/API contract).
2. **`MaterializedTypes = AllowCompatible` has no effect**: every physical-type change is rejected by the physical check before
   the materialized check runs (`INT64 -> int` with PhysicalTypes and MaterializedTypes both AllowCompatible: "changed physical
   type from Int32 to Int64, and no compatible materialization is available"); only INT96 into a timestamp property passes,
   through PhysicalTypes.
3. **Interop (design, no option covers it):** a `DateTime`/`DateTimeOffset` property is `TIMESTAMP(MICROS, isAdjustedToUTC=true)`
   and the row attributes cannot declare another unit or a local timestamp, so naive timestamps (pyarrow's and DuckDB's
   default), MILLIS and NANOS (pandas' default) are rejected under every policy; a `decimal` property is
   FIXED_LEN_BYTE_ARRAY, so DECIMAL stored as INT32/INT64 (DuckDB, Spark for precision <= 18) is rejected under every policy.

```
dotnet run -c Release --project fuzz/repros/row-evolution-rules-vs-docs
optional INT32 (no nulls) -> int, Repetition=AllowRequiredToOptionalAndOptionalToRequired -> InvalidOperationException: Column 'v' became optional, but row API non-null materialization is not safe.
INT64 -> int, PhysicalTypes+MaterializedTypes=AllowCompatible          -> InvalidOperationException: Column 'v' changed physical type from Int32 to Int64, and no compatible materialization is available.
```
(The second message also names the types the wrong way round: the file column is INT64, the property INT32.)
