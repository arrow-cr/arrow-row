# arrow-row

Canonical hash-key and order-preserving `memcmp`-sortable multi-column row encoding (`Arrow::RowEncoder`, `Arrow::EncodedRows`) for Crystal.

## Features

- **Canonical Hash-Key Encoding (`RowEncoder.encode` / `RowEncoder.decode`):** Encodes multi-column keys into a contiguous off-GC `Arrow::EncodedRows` arena with 1-byte null tags, IEEE-754 float canonicalization (`-0.0 -> +0.0`, unified quiet `NaN` bit pattern via `canonical_f32_bits`/`canonical_f64_bits`), single-pass fast paths for 1- and 2-column non-null keys, and direct decoding back into `Arrow::ColumnArray`s.
- **Order-Preserving Sortable Encoding (`RowEncoder.encode_sortable`):** Big-endian, sign-flipped byte encoding supporting per-column `descending` and `nulls_first` options across `Int8`–`Int64`, `UInt8`–`UInt64`, `Float32`, `Float64`, `Boolean`, `Utf8View`, `BinaryView`, `Decimal128`, `Interval`, `ConstantArray`, `NullColumnArray`, and `DictionaryArray`.
- **Radix-Accelerated Sorting (`EncodedRows#sort_indices`, `RowEncoder.compare_sortable_bytes`):** Adaptive skip-constant-byte LSD radix sort on the 8-byte big-endian key prefix with full-key tie-breaking, returning a ready-to-use `Arrow::SelectionVector` of sorted row indices.
- **Zero-Allocation Hashing (`RowEncoder.hash_bytes`, `RowEncoder.hash_utf8_key`):** Alignment-safe 64-bit hashing with SplitMix64 avalanche finalization, including a zero-copy UTF-8 key hasher bit-identical to encoded single-column keys.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  arrow-row:
    github: arrow-cr/arrow-row
    version: ~> 1.0.0
```

## Quick Example

```crystal
require "arrow-row"

pool = Arrow::MemoryPool.new
dept = Arrow::Utf8ViewArray.from_values(["eng", "sales", "eng", "sales"], pool: pool)
salary = Arrow::Int64Array.from_values([150_i64, 120_i64, 180_i64, 120_i64], pool: pool)

# Order-preserving encoding: dept ASC, salary DESC
sortable = Arrow::RowEncoder.encode_sortable(
  [dept, salary] of Arrow::ColumnArray,
  row_count: 4,
  descending: [false, true],
  nulls_first: [false, false],
  pool: pool,
)

order = sortable.sort_indices(pool: pool)
puts order.to_a # => [2_u32, 0_u32, 1_u32, 3_u32]

# Canonical encoding + round-trip decode for hash joins / group-by
encoded = Arrow::RowEncoder.encode([dept, salary] of Arrow::ColumnArray, 4, pool: pool)
decoded = Arrow::RowEncoder.decode(
  encoded.data.data_ptr,
  encoded.offsets_ptr,
  encoded.row_count,
  [Arrow::DataType.utf8_view, Arrow::DataType.int64],
  pool: pool,
)

decoded.each(&.release)
encoded.release
order.release
sortable.release
salary.release
dept.release
pool.trim_cache
```

## Testing

```bash
crystal tool format --check src spec
crystal spec
crystal spec -Dexecution_context
```

## License

MIT
