# arrow-row

Canonical hash-key and order-preserving `memcmp`-sortable multi-column row encoding (`Arrow::RowEncoder`, `Arrow::EncodedRows`) for Crystal.

## Features

- **Canonical Hash-Key Encoding (`RowEncoder.encode` / `RowEncoder.decode`):** Encodes multi-column keys into a contiguous off-GC `Arrow::EncodedRows` arena with 1-byte null tags, IEEE-754 float canonicalization (`-0.0 -> +0.0`, one quiet `NaN`), and single-pass fast paths for 1- and 2-column non-null keys. Rows are equal exactly when their bytes are equal.
- **Order-Preserving Sortable Encoding (`RowEncoder.encode_sortable` / `RowEncoder.decode_sortable`):** `memcmp` order of the bytes is the sort order, with per-column `descending` and `nulls_first`.
- **Every Array Type, Nested Ones Included:** integers, floats from 16 to 64 bits, booleans, `Utf8View`, `BinaryView`, `FixedSizeBinary`, decimals of all four widths, dates, times, timestamps, durations, intervals, null, constant, dictionary and run-end encoded columns, plus lists, list views, fixed-size lists, structs, maps and unions in any nesting.
- **Bounds-Checked Decoding:** `decode` and `decode_sortable` take the rows with their extents and raise `Arrow::Error` on damaged input. They accept an `EncodedRows`, or `Bytes` plus 32- or 64-bit offsets for rows read back from storage. `RowEncoder.unsafe_decode` takes raw pointers and has to trust them.
- **Adaptive Sorting (`RowEncoder.sort_indices`, `EncodedRows#sort_indices`):** Stable; counting sort for small value ranges, radix passes over the bits that vary otherwise, comparisons only for rows that agree on more than 64 varying bits. Returns an `Arrow::SelectionVector`.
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
  encoded,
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

## Order of Nested Values

- Structs compare field by field; lists compare element by element, a list before any longer list it is a prefix of; maps compare as lists of their entries, in stored entry order.
- `descending` reverses values at every nesting level. `nulls_first` alone places nulls, also nested ones.
- Dictionaries and run-end encoded columns compare by value.
- Unions compare by type id, then by value. A union row whose member value is null is a null like any other: it gets the null key and comes back as a null of the first member that may be null.
- Decimals, dates and times are encoded as stored, so keys are only comparable between columns of the same type (cast first otherwise).

## Testing

```bash
crystal tool format --check src spec
crystal spec
crystal spec -Dexecution_context
crystal spec --release -Darrow_gc_stress # finds buffers used after they were garbage-collected
```

## License

MIT
