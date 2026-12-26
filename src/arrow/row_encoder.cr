require "arrow-array"

module Arrow
  # Off-GC arena holding row-encoded byte slices produced by `Arrow::RowEncoder.encode`
  # or `Arrow::RowEncoder.encode_sortable`.
  #
  # Canonicalization rules (for `RowEncoder.encode`):
  # - Every column writes a 1-byte null tag (`0x00` = null, `0x01` = non-null).
  # - Floats canonicalize `-0.0 -> +0.0` and collapse all NaNs to one quiet NaN
  #   bit pattern so key equality matches SQL semantics.
  # - Strings (`Utf8ViewArray`) write a 4-byte `UInt32` length prefix + raw bytes.
  # - Decimals, dates, times and other fixed-width values write their storage value, so
  #   two columns only produce comparable keys if they have the same type.
  # - Structs and fixed-size lists write the cells of their fields or elements; lists,
  #   list views and maps write a `UInt32` element count + one cell per element (map
  #   entries keep their order, so maps listing the same entries in another order are
  #   different keys).
  # - Unions write the type id of the member + its cell; a row whose member value is
  #   null is just null.
  # - Dictionaries and run-end encoded columns write the value they refer to.
  # - Encoded keys can be decoded directly back into `ColumnArray`s via `RowEncoder.decode`.
  #
  # Call `#release` when finished to recycle the backing `data` and `offsets` buffers.
  #
  # ```
  # pool = Arrow::MemoryPool.new
  # col = Arrow::Int64Array.from_values([30_i64, 10_i64, 20_i64], pool: pool)
  # rows = Arrow::RowEncoder.encode_sortable([col] of Arrow::ColumnArray, 3, pool: pool)
  # order = rows.sort_indices(pool: pool)
  # order.to_a # => [1_u32, 2_u32, 0_u32]
  # order.release
  # rows.release
  # col.release
  # ```
  struct EncodedRows
    # Contiguous off-GC byte arena storing all encoded row payloads.
    getter data : AlignedBuffer
    # `UInt64[row_count + 1]` byte offset table indexing into `#data`.
    getter offsets : AlignedBuffer # UInt64[row_count + 1]
    # Number of encoded rows in this arena.
    getter row_count : Int32

    # Wraps encoded `data` and `offsets` buffers for `row_count` rows.
    def initialize(@data : AlignedBuffer, @offsets : AlignedBuffer, @row_count : Int32)
    end

    # Raw pointer to the `UInt64[row_count + 1]` offset table.
    # Does not keep the rows alive, see `Arrow.keep_alive`.
    @[AlwaysInline]
    def offsets_ptr : Pointer(UInt64)
      @offsets.as_ptr(UInt64)
    end

    # Raw pointer to the first encoded byte of `row`.
    # Does not keep the rows alive, see `Arrow.keep_alive`.
    @[AlwaysInline]
    def row_ptr(row : Int32) : Pointer(UInt8)
      @data.data_ptr + offsets_ptr[row]
    end

    # Byte length of encoded row `row`.
    @[AlwaysInline]
    def row_len(row : Int32) : Int32
      (offsets_ptr[row + 1] - offsets_ptr[row]).to_i32
    end

    # Zero-copy `Bytes` slice for encoded row `row` (valid while `self` is live).
    # Does not keep the rows alive, see `Arrow.keep_alive`.
    @[AlwaysInline]
    def row_bytes(row : Int32) : Bytes
      Bytes.new(row_ptr(row), row_len(row))
    end

    # Releases the backing `data` and `offsets` buffers back to their `MemoryPool`.
    def release : Nil
      @data.release
      @offsets.release
    end

    # Returns row indices sorted in ascending lexicographic order of the encoded
    # sortable bytes (as produced by `RowEncoder.encode_sortable`).
    # The sort is stable: rows with equal keys keep their input order.
    #
    # Cost adapts to the bits that vary between rows: a counting sort when they span
    # a small range (low-cardinality or small integers), radix passes otherwise, and
    # comparisons only for rows that agree on more than 64 varying bits.
    def sort_indices(pool : MemoryPool = MemoryPool.default) : SelectionVector
      count = @row_count
      buf = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt32), pool: pool, zero: false)
      begin
        rows = buf.as_ptr(UInt32)
        count.times { |i| rows[i] = i.to_u32! }
        RowSorter.new(self, pool).sort(rows, count)
        SelectionVector.new(buf, count)
      rescue ex
        buf.release
        raise ex
      end
    ensure
      Arrow.keep_alive(self)
    end
  end

  # Multi-column canonical hash-key and order-preserving `memcmp`-sortable
  # row encoder/decoder operating on off-GC `Arrow::ColumnArray`s.
  #
  # ```
  # pool = Arrow::MemoryPool.new
  # col = Arrow::Utf8ViewArray.from_values(["b", "a", "c"], pool: pool)
  # rows = Arrow::RowEncoder.encode([col] of Arrow::ColumnArray, 3, pool: pool)
  # decoded = Arrow::RowEncoder.decode(rows, [Arrow::DataType.utf8_view], pool: pool)
  # decoded[0].as(Arrow::Utf8ViewArray).to_a # => ["b", "a", "c"]
  # decoded.each(&.release)
  # rows.release
  # col.release
  # ```
  module RowEncoder
    extend self

    # Canonical quiet NaN bit pattern used for `Float16` key normalization.
    CANONICAL_F16_NAN_BITS = 0x7E00_u16
    # Canonical quiet NaN bit pattern used for `Float32` key normalization.
    CANONICAL_F32_NAN_BITS = 0x7FC0_0000_u32
    # Canonical quiet NaN bit pattern used for `Float64` key normalization.
    CANONICAL_F64_NAN_BITS = 0x7FF8_0000_0000_0000_u64

    # Returns the canonical `UInt16` representation of `v`, normalizing `-0.0` to `+0.0`
    # and collapsing all NaN payloads to `CANONICAL_F16_NAN_BITS`.
    @[AlwaysInline]
    def canonical_f16_bits(v : Float16) : UInt16
      bits = v.bits
      abs_bits = bits & 0x7FFF_u16
      bits = CANONICAL_F16_NAN_BITS if abs_bits > 0x7C00_u16
      bits = 0_u16 if abs_bits == 0_u16
      bits
    end

    # Returns the canonical `UInt32` representation of `v`, normalizing `-0.0` to `+0.0`
    # and collapsing all NaN payloads to `CANONICAL_F32_NAN_BITS`.
    @[AlwaysInline]
    def canonical_f32_bits(v : Float32) : UInt32
      bits = v.unsafe_as(UInt32)
      abs_bits = bits & 0x7FFF_FFFF_u32
      bits = CANONICAL_F32_NAN_BITS if abs_bits > 0x7F80_0000_u32
      bits = 0_u32 if abs_bits == 0_u32
      bits
    end

    # Returns the canonical `UInt64` representation of `v`, normalizing `-0.0` to `+0.0`
    # and collapsing all NaN payloads to `CANONICAL_F64_NAN_BITS`.
    @[AlwaysInline]
    def canonical_f64_bits(v : Float64) : UInt64
      bits = v.unsafe_as(UInt64)
      abs_bits = bits & 0x7FFF_FFFF_FFFF_FFFF_u64
      bits = CANONICAL_F64_NAN_BITS if abs_bits > 0x7FF0_0000_0000_0000_u64
      bits = 0_u64 if abs_bits == 0_u64
      bits
    end

    # Fast 64-bit hash over raw off-GC bytes (zero allocations, alignment-safe).
    @[AlwaysInline]
    def hash_bytes(ptr : Pointer(UInt8), len : Int32) : UInt64
      h = 0xcbf29ce484222325_u64 ^ len.to_u64
      if len >= 8
        i = 0
        limit = len - 8
        while i < limit
          word = 0_u64
          Intrinsics.memcpy(pointerof(word).as(Void*), (ptr + i).as(Void*), 8_u64, false)
          h = (h ^ word) &* 0x9e3779b97f4a7c15_u64
          i += 8
        end
        # Overlapping final 8 bytes eliminates byte-by-byte tail loop
        tail = 0_u64
        Intrinsics.memcpy(pointerof(tail).as(Void*), (ptr + limit).as(Void*), 8_u64, false)
        h = (h ^ tail) &* 0x9e3779b97f4a7c15_u64
      else
        word = 0_u64
        if len >= 4
          w4 = 0_u32
          Intrinsics.memcpy(pointerof(w4).as(Void*), ptr.as(Void*), 4_u64, false)
          w4_end = 0_u32
          Intrinsics.memcpy(pointerof(w4_end).as(Void*), (ptr + (len - 4)).as(Void*), 4_u64, false)
          word = w4.to_u64 | (w4_end.to_u64 << 32)
        elsif len > 0
          word = ptr[0].to_u64 | (ptr[len >> 1].to_u64 << 8) | (ptr[len - 1].to_u64 << 16)
        end
        h = (h ^ word) &* 0x9e3779b97f4a7c15_u64
      end
      # SplitMix64 avalanche finalizer for strong H1/H2 bit distribution
      h ^= h >> 30
      h &*= 0xbf58476d1ce4e5b9_u64
      h ^= h >> 27
      h &*= 0x94d049bb133111eb_u64
      h ^ (h >> 31)
    end

    # Zero-copy hash for a single non-null UTF-8 key, guaranteed bit-for-bit
    # identical to `hash_bytes([1_u8, slen_u32_le, str_ptr[0, slen]])` without
    # copying the string bytes into a scratch buffer.
    def hash_utf8_key(str_ptr : Pointer(UInt8), slen : Int32) : UInt64
      raise ArgumentError.new("Negative string length: #{slen}") if slen < 0
      total = 5 + slen
      if slen < 8
        tmp = uninitialized StaticArray(UInt8, 16)
        tp = tmp.to_unsafe
        tp[0] = 1_u8
        slen_u32 = slen.to_u32
        Intrinsics.memcpy((tp + 1).as(Void*), pointerof(slen_u32).as(Void*), 4_u64, false)
        Intrinsics.memcpy((tp + 5).as(Void*), str_ptr.as(Void*), slen.to_u64, false) if slen > 0
        return hash_bytes(tp, total)
      end

      h = 0xcbf29ce484222325_u64 ^ total.to_u64
      # Word 0 covers bytes [0..7] = [1_u8, slen(4B), str[0..2]]
      w0 = 1_u64 |
           (slen.to_u64 << 8) |
           (str_ptr[0].to_u64 << 40) |
           (str_ptr[1].to_u64 << 48) |
           (str_ptr[2].to_u64 << 56)
      h = (h ^ w0) &* 0x9e3779b97f4a7c15_u64

      # Subsequent 8-byte words at encoded offsets 8, 16, ... correspond to str offsets 3, 11, ...
      str_off = 3
      str_limit = slen - 8
      while str_off < str_limit
        word = 0_u64
        Intrinsics.memcpy(pointerof(word).as(Void*), (str_ptr + str_off).as(Void*), 8_u64, false)
        h = (h ^ word) &* 0x9e3779b97f4a7c15_u64
        str_off += 8
      end

      # Final overlapping 8 bytes at encoded offset `total - 8` == `str + (slen - 8)`
      tail = 0_u64
      Intrinsics.memcpy(pointerof(tail).as(Void*), (str_ptr + str_limit).as(Void*), 8_u64, false)
      h = (h ^ tail) &* 0x9e3779b97f4a7c15_u64

      h ^= h >> 30
      h &*= 0xbf58476d1ce4e5b9_u64
      h ^= h >> 27
      h &*= 0x94d049bb133111eb_u64
      h ^ (h >> 31)
    end

    # Encodes `columns` (of length >= `row_count`, or indexed via `selection`) into an `EncodedRows` arena.
    def encode(
      columns : Array(ColumnArray),
      row_count : Int32,
      pool : MemoryPool = MemoryPool.default,
      selection : SelectionVector? = nil,
    ) : EncodedRows
      validate_encode_inputs(columns, row_count, selection)
      columns.each do |column|
        validate_supported_column(column)
        column.ensure_readable
      end

      if row_count == 0
        offsets_buf = AlignedBuffer.allocate(sizeof(UInt64).to_i64, pool: pool, zero: false)
        offsets_buf.as_ptr(UInt64)[0] = 0_u64
        return EncodedRows.new(AlignedBuffer.allocate(0_i64, pool: pool), offsets_buf, 0)
      end

      # The first count of nulls may allocate, so it comes before anything is held.
      columns.each(&.null_count) if selection.nil? && columns.size <= 2
      offsets_buf = AlignedBuffer.allocate((row_count.to_i64 + 1) * sizeof(UInt64), pool: pool, zero: false)
      off_ptr = offsets_buf.as_ptr(UInt64)

      # Fast paths: single-pass exact-sized encoding for common 1- and 2-column non-null keys
      if selection.nil?
        if columns.size == 1
          c0 = columns[0]
          if c0.null_count == 0
            if c0.is_a?(Utf8ViewArray)
              return encode_utf8_fast(c0, row_count, offsets_buf, off_ptr, pool)
            elsif c0.is_a?(Int64Array)
              return encode_prim64_fast(c0, row_count, offsets_buf, off_ptr, pool)
            elsif c0.is_a?(UInt64Array)
              return encode_prim64_fast(c0, row_count, offsets_buf, off_ptr, pool)
            end
          end
        elsif columns.size == 2
          c0 = columns[0]
          c1 = columns[1]
          if c0.null_count == 0 && c1.null_count == 0
            if c0.is_a?(UInt64Array) && c1.is_a?(Utf8ViewArray)
              return encode_prim64_utf8_fast(c0, c1, row_count, offsets_buf, off_ptr, pool)
            elsif c0.is_a?(Int64Array) && c1.is_a?(Utf8ViewArray)
              return encode_prim64_utf8_fast(c0, c1, row_count, offsets_buf, off_ptr, pool)
            elsif c0.is_a?(Utf8ViewArray) && c1.is_a?(Int64Array)
              return encode_utf8_prim64_fast(c0, c1, row_count, offsets_buf, off_ptr, pool)
            elsif c0.is_a?(Utf8ViewArray) && c1.is_a?(UInt64Array)
              return encode_utf8_prim64_fast(c0, c1, row_count, offsets_buf, off_ptr, pool)
            end
          end
        end
      end

      # General 2-pass column-major encoding:
      # Pass 1 measures exact per-row byte lengths into off_ptr[1..row_count] + fixed_per_row.
      # Pass 2 scatters each column in a monomorphic loop directly into the exact-sized arena.
      data_buf : AlignedBuffer? = nil
      cursors_buf : AlignedBuffer? = nil
      sources : RowSources? = nil
      begin
        sources = RowSources.new(columns, row_count, selection, pool)
        AlignedLibC.memset(off_ptr.as(Void*), 0, ((row_count.to_i64 + 1) * sizeof(UInt64)).to_u64)
        fixed_per_row = 0_u64
        row_lens = off_ptr + 1
        sources.each do |col, sel_ptr|
          fixed_per_row += measure_column(col, row_count, sel_ptr, row_lens)
        end

        total_bytes = accumulate_row_lengths(off_ptr, row_count, fixed_per_row)

        data_buf = AlignedBuffer.allocate(total_bytes.to_i64, pool: pool, zero: false)
        dst = data_buf.data_ptr

        if columns.size == 1
          col, sel_ptr = sources[0]
          scatter_column(col, row_count, sel_ptr, dst, off_ptr, update_cursors: false)
        elsif columns.size > 1
          cursors_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
          cur_ptr = cursors_buf.as_ptr(UInt64)
          AlignedLibC.memcpy(cur_ptr.as(Void*), off_ptr.as(Void*), (row_count.to_i64 * sizeof(UInt64)).to_u64)
          sources.each do |col, sel_ptr|
            scatter_column(col, row_count, sel_ptr, dst, cur_ptr, update_cursors: true)
          end
        end

        EncodedRows.new(data_buf, offsets_buf, row_count)
      rescue ex
        data_buf.try(&.release)
        offsets_buf.release
        raise ex
      ensure
        cursors_buf.try(&.release)
        sources.try(&.release)
      end
    ensure
      Arrow.keep_alive(cursors_buf, selection)
    end

    # Order-preserving big-endian sign-flipped key encoding for memcmp sorting.
    # Supports every array type and can be decoded with `.decode_sortable`.
    #
    # Dictionaries and run-end encoded columns sort by value, structs field by field,
    # unions by type id and then by value, and lists (and maps, as lists of entries)
    # lexicographically with a prefix before the longer list.
    # `descending` reverses values at every nesting level, while `nulls_first` alone
    # decides where nulls go, also for nested nulls.
    def encode_sortable(
      columns : Array(ColumnArray),
      row_count : Int32,
      descending : Array(Bool)? = nil,
      nulls_first : Array(Bool)? = nil,
      pool : MemoryPool = MemoryPool.default,
      selection : SelectionVector? = nil,
    ) : EncodedRows
      validate_encode_inputs(columns, row_count, selection)
      validate_sort_options(columns.size, descending, nulls_first)
      columns.each do |column|
        validate_supported_column(column)
        column.ensure_readable
      end

      if row_count == 0
        offsets_buf = AlignedBuffer.allocate(sizeof(UInt64).to_i64, pool: pool, zero: false)
        offsets_buf.as_ptr(UInt64)[0] = 0_u64
        return EncodedRows.new(AlignedBuffer.allocate(0_i64, pool: pool), offsets_buf, 0)
      end

      offsets_buf = AlignedBuffer.allocate((row_count.to_i64 + 1) * sizeof(UInt64), pool: pool, zero: false)
      off_ptr = offsets_buf.as_ptr(UInt64)
      data_buf : AlignedBuffer? = nil
      cursors_buf : AlignedBuffer? = nil
      sources : RowSources? = nil

      begin
        sources = RowSources.new(columns, row_count, selection, pool)
        AlignedLibC.memset(off_ptr.as(Void*), 0, ((row_count.to_i64 + 1) * sizeof(UInt64)).to_u64)
        fixed_per_row = 0_u64
        row_lens = off_ptr + 1
        col_has_zeros = Array(Bool).new(columns.size, true)
        sources.each_with_index do |(col, sel_ptr), ci|
          fixed_part, has_z = measure_sortable_column(col, row_count, sel_ptr, row_lens)
          fixed_per_row += fixed_part
          col_has_zeros[ci] = has_z
        end

        total_bytes = accumulate_row_lengths(off_ptr, row_count, fixed_per_row)

        data_buf = AlignedBuffer.allocate(total_bytes.to_i64, pool: pool, zero: false)
        dst = data_buf.data_ptr

        if columns.size == 1
          is_desc = descending ? descending[0] : false
          is_nf = nulls_first ? nulls_first[0] : false
          col, sel_ptr = sources[0]
          scatter_sortable_column(col, row_count, sel_ptr, dst, off_ptr, is_desc, is_nf, update_cursors: false, has_zeros: col_has_zeros[0])
        elsif columns.size > 1
          cursors_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
          cur_ptr = cursors_buf.as_ptr(UInt64)
          AlignedLibC.memcpy(cur_ptr.as(Void*), off_ptr.as(Void*), (row_count.to_i64 * sizeof(UInt64)).to_u64)
          sources.each_with_index do |(col, sel_ptr), ci|
            is_desc = descending ? descending[ci] : false
            is_nf = nulls_first ? nulls_first[ci] : false
            scatter_sortable_column(col, row_count, sel_ptr, dst, cur_ptr, is_desc, is_nf, update_cursors: true, has_zeros: col_has_zeros[ci])
          end
        end

        EncodedRows.new(data_buf, offsets_buf, row_count)
      rescue ex
        data_buf.try(&.release)
        offsets_buf.release
        raise ex
      ensure
        cursors_buf.try(&.release)
        sources.try(&.release)
      end
    ensure
      Arrow.keep_alive(cursors_buf, selection)
    end

    # Compares two sortable encoded byte slices using fast 64-bit big-endian
    # prefix checks before falling back to `memcmp`.
    @[AlwaysInline]
    def compare_sortable_bytes(a : Bytes, b : Bytes) : Int32
      alen = a.size
      blen = b.size
      min_len = alen < blen ? alen : blen
      ap = a.to_unsafe
      bp = b.to_unsafe
      if min_len >= 8
        wa = 0_u64
        wb = 0_u64
        Intrinsics.memcpy(pointerof(wa).as(Void*), ap.as(Void*), 8_u64, false)
        Intrinsics.memcpy(pointerof(wb).as(Void*), bp.as(Void*), 8_u64, false)
        if wa != wb
          {% if flag?(:big_endian) %}
            return wa < wb ? -1 : 1
          {% else %}
            return Intrinsics.bswap64(wa) < Intrinsics.bswap64(wb) ? -1 : 1
          {% end %}
        end
        if min_len >= 16
          Intrinsics.memcpy(pointerof(wa).as(Void*), (ap + 8).as(Void*), 8_u64, false)
          Intrinsics.memcpy(pointerof(wb).as(Void*), (bp + 8).as(Void*), 8_u64, false)
          if wa != wb
            {% if flag?(:big_endian) %}
              return wa < wb ? -1 : 1
            {% else %}
              return Intrinsics.bswap64(wa) < Intrinsics.bswap64(wb) ? -1 : 1
            {% end %}
          end
          if min_len > 16
            cmp = AlignedLibC.memcmp((ap + 16).as(Void*), (bp + 16).as(Void*), (min_len - 16).to_u64)
            return cmp if cmp != 0
          end
        elsif min_len > 8
          cmp = AlignedLibC.memcmp((ap + 8).as(Void*), (bp + 8).as(Void*), (min_len - 8).to_u64)
          return cmp if cmp != 0
        end
      elsif min_len > 0
        cmp = AlignedLibC.memcmp(ap.as(Void*), bp.as(Void*), min_len.to_u64)
        return cmp if cmp != 0
      end
      alen <=> blen
    end

    # ------------------------------------------------------------------
    # Input Validation
    # ------------------------------------------------------------------
    private def validate_encode_inputs(
      columns : Array(ColumnArray),
      row_count : Int32,
      selection : SelectionVector?,
    ) : Nil
      raise ArgumentError.new("Negative row_count: #{row_count}") if row_count < 0
      if sel = selection
        if row_count > sel.length
          raise ArgumentError.new("row_count (#{row_count}) exceeds selection length (#{sel.length})")
        end
        if row_count > 0 && !columns.empty?
          min_len = columns[0].length
          columns.each { |c| min_len = c.length if c.length < min_len }
          min_u32 = min_len.to_u32
          sel_ptr = sel.indices_ptr
          row_count.times do |r|
            idx = sel_ptr[r]
            if idx >= min_u32
              raise IndexOutOfBoundsError.new(
                "Selection index #{idx} at row #{r} out of bounds for column length #{min_len}"
              )
            end
          end
        end
      else
        columns.each_with_index do |c, i|
          if c.length < row_count
            raise ArgumentError.new("Column #{i} length (#{c.length}) < row_count (#{row_count})")
          end
        end
      end
    ensure
      Arrow.keep_alive(selection)
    end

    # Turns the row lengths in `off_ptr[1..]` into end offsets; returns the total size.
    private def accumulate_row_lengths(off_ptr : Pointer(UInt64), row_count : Int32, fixed_per_row : UInt64) : UInt64
      acc = 0_u64
      longest = 0_u64
      off_ptr[0] = 0_u64
      row_count.times do |r|
        len = off_ptr[r + 1] + fixed_per_row
        longest = len if len > longest
        acc += len
        off_ptr[r + 1] = acc
      end
      check_row_length(longest)
      acc
    end

    # Row lengths are `Int32` (`EncodedRows#row_bytes`).
    private def check_row_length(length : UInt64) : Nil
      raise UnsupportedError.new("Encoded row of #{length} bytes exceeds #{Int32::MAX}") if length > Int32::MAX
    end

    # Checks rows of a text and *extra* bytes, which can only be too long if *total* is.
    private def check_row_lengths(views : Pointer(StringView), row_count : Int32, extra : Int32, total : Int64) : Nil
      return if total <= Int32::MAX
      row_count.times { |r| check_row_length(views[r].length.to_u64 + extra) }
    end

    private def validate_supported_column(col : ColumnArray) : Nil
      case col
      when ConstantArray
        validate_supported_column(col.value)
      when DictionaryArray, RunEndEncodedArray, ListArray, ListViewArray, FixedSizeListArray
        validate_supported_column(col.values)
      when StructArray, UnionArray
        col.children.each { |c| validate_supported_column(c) }
      when MapArray
        validate_supported_column(col.entries)
      when NullColumnArray,
           Int8Array, Int16Array, Int32Array, Int64Array,
           UInt8Array, UInt16Array, UInt32Array, UInt64Array,
           Float16Array, Float32Array, Float64Array, BooleanArray,
           Decimal128Array, Int256Array, FixedSizeBinaryArray,
           IntervalArray, Utf8ViewArray, BinaryViewArray
        nil
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
    end

    # The columns to encode, each with the position of its values for every row (a null
    # pointer when rows and values line up). Runs are looked up here, once per column.
    private struct RowSources
      include Indexable({ColumnArray, Pointer(UInt32)})

      @columns : Array({ColumnArray, Pointer(UInt32)})
      @runs = [] of SelectionVector

      def initialize(columns : Array(ColumnArray), row_count : Int32, selection : SelectionVector?, pool : MemoryPool)
        selected = selection ? selection.indices_ptr : Pointer(UInt32).null
        @columns = Array({ColumnArray, Pointer(UInt32)}).new(columns.size)
        begin
          columns.each do |column|
            rows = selected
            while column.is_a?(RunEndEncodedArray)
              @runs << (runs = column.value_indices(pool))
              positions = runs.indices_ptr
              unless rows.null?
                @runs << (picked = SelectionVector.new(AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt32), pool: pool, zero: false), row_count))
                row_count.times { |r| picked.indices_ptr[r] = positions[rows[r]] }
                positions = picked.indices_ptr
              end
              rows = positions
              column = column.values
            end
            @columns << {column.as(ColumnArray), rows}
          end
        rescue ex
          release
          raise ex
        end
      end

      def size : Int32
        @columns.size
      end

      def unsafe_fetch(index : Int) : {ColumnArray, Pointer(UInt32)}
        @columns.unsafe_fetch(index)
      end

      def release : Nil
        @runs.each(&.release)
      end
    end

    # Whether the cell is null. Dictionary and run-end encoded cells are looked up by the
    # callers, except inside a union, which is null if the value of its member is.
    @[AlwaysInline]
    private def null_cell?(col : ColumnArray, row : Int32) : Bool
      return true if col.is_a?(NullColumnArray)
      col.is_a?(UnionArray) ? null_member?(col, row) : col.null?(row)
    end

    private def null_member?(col : UnionArray, row : Int32) : Bool
      member, index = col.locate(row)
      loop do
        case member
        when NullColumnArray
          return true
        when UnionArray
          return null_member?(member, index)
        when ConstantArray
          member, index = member.value, 0
        when RunEndEncodedArray
          member, index = member.values, member.physical_index(index)
        when DictionaryArray
          return true if member.null?(index)
          key = member.key_at(index)
          unless 0 <= key < member.values.length
            raise IndexOutOfBoundsError.new("Dictionary key #{key} out of bounds for dictionary size #{member.values.length}")
          end
          member, index = member.values, key
        else
          return member.null?(index)
        end
      end
    end

    # The child array and element range of a list-like cell.
    @[AlwaysInline]
    private def elements_of(col : ListArray | ListViewArray | FixedSizeListArray | MapArray, row : Int32) : {ColumnArray, Int32, Int32}
      if col.is_a?(MapArray)
        from, to = col.entry_range(row)
        {col.entries.as(ColumnArray), from, to}
      else
        from, to = col.value_range(row)
        {col.values, from, to}
      end
    end

    # ------------------------------------------------------------------
    # Single-Pass Fast Paths (1- and 2-column non-null dense keys)
    # ------------------------------------------------------------------
    private def encode_utf8_fast(
      c0 : Utf8ViewArray,
      row_count : Int32,
      offsets_buf : AlignedBuffer,
      off_ptr : Pointer(UInt64),
      pool : MemoryPool,
    ) : EncodedRows
      vptr = c0.views_ptr
      total_bytes = 0_i64
      row_count.times { |r| total_bytes += 5_i64 + vptr[r].length }
      data_buf = begin
        check_row_lengths(vptr, row_count, 5, total_bytes)
        AlignedBuffer.allocate(total_bytes, pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        buf_ptrs = c0.data_buffers.empty? ? nil : c0.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
        pos = 0_u64
        row_count.times do |r|
          off_ptr[r] = pos
          p = dst + pos
          vp = vptr + r
          slen = vp.value.length
          p[0] = 1_u8
          slen_u32 = slen.to_u32
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(slen_u32).as(Void*), 4_u64, false)
          if slen <= StringView::INLINE_MAX_LEN
            Intrinsics.memcpy((p + 5).as(Void*), (vp.as(Pointer(UInt8)) + 4).as(Void*), slen.to_u64, false) if slen > 0
          else
            src = bptrs[vp.value.buffer_index] + vp.value.buffer_offset
            Intrinsics.memcpy((p + 5).as(Void*), src.as(Void*), slen.to_u64, false)
          end
          pos += (5 + slen).to_u64
        end
        off_ptr[row_count] = pos
        EncodedRows.new(data_buf, offsets_buf, row_count)
      rescue ex
        data_buf.release
        offsets_buf.release
        raise ex
      end
    ensure
      Arrow.keep_alive(c0)
    end

    private def encode_prim64_fast(
      c0 : PrimitiveArray(T),
      row_count : Int32,
      offsets_buf : AlignedBuffer,
      off_ptr : Pointer(UInt64),
      pool : MemoryPool,
    ) : EncodedRows forall T
      total_bytes = row_count.to_i64 * 9_i64
      data_buf = begin
        AlignedBuffer.allocate(total_bytes, pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        pptr = c0.values_ptr
        pos = 0_u64
        row_count.times do |r|
          off_ptr[r] = pos
          p = dst + pos
          p[0] = 1_u8
          val = pptr[r]
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(val).as(Void*), 8_u64, false)
          pos += 9_u64
        end
        off_ptr[row_count] = pos
        EncodedRows.new(data_buf, offsets_buf, row_count)
      rescue ex
        data_buf.release
        offsets_buf.release
        raise ex
      end
    ensure
      Arrow.keep_alive(c0)
    end

    private def encode_prim64_utf8_fast(
      c0 : PrimitiveArray(T),
      c1 : Utf8ViewArray,
      row_count : Int32,
      offsets_buf : AlignedBuffer,
      off_ptr : Pointer(UInt64),
      pool : MemoryPool,
    ) : EncodedRows forall T
      vptr = c1.views_ptr
      total_bytes = 0_i64
      row_count.times { |r| total_bytes += 14_i64 + vptr[r].length }
      data_buf = begin
        check_row_lengths(vptr, row_count, 14, total_bytes)
        AlignedBuffer.allocate(total_bytes, pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        pptr = c0.values_ptr
        buf_ptrs = c1.data_buffers.empty? ? nil : c1.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
        pos = 0_u64
        row_count.times do |r|
          off_ptr[r] = pos
          p = dst + pos
          p[0] = 1_u8
          val = pptr[r]
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(val).as(Void*), 8_u64, false)
          p[9] = 1_u8
          vp = vptr + r
          slen = vp.value.length
          slen_u32 = slen.to_u32
          Intrinsics.memcpy((p + 10).as(Void*), pointerof(slen_u32).as(Void*), 4_u64, false)
          if slen <= StringView::INLINE_MAX_LEN
            Intrinsics.memcpy((p + 14).as(Void*), (vp.as(Pointer(UInt8)) + 4).as(Void*), slen.to_u64, false) if slen > 0
          else
            src = bptrs[vp.value.buffer_index] + vp.value.buffer_offset
            Intrinsics.memcpy((p + 14).as(Void*), src.as(Void*), slen.to_u64, false)
          end
          pos += (14 + slen).to_u64
        end
        off_ptr[row_count] = pos
        EncodedRows.new(data_buf, offsets_buf, row_count)
      rescue ex
        data_buf.release
        offsets_buf.release
        raise ex
      end
    ensure
      Arrow.keep_alive(c1, c0)
    end

    private def encode_utf8_prim64_fast(
      c0 : Utf8ViewArray,
      c1 : PrimitiveArray(T),
      row_count : Int32,
      offsets_buf : AlignedBuffer,
      off_ptr : Pointer(UInt64),
      pool : MemoryPool,
    ) : EncodedRows forall T
      vptr = c0.views_ptr
      total_bytes = 0_i64
      row_count.times { |r| total_bytes += 14_i64 + vptr[r].length }
      data_buf = begin
        check_row_lengths(vptr, row_count, 14, total_bytes)
        AlignedBuffer.allocate(total_bytes, pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        pptr = c1.values_ptr
        buf_ptrs = c0.data_buffers.empty? ? nil : c0.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
        pos = 0_u64
        row_count.times do |r|
          off_ptr[r] = pos
          p = dst + pos
          vp = vptr + r
          slen = vp.value.length
          p[0] = 1_u8
          slen_u32 = slen.to_u32
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(slen_u32).as(Void*), 4_u64, false)
          if slen <= StringView::INLINE_MAX_LEN
            Intrinsics.memcpy((p + 5).as(Void*), (vp.as(Pointer(UInt8)) + 4).as(Void*), slen.to_u64, false) if slen > 0
          else
            src = bptrs[vp.value.buffer_index] + vp.value.buffer_offset
            Intrinsics.memcpy((p + 5).as(Void*), src.as(Void*), slen.to_u64, false)
          end
          tail = p + 5 + slen
          tail[0] = 1_u8
          val = pptr[r]
          Intrinsics.memcpy((tail + 1).as(Void*), pointerof(val).as(Void*), 8_u64, false)
          pos += (14 + slen).to_u64
        end
        off_ptr[row_count] = pos
        EncodedRows.new(data_buf, offsets_buf, row_count)
      rescue ex
        data_buf.release
        offsets_buf.release
        raise ex
      end
    ensure
      Arrow.keep_alive(c0, c1)
    end

    # ------------------------------------------------------------------
    # 2-Pass Column-Major Canonical Encoding (Measure + Scatter)
    # ------------------------------------------------------------------
    # Returns any uniform constant per-row byte count; adds variable per-row bytes into `row_lens[r]`.
    private def measure_column(
      col : ColumnArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : UInt64
      case col
      when ConstantArray
        return measure_single_cell(col.value, 0)
      when NullColumnArray
        return 1_u64
      when DictionaryArray
        measure_dictionary_column(col, row_count, sel_ptr, row_lens)
        return 0_u64
      when Int8Array, UInt8Array, BooleanArray
        return measure_fixed_width(col.validity, 1_u64, row_count, sel_ptr, row_lens)
      when Int16Array, UInt16Array, Float16Array
        return measure_fixed_width(col.validity, 2_u64, row_count, sel_ptr, row_lens)
      when Int32Array, UInt32Array, Float32Array
        return measure_fixed_width(col.validity, 4_u64, row_count, sel_ptr, row_lens)
      when Int64Array, UInt64Array, Float64Array
        return measure_fixed_width(col.validity, 8_u64, row_count, sel_ptr, row_lens)
      when Decimal128Array
        return measure_fixed_width(col.validity, 16_u64, row_count, sel_ptr, row_lens)
      when Int256Array
        return measure_fixed_width(col.validity, 32_u64, row_count, sel_ptr, row_lens)
      when IntervalArray, FixedSizeBinaryArray
        return measure_fixed_width(col.validity, col.byte_width.to_u64, row_count, sel_ptr, row_lens)
      when Utf8ViewArray
        measure_views_column(col.views_ptr, col.validity, row_count, sel_ptr, row_lens)
        return 0_u64
      when BinaryViewArray
        measure_views_column(col.views_ptr, col.validity, row_count, sel_ptr, row_lens)
        return 0_u64
      when ListArray, ListViewArray, FixedSizeListArray, StructArray, MapArray, UnionArray
        row_count.times { |r| row_lens[r] += measure_single_cell(col, sel_ptr.null? ? r : sel_ptr[r].to_i32) }
        return 0_u64
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
    ensure
      Arrow.keep_alive(col)
    end

    @[AlwaysInline]
    private def measure_fixed_width(
      validity : ValidityBitmap?,
      width : UInt64,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : UInt64
      if validity.nil? || validity.null_count == 0
        return 1_u64 + width
      end
      full = 1_u64 + width
      if sel_ptr.null?
        row_count.times do |r|
          row_lens[r] += validity.valid?(r) ? full : 1_u64
        end
      else
        row_count.times do |r|
          row_lens[r] += validity.valid?(sel_ptr[r].to_i32) ? full : 1_u64
        end
      end
      0_u64
    end

    private def measure_views_column(
      vptr : Pointer(StringView),
      validity : ValidityBitmap?,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : Nil
      if validity && validity.null_count > 0
        if sel_ptr.null?
          row_count.times do |r|
            row_lens[r] += validity.valid?(r) ? (5_u64 + vptr[r].length.to_u64) : 1_u64
          end
        else
          row_count.times do |r|
            src_r = sel_ptr[r].to_i32
            row_lens[r] += validity.valid?(src_r) ? (5_u64 + vptr[src_r].length.to_u64) : 1_u64
          end
        end
      else
        if sel_ptr.null?
          row_count.times { |r| row_lens[r] += 5_u64 + vptr[r].length.to_u64 }
        else
          row_count.times { |r| row_lens[r] += 5_u64 + vptr[sel_ptr[r].to_i32].length.to_u64 }
        end
      end
    end

    private def measure_dictionary_column(
      col : DictionaryArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : Nil
      keys_ptr = col.keys.values_ptr
      key_valid = col.validity
      vals = col.values
      dict_len = vals.length

      if vals.is_a?(Utf8ViewArray) || vals.is_a?(BinaryViewArray)
        vptr = vals.views_ptr
        val_valid = vals.validity
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          if key_valid && key_valid.null?(src_r)
            row_lens[r] += 1_u64
          else
            k = keys_ptr[src_r]
            if k < 0 || k >= dict_len
              raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{dict_len}")
            end
            if val_valid && val_valid.null?(k)
              row_lens[r] += 1_u64
            else
              row_lens[r] += 5_u64 + vptr[k].length.to_u64
            end
          end
        end
      else
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          if key_valid && key_valid.null?(src_r)
            row_lens[r] += 1_u64
          else
            k = keys_ptr[src_r]
            if k < 0 || k >= dict_len
              raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{dict_len}")
            end
            row_lens[r] += measure_single_cell(vals, k)
          end
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    # Recursive single-cell byte length helper (intentionally NOT @[AlwaysInline]).
    private def measure_single_cell(col : ColumnArray, row : Int32) : UInt64
      if col.is_a?(ConstantArray)
        return measure_single_cell(col.value, 0)
      end
      if null_cell?(col, row)
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        k = col.key_at(row)
        if k < 0 || k >= col.values.length
          raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{col.values.length}")
        end
        return measure_single_cell(col.values, k)
      end
      if col.is_a?(RunEndEncodedArray)
        return measure_single_cell(col.values, col.physical_index(row))
      end
      case col
      when Int8Array, UInt8Array, BooleanArray   then 2_u64
      when Int16Array, UInt16Array, Float16Array then 3_u64
      when Int32Array, UInt32Array, Float32Array then 5_u64
      when Int64Array, UInt64Array, Float64Array then 9_u64
      when Decimal128Array                       then 17_u64
      when Int256Array                           then 33_u64
      when IntervalArray                         then 1_u64 + col.byte_width.to_u64
      when FixedSizeBinaryArray                  then 1_u64 + col.byte_width.to_u64
      when Utf8ViewArray                         then 5_u64 + col.views_ptr[row].length.to_u64
      when BinaryViewArray                       then 5_u64 + col.views_ptr[row].length.to_u64
      when ListArray, ListViewArray, MapArray
        values, from, to = elements_of(col, row)
        5_u64 + measure_cells(values, from, to)
      when FixedSizeListArray
        values, from, to = elements_of(col, row)
        1_u64 + measure_cells(values, from, to)
      when UnionArray
        member, index = col.locate(row)
        2_u64 + measure_single_cell(member, index)
      when StructArray
        total = 1_u64
        col.children.each { |c| total += measure_single_cell(c, row) }
        total
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
    end

    # The bytes that the cells of the rows *from*...*to* take together.
    @[AlwaysInline]
    private def measure_cells(values : ColumnArray, from : Int32, to : Int32) : UInt64
      return measure_single_cell(values, from) if to - from == 1
      measure_many_cells(values, from, to)
    end

    private def measure_many_cells(values : ColumnArray, from : Int32, to : Int32) : UInt64
      if width = value_width(values)
        return fixed_cells(values, from, to, width)
      end
      total = 0_u64
      case values
      when Utf8ViewArray, BinaryViewArray
        views = values.views_ptr
        validity = nulls_of(values)
        while from < to
          total += validity && validity.null?(from) ? 1_u64 : 5_u64 + views[from].length
          from &+= 1
        end
      else
        while from < to
          total += measure_single_cell(values, from)
          from &+= 1
        end
      end
      total
    ensure
      Arrow.keep_alive(values)
    end

    # The bytes of a value of an array whose values all have the same number of them.
    private def value_width(values : ColumnArray) : Int32?
      case values
      when Int8Array, UInt8Array, BooleanArray   then 1
      when Int16Array, UInt16Array, Float16Array then 2
      when Int32Array, UInt32Array, Float32Array then 4
      when Int64Array, UInt64Array, Float64Array then 8
      when Decimal128Array                       then 16
      when Int256Array                           then 32
      when IntervalArray                         then values.byte_width
      when FixedSizeBinaryArray                  then values.byte_width
      end
    end

    # A tag for each of the rows *from*...*to*, and *width* bytes for each that has a value.
    private def fixed_cells(values : ColumnArray, from : Int32, to : Int32, width : Int32) : UInt64
      count = to - from
      present = count
      if validity = nulls_of(values)
        present = 0
        bitmap = validity.buffer
        at = 0
        while at < count
          word = ValidityBitmap.read_word_at(bitmap.data_ptr, bitmap.size, validity.bit_offset.to_i64 + from + at)
          left = count - at
          word &= (1_u64 << left) &- 1 if left < 64
          present += word.popcount
          break if left <= 64
          at += 64
        end
      end
      count.to_u64 + present.to_u64 * width
    ensure
      Arrow.keep_alive(validity)
    end

    private def nulls_of(values : ColumnArray) : ValidityBitmap?
      validity = values.validity
      validity if validity && validity.null_count > 0
    end

    private def scatter_column(
      col : ColumnArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      case col
      when ConstantArray
        scatter_constant(col, row_count, dst, cur_ptr, update_cursors)
      when NullColumnArray
        row_count.times do |r|
          pos = cur_ptr[r]
          dst[pos] = 0_u8
          cur_ptr[r] = pos + 1_u64 if update_cursors
        end
      when DictionaryArray
        scatter_dictionary(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int8Array    then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int16Array   then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int32Array   then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int64Array   then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt8Array   then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt16Array  then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt32Array  then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt64Array  then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Float16Array then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Float32Array then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Float64Array then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int256Array  then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when BooleanArray
        vals = col.values
        scatter_fixed(col.validity, 1, row_count, sel_ptr, dst, cur_ptr, 0x00_u8, update_cursors) do |p, row|
          p[0] = vals.valid?(row) ? 1_u8 : 0_u8
        end
      when Decimal128Array
        vals = col.values_ptr
        scatter_fixed(col.validity, 16, row_count, sel_ptr, dst, cur_ptr, 0x00_u8, update_cursors) do |p, row|
          write_unaligned(p, vals[row])
        end
      when IntervalArray
        scatter_fixed_bytes(col.values.data_ptr, col.byte_width, col.validity, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when FixedSizeBinaryArray
        scatter_fixed_bytes(col.values_ptr, col.byte_width, col.validity, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Utf8ViewArray   then scatter_views(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when BinaryViewArray then scatter_views(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when ListArray, ListViewArray, FixedSizeListArray, StructArray, MapArray, UnionArray
        row_count.times do |r|
          pos = cur_ptr[r]
          written = write_single_cell(dst + pos, col, sel_ptr.null? ? r : sel_ptr[r].to_i32)
          cur_ptr[r] = pos + written if update_cursors
        end
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
    ensure
      Arrow.keep_alive(col)
    end

    private def scatter_constant(
      col : ConstantArray,
      row_count : Int32,
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      return if row_count == 0
      p0 = dst + cur_ptr[0]
      written = write_single_cell(p0, col.value, 0)
      cur_ptr[0] = cur_ptr[0] + written if update_cursors
      i = 1
      while i < row_count
        pos = cur_ptr[i]
        Intrinsics.memcpy((dst + pos).as(Void*), p0.as(Void*), written, false)
        cur_ptr[i] = pos + written if update_cursors
        i += 1
      end
    end

    private def scatter_primitive(
      col : PrimitiveArray(T),
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil forall T
      vals = col.values_ptr
      scatter_fixed(col.validity, sizeof(T), row_count, sel_ptr, dst, cur_ptr, 0x00_u8, update_cursors) do |p, row|
        put_value(p, vals[row])
      end
    ensure
      Arrow.keep_alive(col)
    end

    @[AlwaysInline]
    private def put_value(p : Pointer(UInt8), value : T) : Nil forall T
      {% if T == Float16 %}
        write_unaligned(p, canonical_f16_bits(value))
      {% elsif T == Float32 %}
        write_unaligned(p, canonical_f32_bits(value))
      {% elsif T == Float64 %}
        write_unaligned(p, canonical_f64_bits(value))
      {% else %}
        write_unaligned(p, value)
      {% end %}
    end

    # Writes a tag per row and yields the position of the `width` value bytes and the
    # source row for every non-null one.
    @[AlwaysInline]
    private def scatter_fixed(
      validity : ValidityBitmap?,
      width : Int32,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      null_tag : UInt8,
      update_cursors : Bool,
      & : Pointer(UInt8), Int32 ->
    ) : Nil
      validity = nil if validity && validity.null_count == 0
      step = 1_u64 + width
      if validity.nil? && sel_ptr.null?
        # The common case, in a loop without other decisions.
        row_count.times do |r|
          pos = cur_ptr[r]
          p = dst + pos
          p[0] = 1_u8
          yield p + 1, r
          cur_ptr[r] = pos + step if update_cursors
        end
        return
      end
      row_count.times do |r|
        row = sel_ptr.null? ? r : sel_ptr[r].to_i32
        pos = cur_ptr[r]
        p = dst + pos
        if validity && validity.null?(row)
          p[0] = null_tag
          cur_ptr[r] = pos + 1_u64 if update_cursors
        else
          p[0] = 1_u8
          yield p + 1, row
          cur_ptr[r] = pos + step if update_cursors
        end
      end
    end

    # Copies the `width` stored bytes of every row.
    private def scatter_fixed_bytes(
      vals : Pointer(UInt8),
      width : Int32,
      validity : ValidityBitmap?,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      scatter_fixed(validity, width, row_count, sel_ptr, dst, cur_ptr, 0x00_u8, update_cursors) do |p, row|
        p.copy_from(vals + row.to_i64 * width, width)
      end
    end

    private def scatter_views(
      col : Utf8ViewArray | BinaryViewArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      vptr = col.views_ptr
      buf_ptrs = col.data_buffers.empty? ? nil : col.data_buffers.map(&.data_ptr)
      bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
      valid = col.validity
      has_nulls = !valid.nil? && valid.null_count > 0
      row_count.times do |r|
        src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
        pos = cur_ptr[r]
        p = dst + pos
        if has_nulls && valid.not_nil!.null?(src_r)
          p[0] = 0_u8
          cur_ptr[r] = pos + 1_u64 if update_cursors
        else
          vp = vptr + src_r
          slen = vp.value.length
          p[0] = 1_u8
          slen_u32 = slen.to_u32
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(slen_u32).as(Void*), 4_u64, false)
          if slen <= StringView::INLINE_MAX_LEN
            Intrinsics.memcpy((p + 5).as(Void*), (vp.as(Pointer(UInt8)) + 4).as(Void*), slen.to_u64, false) if slen > 0
          else
            src = bptrs[vp.value.buffer_index] + vp.value.buffer_offset
            Intrinsics.memcpy((p + 5).as(Void*), src.as(Void*), slen.to_u64, false)
          end
          cur_ptr[r] = pos + (5 + slen).to_u64 if update_cursors
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    private def scatter_dictionary(
      col : DictionaryArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      keys_ptr = col.keys.values_ptr
      key_valid = col.validity
      vals = col.values

      if vals.is_a?(Utf8ViewArray) || vals.is_a?(BinaryViewArray)
        vptr = vals.views_ptr
        val_valid = vals.validity
        buf_ptrs = vals.data_buffers.empty? ? nil : vals.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if key_valid && key_valid.null?(src_r)
            p[0] = 0_u8
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            k = keys_ptr[src_r]
            if val_valid && val_valid.null?(k)
              p[0] = 0_u8
              cur_ptr[r] = pos + 1_u64 if update_cursors
            else
              vp = vptr + k
              slen = vp.value.length
              p[0] = 1_u8
              slen_u32 = slen.to_u32
              Intrinsics.memcpy((p + 1).as(Void*), pointerof(slen_u32).as(Void*), 4_u64, false)
              if slen <= StringView::INLINE_MAX_LEN
                Intrinsics.memcpy((p + 5).as(Void*), (vp.as(Pointer(UInt8)) + 4).as(Void*), slen.to_u64, false) if slen > 0
              else
                src = bptrs[vp.value.buffer_index] + vp.value.buffer_offset
                Intrinsics.memcpy((p + 5).as(Void*), src.as(Void*), slen.to_u64, false)
              end
              cur_ptr[r] = pos + (5 + slen).to_u64 if update_cursors
            end
          end
        end
      else
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          if key_valid && key_valid.null?(src_r)
            dst[pos] = 0_u8
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            written = write_single_cell(dst + pos, vals, keys_ptr[src_r])
            cur_ptr[r] = pos + written if update_cursors
          end
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    @[AlwaysInline]
    private def write_unaligned(dst : Pointer(UInt8), value : T) : Nil forall T
      v = value
      Intrinsics.memcpy(dst.as(Void*), pointerof(v).as(Void*), sizeof(T).to_u64, false)
    end

    # Recursive single-cell writer (intentionally NOT @[AlwaysInline]).
    private def write_single_cell(p : Pointer(UInt8), col : ColumnArray, row : Int32) : UInt64
      if col.is_a?(ConstantArray)
        return write_single_cell(p, col.value, 0)
      end
      if null_cell?(col, row)
        p[0] = 0_u8
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        return write_single_cell(p, col.values, col.key_at(row))
      end
      if col.is_a?(RunEndEncodedArray)
        return write_single_cell(p, col.values, col.physical_index(row))
      end

      p[0] = 1_u8
      {% begin %}
      case col
      {% for name in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64 Float16 Float32 Float64 Decimal128 Int256) %}
        when {{ name.id }}Array
          value = col.raw_value(row)
          put_value(p + 1, value)
          1_u64 + sizeof(typeof(value))
      {% end %}
      when BooleanArray
        p[1] = col.raw_value(row) ? 1_u8 : 0_u8
        2_u64
      when FixedSizeBinaryArray
        bytes = col.raw_bytes(row)
        bytes.copy_to(p + 1, bytes.size)
        1_u64 + bytes.size
      when IntervalArray
        bw = col.byte_width
        Intrinsics.memcpy((p + 1).as(Void*), (col.values.data_ptr + row.to_i64 * bw).as(Void*), bw.to_u64, false)
        1_u64 + bw.to_u64
      when Utf8ViewArray
        bytes = col.raw_bytes(row)
        write_unaligned(p + 1, bytes.size.to_u32)
        Intrinsics.memcpy((p + 5).as(Void*), bytes.to_unsafe.as(Void*), bytes.size.to_u64, false) if bytes.size > 0
        (5 + bytes.size).to_u64
      when BinaryViewArray
        bytes = col.raw_bytes(row)
        write_unaligned(p + 1, bytes.size.to_u32)
        Intrinsics.memcpy((p + 5).as(Void*), bytes.to_unsafe.as(Void*), bytes.size.to_u64, false) if bytes.size > 0
        (5 + bytes.size).to_u64
      when ListArray, ListViewArray, MapArray
        write_list_cell(p, *elements_of(col, row))
      when FixedSizeListArray
        values, from, to = elements_of(col, row)
        (write_cells(p + 1, values, from, to) - p).to_u64
      when UnionArray
        member, index = col.locate(row)
        p[1] = col.type_id(row).to_u8!
        2_u64 + write_single_cell(p + 2, member, index)
      when StructArray
        q = p + 1
        col.children.each { |c| q += write_single_cell(q, c, row) }
        (q - p).to_u64
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
      {% end %}
    ensure
      Arrow.keep_alive(col)
    end

    # Writes the `UInt32` element count after the tag at `p`, then every element cell.
    private def write_list_cell(p : Pointer(UInt8), values : ColumnArray, from : Int32, to : Int32) : UInt64
      write_unaligned(p + 1, (to - from).to_u32)
      (write_cells(p + 5, values, from, to) - p).to_u64
    end

    # Writes the cells of the rows *from*...*to* and returns the position after them.
    @[AlwaysInline]
    private def write_cells(q : Pointer(UInt8), values : ColumnArray, from : Int32, to : Int32) : Pointer(UInt8)
      # Setting up a loop pays off from the second element on.
      return q + write_single_cell(q, values, from) if to - from == 1
      write_many_cells(q, values, from, to)
    end

    private def write_many_cells(q : Pointer(UInt8), values : ColumnArray, from : Int32, to : Int32) : Pointer(UInt8)
      {% begin %}
      case values
      {% for name in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64 Float16 Float32 Float64 Decimal128 Int256) %}
        when {{ name.id }}Array
          items = values.values_ptr
          each_cell(q, nulls_of(values), from, to, 0_u8) do |p, row|
            put_value(p, items[row])
            sizeof(typeof(items.value))
          end
      {% end %}
      when BooleanArray
        bits = values.values
        each_cell(q, nulls_of(values), from, to, 0_u8) do |p, row|
          p[0] = bits.valid?(row) ? 1_u8 : 0_u8
          1
        end
      when Utf8ViewArray, BinaryViewArray
        each_cell(q, nulls_of(values), from, to, 0_u8) do |p, row|
          bytes = values.raw_bytes(row)
          write_unaligned(p, bytes.size.to_u32)
          (p + 4).copy_from(bytes.to_unsafe, bytes.size)
          4_i64 + bytes.size
        end
      else
        while from < to
          q += write_single_cell(q, values, from)
          from &+= 1
        end
        q
      end
      {% end %}
    ensure
      Arrow.keep_alive(values)
    end

    # Writes a tag for each of the rows *from*...*to* from *q* on, preceded by *marker* if
    # there is one. Yields where the value of a row goes for the bytes written there.
    @[AlwaysInline]
    private def each_cell(
      q : Pointer(UInt8),
      validity : ValidityBitmap?,
      from : Int32,
      to : Int32,
      null_tag : UInt8,
      marker : UInt8? = nil,
      & : Pointer(UInt8), Int32 -> Int
    ) : Pointer(UInt8)
      while from < to
        if marker
          q[0] = marker
          q += 1
        end
        if validity && validity.null?(from)
          q[0] = null_tag
          q += 1
        else
          q[0] = 1_u8
          size = yield q + 1, from
          q += 1 + size
        end
        from &+= 1
      end
      q
    end

    # ------------------------------------------------------------------
    # 2-Pass Column-Major Sortable Encoding (Measure + Scatter)
    # ------------------------------------------------------------------
    private def measure_sortable_column(
      col : ColumnArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : {UInt64, Bool}
      case col
      when ConstantArray
        return {measure_sortable_single_cell(col.value, 0), true}
      when NullColumnArray
        return {1_u64, false}
      when DictionaryArray
        measure_sortable_dictionary_column(col, row_count, sel_ptr, row_lens)
        return {0_u64, true}
      when Int8Array, UInt8Array, BooleanArray
        return {measure_fixed_width(col.validity, 1_u64, row_count, sel_ptr, row_lens), false}
      when Int16Array, UInt16Array, Float16Array
        return {measure_fixed_width(col.validity, 2_u64, row_count, sel_ptr, row_lens), false}
      when Int32Array, UInt32Array, Float32Array
        return {measure_fixed_width(col.validity, 4_u64, row_count, sel_ptr, row_lens), false}
      when Int64Array, UInt64Array, Float64Array
        return {measure_fixed_width(col.validity, 8_u64, row_count, sel_ptr, row_lens), false}
      when Decimal128Array
        return {measure_fixed_width(col.validity, 16_u64, row_count, sel_ptr, row_lens), false}
      when Int256Array
        return {measure_fixed_width(col.validity, 32_u64, row_count, sel_ptr, row_lens), false}
      when IntervalArray, FixedSizeBinaryArray
        return {measure_fixed_width(col.validity, col.byte_width.to_u64, row_count, sel_ptr, row_lens), false}
      when Utf8ViewArray
        has_z = measure_sortable_views_column(col, row_count, sel_ptr, row_lens)
        return {0_u64, has_z}
      when BinaryViewArray
        has_z = measure_sortable_views_column(col, row_count, sel_ptr, row_lens)
        return {0_u64, has_z}
      when ListArray, ListViewArray, FixedSizeListArray, StructArray, MapArray, UnionArray
        row_count.times { |r| row_lens[r] += measure_sortable_single_cell(col, sel_ptr.null? ? r : sel_ptr[r].to_i32) }
        return {0_u64, true}
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
    end

    # SWAR 8-byte zero-byte counter (zero C call overhead on short/medium strings).
    @[AlwaysInline]
    private def count_zero_bytes(ptr : Pointer(UInt8), len : Int32) : Int32
      return 0 if len <= 0
      count = 0
      i = 0
      limit = len - 7
      while i < limit
        w = 0_u64
        Intrinsics.memcpy(pointerof(w).as(Void*), (ptr + i).as(Void*), 8_u64, false)
        z = (w &- 0x0101_0101_0101_0101_u64) & ~w & 0x8080_8080_8080_8080_u64
        if z != 0_u64
          8.times { |k| count += 1 if ptr[i + k] == 0_u8 }
        end
        i += 8
      end
      while i < len
        count += 1 if ptr[i] == 0_u8
        i += 1
      end
      count
    end

    private def measure_sortable_views_column(
      col : Utf8ViewArray | BinaryViewArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : Bool
      vptr = col.views_ptr
      buf_ptrs = col.data_buffers.empty? ? nil : col.data_buffers.map(&.data_ptr)
      bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
      valid = col.validity
      has_nulls = !valid.nil? && valid.null_count > 0
      total_zeros = 0_i64

      if !has_nulls && sel_ptr.null?
        row_count.times do |r|
          vp = vptr + r
          slen = vp.value.length
          src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
          zeros = count_zero_bytes(src, slen)
          total_zeros += zeros
          row_lens[r] += 3_u64 + slen + zeros
        end
      elsif has_nulls && sel_ptr.null?
        vbm = valid.not_nil!
        v_ptr = vbm.buffer.data_ptr
        v_off = vbm.bit_offset.to_i64
        row_count.times do |r|
          bidx = v_off + r.to_i64
          if ((v_ptr[bidx >> 3] >> (bidx & 7_i64)) & 1_u8) == 0_u8
            row_lens[r] += 1_u64
          else
            vp = vptr + r
            slen = vp.value.length
            src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
            zeros = count_zero_bytes(src, slen)
            total_zeros += zeros
            row_lens[r] += 3_u64 + slen + zeros
          end
        end
      else
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          if has_nulls && valid.not_nil!.null?(src_r)
            row_lens[r] += 1_u64
          else
            vp = vptr + src_r
            slen = vp.value.length
            src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
            zeros = count_zero_bytes(src, slen)
            total_zeros += zeros
            row_lens[r] += 3_u64 + slen + zeros
          end
        end
      end
      total_zeros > 0
    ensure
      Arrow.keep_alive(col)
    end

    private def measure_sortable_dictionary_column(
      col : DictionaryArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      row_lens : Pointer(UInt64),
    ) : Nil
      keys_ptr = col.keys.values_ptr
      key_valid = col.validity
      vals = col.values
      dict_len = vals.length

      if vals.is_a?(Utf8ViewArray) || vals.is_a?(BinaryViewArray)
        vptr = vals.views_ptr
        val_valid = vals.validity
        buf_ptrs = vals.data_buffers.empty? ? nil : vals.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          if key_valid && key_valid.null?(src_r)
            row_lens[r] += 1_u64
          else
            k = keys_ptr[src_r]
            if k < 0 || k >= dict_len
              raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{dict_len}")
            end
            if val_valid && val_valid.null?(k)
              row_lens[r] += 1_u64
            else
              vp = vptr + k
              slen = vp.value.length
              src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
              zeros = count_zero_bytes(src, slen)
              row_lens[r] += 3_u64 + slen + zeros
            end
          end
        end
      else
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          if key_valid && key_valid.null?(src_r)
            row_lens[r] += 1_u64
          else
            k = keys_ptr[src_r]
            if k < 0 || k >= dict_len
              raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{dict_len}")
            end
            row_lens[r] += measure_sortable_single_cell(vals, k)
          end
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    private def measure_sortable_single_cell(col : ColumnArray, row : Int32) : UInt64
      if col.is_a?(ConstantArray)
        return measure_sortable_single_cell(col.value, 0)
      end
      if null_cell?(col, row)
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        k = col.key_at(row)
        if k < 0 || k >= col.values.length
          raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{col.values.length}")
        end
        return measure_sortable_single_cell(col.values, k)
      end
      if col.is_a?(RunEndEncodedArray)
        return measure_sortable_single_cell(col.values, col.physical_index(row))
      end
      case col
      when Int8Array, UInt8Array, BooleanArray   then 2_u64
      when Int16Array, UInt16Array, Float16Array then 3_u64
      when Int32Array, UInt32Array, Float32Array then 5_u64
      when Int64Array, UInt64Array, Float64Array then 9_u64
      when Decimal128Array                       then 17_u64
      when Int256Array                           then 33_u64
      when IntervalArray                         then 1_u64 + col.byte_width.to_u64
      when FixedSizeBinaryArray                  then 1_u64 + col.byte_width.to_u64
      when Utf8ViewArray
        b = col.raw_bytes(row)
        3_u64 + b.size + count_zero_bytes(b.to_unsafe, b.size)
      when BinaryViewArray
        b = col.raw_bytes(row)
        3_u64 + b.size + count_zero_bytes(b.to_unsafe, b.size)
      when ListArray, ListViewArray, MapArray
        values, from, to = elements_of(col, row)
        2_u64 + (to - from) + measure_sortable_cells(values, from, to)
      when FixedSizeListArray
        values, from, to = elements_of(col, row)
        1_u64 + measure_sortable_cells(values, from, to)
      when UnionArray
        member, index = col.locate(row)
        2_u64 + measure_sortable_single_cell(member, index)
      when StructArray
        total = 1_u64
        col.children.each { |c| total += measure_sortable_single_cell(c, row) }
        total
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
    ensure
      Arrow.keep_alive(col)
    end

    # The bytes that the cells of the rows *from*...*to* take together.
    @[AlwaysInline]
    private def measure_sortable_cells(values : ColumnArray, from : Int32, to : Int32) : UInt64
      return measure_sortable_single_cell(values, from) if to - from == 1
      measure_sortable_many_cells(values, from, to)
    end

    private def measure_sortable_many_cells(values : ColumnArray, from : Int32, to : Int32) : UInt64
      if width = value_width(values)
        return fixed_cells(values, from, to, width)
      end
      total = 0_u64
      case values
      when Utf8ViewArray, BinaryViewArray
        validity = nulls_of(values)
        while from < to
          if validity && validity.null?(from)
            total += 1
          else
            bytes = values.raw_bytes(from)
            total += 3_u64 + bytes.size + count_zero_bytes(bytes.to_unsafe, bytes.size)
          end
          from &+= 1
        end
      else
        while from < to
          total += measure_sortable_single_cell(values, from)
          from &+= 1
        end
      end
      total
    ensure
      Arrow.keep_alive(values)
    end

    private def scatter_sortable_column(
      col : ColumnArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      descending : Bool,
      nulls_first : Bool,
      update_cursors : Bool,
      has_zeros : Bool = true,
    ) : Nil
      null_tag = nulls_first ? 0x00_u8 : 0xFF_u8
      inv = descending ? 0xFF_u8 : 0x00_u8

      {% begin %}
      case col
      when ConstantArray
        return if row_count == 0
        p0 = dst + cur_ptr[0]
        written = write_sortable_single_cell(p0, col.value, 0, descending, nulls_first)
        cur_ptr[0] = cur_ptr[0] + written if update_cursors
        i = 1
        while i < row_count
          pos = cur_ptr[i]
          Intrinsics.memcpy((dst + pos).as(Void*), p0.as(Void*), written, false)
          cur_ptr[i] = pos + written if update_cursors
          i += 1
        end
      when NullColumnArray
        row_count.times do |r|
          pos = cur_ptr[r]
          dst[pos] = null_tag
          cur_ptr[r] = pos + 1_u64 if update_cursors
        end
      when DictionaryArray
        scatter_sortable_dictionary(col, row_count, sel_ptr, dst, cur_ptr, descending, nulls_first, update_cursors)
      {% for name in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64 Float16 Float32 Float64 Decimal128 Int256) %}
        when {{ name.id }}Array
          items = col.values_ptr
          scatter_fixed(col.validity, sizeof(typeof(items.value)), row_count, sel_ptr, dst, cur_ptr, null_tag, update_cursors) do |p, row|
            put_ordered(p, items[row], inv)
          end
      {% end %}
      when BooleanArray
        vals = col.values
        scatter_fixed(col.validity, 1, row_count, sel_ptr, dst, cur_ptr, null_tag, update_cursors) do |p, row|
          p[0] = (vals.valid?(row) ? 0x01_u8 : 0x00_u8) ^ inv
        end
      when FixedSizeBinaryArray
        width = col.byte_width
        vals = col.values_ptr
        scatter_fixed(col.validity, width, row_count, sel_ptr, dst, cur_ptr, null_tag, update_cursors) do |p, row|
          copy_inverted(p, vals + row.to_i64 * width, width, inv)
        end
      when IntervalArray
        scatter_sortable_interval(col, row_count, sel_ptr, dst, cur_ptr, null_tag, inv, update_cursors)
      when Utf8ViewArray
        scatter_sortable_views(col, row_count, sel_ptr, dst, cur_ptr, null_tag, inv, update_cursors, has_zeros)
      when BinaryViewArray
        scatter_sortable_views(col, row_count, sel_ptr, dst, cur_ptr, null_tag, inv, update_cursors, has_zeros)
      when ListArray, ListViewArray, FixedSizeListArray, StructArray, MapArray, UnionArray
        row_count.times do |r|
          pos = cur_ptr[r]
          written = write_sortable_single_cell(dst + pos, col, sel_ptr.null? ? r : sel_ptr[r].to_i32, descending, nulls_first)
          cur_ptr[r] = pos + written if update_cursors
        end
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
      {% end %}
    ensure
      Arrow.keep_alive(col)
    end

    private def scatter_sortable_interval(
      col : IntervalArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      null_tag : UInt8,
      inv : UInt8,
      update_cursors : Bool,
    ) : Nil
      valid = col.validity
      has_nulls = !valid.nil? && valid.null_count > 0
      case col.unit
      when .year_month?
        ym_ptr = col.year_month_ptr
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            write_be_u32_ptr(p + 1, ym_ptr[src_r].to_u32! ^ 0x8000_0000_u32, inv)
            cur_ptr[r] = pos + 5_u64 if update_cursors
          end
        end
      when .day_time?
        dt_ptr = col.day_time_ptr
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            dt = dt_ptr[src_r]
            write_be_u32_ptr(p + 1, dt.days.to_u32! ^ 0x8000_0000_u32, inv)
            write_be_u32_ptr(p + 5, dt.milliseconds.to_u32! ^ 0x8000_0000_u32, inv)
            cur_ptr[r] = pos + 9_u64 if update_cursors
          end
        end
      when .month_day_nano?
        mdn_ptr = col.month_day_nano_ptr
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            mdn = mdn_ptr[src_r]
            write_be_u32_ptr(p + 1, mdn.months.to_u32! ^ 0x8000_0000_u32, inv)
            write_be_u32_ptr(p + 5, mdn.days.to_u32! ^ 0x8000_0000_u32, inv)
            write_be_u64_ptr(p + 9, mdn.nanoseconds.to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
            cur_ptr[r] = pos + 17_u64 if update_cursors
          end
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    private def scatter_sortable_views(
      col : Utf8ViewArray | BinaryViewArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      null_tag : UInt8,
      inv : UInt8,
      update_cursors : Bool,
      has_zeros : Bool = true,
    ) : Nil
      vptr = col.views_ptr
      buf_ptrs = col.data_buffers.empty? ? nil : col.data_buffers.map(&.data_ptr)
      bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
      valid = col.validity
      has_nulls = !valid.nil? && valid.null_count > 0

      if !has_zeros && !has_nulls && sel_ptr.null? && inv == 0x00_u8
        # Ultra-fast path: no zero bytes in entire column, dense non-null ascending
        row_count.times do |r|
          pos = cur_ptr[r]
          p = dst + pos
          p[0] = 0x01_u8
          vp = vptr + r
          slen = vp.value.length
          src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
          Intrinsics.memcpy((p + 1).as(Void*), src.as(Void*), slen.to_u64, false) if slen > 0
          p[1 + slen] = 0x00_u8
          p[2 + slen] = 0x00_u8
          cur_ptr[r] = pos + (3 + slen).to_u64 if update_cursors
        end
        return
      elsif !has_zeros && has_nulls && sel_ptr.null? && inv == 0x00_u8
        vbm = valid.not_nil!
        v_ptr = vbm.buffer.data_ptr
        v_off = vbm.bit_offset.to_i64
        row_count.times do |r|
          pos = cur_ptr[r]
          p = dst + pos
          bidx = v_off + r.to_i64
          if ((v_ptr[bidx >> 3] >> (bidx & 7_i64)) & 1_u8) == 0_u8
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            vp = vptr + r
            slen = vp.value.length
            src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
            Intrinsics.memcpy((p + 1).as(Void*), src.as(Void*), slen.to_u64, false) if slen > 0
            p[1 + slen] = 0x00_u8
            p[2 + slen] = 0x00_u8
            cur_ptr[r] = pos + (3 + slen).to_u64 if update_cursors
          end
        end
        return
      end

      row_count.times do |r|
        src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
        pos = cur_ptr[r]
        p = dst + pos
        if has_nulls && valid.not_nil!.null?(src_r)
          p[0] = null_tag
          cur_ptr[r] = pos + 1_u64 if update_cursors
        else
          p[0] = 0x01_u8
          vp = vptr + src_r
          slen = vp.value.length
          src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
          written = if !has_zeros
                      write_sortable_bytes_nozero(p + 1, src, slen, inv)
                    else
                      write_sortable_bytes_direct(p + 1, src, slen, inv)
                    end
          cur_ptr[r] = pos + 1_u64 + written.to_u64 if update_cursors
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    private def scatter_sortable_dictionary(
      col : DictionaryArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      descending : Bool,
      nulls_first : Bool,
      update_cursors : Bool,
    ) : Nil
      null_tag = nulls_first ? 0x00_u8 : 0xFF_u8
      inv = descending ? 0xFF_u8 : 0x00_u8
      keys_ptr = col.keys.values_ptr
      key_valid = col.validity
      vals = col.values

      if vals.is_a?(Utf8ViewArray) || vals.is_a?(BinaryViewArray)
        vptr = vals.views_ptr
        val_valid = vals.validity
        buf_ptrs = vals.data_buffers.empty? ? nil : vals.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs ? buf_ptrs.to_unsafe : Pointer(Pointer(UInt8)).null
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if key_valid && key_valid.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            k = keys_ptr[src_r]
            if val_valid && val_valid.null?(k)
              p[0] = null_tag
              cur_ptr[r] = pos + 1_u64 if update_cursors
            else
              p[0] = 0x01_u8
              vp = vptr + k
              slen = vp.value.length
              src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
              written = write_sortable_bytes_direct(p + 1, src, slen, inv)
              cur_ptr[r] = pos + 1_u64 + written.to_u64 if update_cursors
            end
          end
        end
      else
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          if key_valid && key_valid.null?(src_r)
            dst[pos] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            written = write_sortable_single_cell(dst + pos, vals, keys_ptr[src_r], descending, nulls_first)
            cur_ptr[r] = pos + written if update_cursors
          end
        end
      end
    ensure
      Arrow.keep_alive(col)
    end

    # Recursive single-cell sortable writer (intentionally NOT @[AlwaysInline]).
    private def write_sortable_single_cell(
      p : Pointer(UInt8),
      col : ColumnArray,
      row : Int32,
      descending : Bool,
      nulls_first : Bool,
    ) : UInt64
      if col.is_a?(ConstantArray)
        return write_sortable_single_cell(p, col.value, 0, descending, nulls_first)
      end
      if null_cell?(col, row)
        p[0] = nulls_first ? 0x00_u8 : 0xFF_u8
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        return write_sortable_single_cell(p, col.values, col.key_at(row), descending, nulls_first)
      end
      if col.is_a?(RunEndEncodedArray)
        return write_sortable_single_cell(p, col.values, col.physical_index(row), descending, nulls_first)
      end

      p[0] = 0x01_u8
      inv = descending ? 0xFF_u8 : 0x00_u8

      {% begin %}
      case col
      {% for name in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64 Float16 Float32 Float64 Decimal128 Int256) %}
        when {{ name.id }}Array
          value = col.raw_value(row)
          put_ordered(p + 1, value, inv)
          1_u64 + sizeof(typeof(value))
      {% end %}
      when BooleanArray
        p[1] = (col.raw_value(row) ? 0x01_u8 : 0x00_u8) ^ inv
        2_u64
      when FixedSizeBinaryArray
        bytes = col.raw_bytes(row)
        copy_inverted(p + 1, bytes.to_unsafe, bytes.size, inv)
        1_u64 + bytes.size
      when IntervalArray
        case col.unit
        when .year_month?
          write_be_u32_ptr(p + 1, col.raw_year_month(row).to_u32! ^ 0x8000_0000_u32, inv)
          5_u64
        when .day_time?
          dt = col.raw_day_time(row)
          write_be_u32_ptr(p + 1, dt.days.to_u32! ^ 0x8000_0000_u32, inv)
          write_be_u32_ptr(p + 5, dt.milliseconds.to_u32! ^ 0x8000_0000_u32, inv)
          9_u64
        when .month_day_nano?
          mdn = col.raw_month_day_nano(row)
          write_be_u32_ptr(p + 1, mdn.months.to_u32! ^ 0x8000_0000_u32, inv)
          write_be_u32_ptr(p + 5, mdn.days.to_u32! ^ 0x8000_0000_u32, inv)
          write_be_u64_ptr(p + 9, mdn.nanoseconds.to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
          17_u64
        else
          raise UnsupportedError.new("Unsupported IntervalUnit #{col.unit}")
        end
      when Utf8ViewArray
        bytes = col.raw_bytes(row)
        1_u64 + write_sortable_bytes_direct(p + 1, bytes.to_unsafe, bytes.size, inv).to_u64
      when BinaryViewArray
        bytes = col.raw_bytes(row)
        1_u64 + write_sortable_bytes_direct(p + 1, bytes.to_unsafe, bytes.size, inv).to_u64
      when ListArray, ListViewArray, MapArray
        write_sortable_list_cell(p, *elements_of(col, row), descending, nulls_first)
      when FixedSizeListArray
        values, from, to = elements_of(col, row)
        (write_sortable_cells(p + 1, values, from, to, descending, nulls_first) - p).to_u64
      when UnionArray
        member, index = col.locate(row)
        p[1] = col.type_id(row).to_u8! ^ inv
        2_u64 + write_sortable_single_cell(p + 2, member, index, descending, nulls_first)
      when StructArray
        q = p + 1
        col.children.each { |c| q += write_sortable_single_cell(q, c, row, descending, nulls_first) }
        (q - p).to_u64
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
      {% end %}
    ensure
      Arrow.keep_alive(col)
    end

    # Writes each element behind a `0x01` marker and ends with `0x00`, so a list
    # sorts after its own prefixes (markers are inverted when `descending`).
    private def write_sortable_list_cell(
      p : Pointer(UInt8),
      values : ColumnArray,
      from : Int32,
      to : Int32,
      descending : Bool,
      nulls_first : Bool,
    ) : UInt64
      inv = descending ? 0xFF_u8 : 0x00_u8
      q = write_sortable_cells(p + 1, values, from, to, descending, nulls_first, 0x01_u8 ^ inv)
      q[0] = inv
      (q + 1 - p).to_u64
    end

    # Writes the cells of the rows *from*...*to*, each after *marker* if there is one, and
    # returns the position after them.
    @[AlwaysInline]
    private def write_sortable_cells(
      q : Pointer(UInt8),
      values : ColumnArray,
      from : Int32,
      to : Int32,
      descending : Bool,
      nulls_first : Bool,
      marker : UInt8? = nil,
    ) : Pointer(UInt8)
      if to - from == 1
        if marker
          q[0] = marker
          q += 1
        end
        return q + write_sortable_single_cell(q, values, from, descending, nulls_first)
      end
      write_many_sortable_cells(q, values, from, to, descending, nulls_first, marker)
    end

    private def write_many_sortable_cells(
      q : Pointer(UInt8),
      values : ColumnArray,
      from : Int32,
      to : Int32,
      descending : Bool,
      nulls_first : Bool,
      marker : UInt8?,
    ) : Pointer(UInt8)
      inv = descending ? 0xFF_u8 : 0x00_u8
      null_tag = nulls_first ? 0x00_u8 : 0xFF_u8
      {% begin %}
      case values
      {% for name in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64 Float16 Float32 Float64 Decimal128 Int256) %}
        when {{ name.id }}Array
          items = values.values_ptr
          each_cell(q, nulls_of(values), from, to, null_tag, marker) do |p, row|
            put_ordered(p, items[row], inv)
            sizeof(typeof(items.value))
          end
      {% end %}
      when BooleanArray
        bits = values.values
        each_cell(q, nulls_of(values), from, to, null_tag, marker) do |p, row|
          p[0] = (bits.valid?(row) ? 1_u8 : 0_u8) ^ inv
          1
        end
      when Utf8ViewArray, BinaryViewArray
        each_cell(q, nulls_of(values), from, to, null_tag, marker) do |p, row|
          bytes = values.raw_bytes(row)
          write_sortable_bytes_direct(p, bytes.to_unsafe, bytes.size, inv)
        end
      else
        while from < to
          if marker
            q[0] = marker
            q += 1
          end
          q += write_sortable_single_cell(q, values, from, descending, nulls_first)
          from &+= 1
        end
        q
      end
      {% end %}
    ensure
      Arrow.keep_alive(values)
    end

    # Writes `value` as bytes that order like it, inverted by `inv`.
    @[AlwaysInline]
    private def put_ordered(p : Pointer(UInt8), value : T, inv : UInt8) : Nil forall T
      {% if T == Int8 %}
        p[0] = (value.to_u8! ^ 0x80_u8) ^ inv
      {% elsif T == UInt8 %}
        p[0] = value ^ inv
      {% elsif T == Int16 %}
        write_be_u16_ptr(p, value.to_u16! ^ 0x8000_u16, inv)
      {% elsif T == UInt16 %}
        write_be_u16_ptr(p, value, inv)
      {% elsif T == Int32 %}
        write_be_u32_ptr(p, value.to_u32! ^ 0x8000_0000_u32, inv)
      {% elsif T == UInt32 %}
        write_be_u32_ptr(p, value, inv)
      {% elsif T == Int64 %}
        write_be_u64_ptr(p, value.to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
      {% elsif T == UInt64 %}
        write_be_u64_ptr(p, value, inv)
      {% elsif T == Float16 %}
        write_be_u16_ptr(p, ordered_f16_bits(value), inv)
      {% elsif T == Float32 %}
        bits = canonical_f32_bits(value)
        write_be_u32_ptr(p, bits ^ ((bits.to_i32! >> 31).to_u32! | 0x8000_0000_u32), inv)
      {% elsif T == Float64 %}
        bits = canonical_f64_bits(value)
        write_be_u64_ptr(p, bits ^ ((bits.to_i64! >> 63).to_u64! | 0x8000_0000_0000_0000_u64), inv)
      {% elsif T == Int128 %}
        bits = value.to_u128!
        write_be_u64_ptr(p, (bits >> 64).to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
        write_be_u64_ptr(p + 8, bits.to_u64!, inv)
      {% elsif T == Int256 %}
        write_sortable_int256(p, value, inv)
      {% else %}
        {% raise "RowEncoder cannot order #{T}" %}
      {% end %}
    end

    # Bits of `v` that order like its value as an unsigned integer, NaN last.
    @[AlwaysInline]
    private def ordered_f16_bits(v : Float16) : UInt16
      bits = canonical_f16_bits(v)
      (bits & 0x8000_u16) != 0_u16 ? ~bits : (bits ^ 0x8000_u16)
    end

    @[AlwaysInline]
    private def write_sortable_int256(p : Pointer(UInt8), v : Int256, inv : UInt8) : Nil
      write_be_u64_ptr(p, (v.hi >> 64).to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
      write_be_u64_ptr(p + 8, v.hi.to_u64!, inv)
      write_be_u64_ptr(p + 16, (v.lo >> 64).to_u64!, inv)
      write_be_u64_ptr(p + 24, v.lo.to_u64!, inv)
    end

    @[AlwaysInline]
    private def copy_inverted(dst : Pointer(UInt8), src : Pointer(UInt8), len : Int32, inv : UInt8) : Nil
      if inv == 0x00_u8
        dst.copy_from(src, len)
      else
        len.times { |i| dst[i] = ~src[i] }
      end
    end

    @[AlwaysInline]
    private def write_be_u16_ptr(p : Pointer(UInt8), val : UInt16, inv : UInt8) : Nil
      inv16 = inv == 0_u8 ? 0_u16 : 0xFFFF_u16
      v = {% if flag?(:big_endian) %} val ^ inv16 {% else %} Intrinsics.bswap16(val ^ inv16) {% end %}
      Intrinsics.memcpy(p.as(Void*), pointerof(v).as(Void*), 2_u64, false)
    end

    @[AlwaysInline]
    private def write_be_u32_ptr(p : Pointer(UInt8), val : UInt32, inv : UInt8) : Nil
      inv32 = inv == 0_u8 ? 0_u32 : 0xFFFF_FFFF_u32
      v = {% if flag?(:big_endian) %} val ^ inv32 {% else %} Intrinsics.bswap32(val ^ inv32) {% end %}
      Intrinsics.memcpy(p.as(Void*), pointerof(v).as(Void*), 4_u64, false)
    end

    @[AlwaysInline]
    private def write_be_u64_fast(p : Pointer(UInt8), val : UInt64) : Nil
      v = {% if flag?(:big_endian) %} val {% else %} Intrinsics.bswap64(val) {% end %}
      Intrinsics.memcpy(p.as(Void*), pointerof(v).as(Void*), 8_u64, false)
    end

    @[AlwaysInline]
    private def write_be_u64_ptr(p : Pointer(UInt8), val : UInt64, inv : UInt8) : Nil
      inv64 = inv == 0_u8 ? 0_u64 : UInt64::MAX
      write_be_u64_fast(p, val ^ inv64)
    end

    @[AlwaysInline]
    private def write_sortable_bytes_nozero(
      dst : Pointer(UInt8),
      src : Pointer(UInt8),
      len : Int32,
      inv : UInt8,
    ) : Int32
      if inv == 0x00_u8
        Intrinsics.memcpy(dst.as(Void*), src.as(Void*), len.to_u64, false) if len > 0
        dst[len] = 0x00_u8
        dst[len + 1] = 0x00_u8
      else
        i = 0
        limit = len - 7
        while i < limit
          w = 0_u64
          Intrinsics.memcpy(pointerof(w).as(Void*), (src + i).as(Void*), 8_u64, false)
          w = ~w
          Intrinsics.memcpy((dst + i).as(Void*), pointerof(w).as(Void*), 8_u64, false)
          i += 8
        end
        while i < len
          dst[i] = src[i] ^ 0xFF_u8
          i += 1
        end
        dst[len] = 0xFF_u8
        dst[len + 1] = 0xFF_u8
      end
      len + 2
    end

    # Prefix-free, order-preserving variable-length byte encoding directly into a
    # pre-sized destination pointer: escapes 0x00 -> [0x00, 0xFF] and terminates
    # with [0x00, 0x00] (all XORed with `inv`). Returns exact bytes written.
    @[AlwaysInline]
    private def write_sortable_bytes_direct(
      dst : Pointer(UInt8),
      src : Pointer(UInt8),
      len : Int32,
      inv : UInt8,
    ) : Int32
      if inv == 0x00_u8
        if len > 0 && LibC.memchr(src.as(Void*), 0, LibC::SizeT.new(len)).null?
          Intrinsics.memcpy(dst.as(Void*), src.as(Void*), len.to_u64, false)
          dst[len] = 0x00_u8
          dst[len + 1] = 0x00_u8
          return len + 2
        end
        out_pos = 0
        len.times do |i|
          b = src[i]
          if b == 0x00_u8
            dst[out_pos] = 0x00_u8
            dst[out_pos + 1] = 0xFF_u8
            out_pos += 2
          else
            dst[out_pos] = b
            out_pos += 1
          end
        end
        dst[out_pos] = 0x00_u8
        dst[out_pos + 1] = 0x00_u8
        out_pos + 2
      else
        out_pos = 0
        len.times do |i|
          b = src[i]
          if b == 0x00_u8
            dst[out_pos] = 0xFF_u8
            dst[out_pos + 1] = 0x00_u8
            out_pos += 2
          else
            dst[out_pos] = b ^ 0xFF_u8
            out_pos += 1
          end
        end
        dst[out_pos] = 0xFF_u8
        dst[out_pos + 1] = 0xFF_u8
        out_pos + 2
      end
    end
  end
end
