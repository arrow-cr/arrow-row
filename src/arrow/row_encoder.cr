require "arrow-array"

module Arrow
  # Encodes multi-column keys into compact, canonical, off-GC byte slices for
  # O(n) hashing and equality comparisons in `HashAggregateExec`, `HashJoinExec`,
  # and `SymmetricHashJoinExec`.
  #
  # Canonicalization rules:
  # - Every column writes a 1-byte null tag (`0x00` = null, `0x01` = non-null).
  # - Floats canonicalize `-0.0 -> +0.0` and collapse all NaNs to one quiet NaN
  #   bit pattern so key equality matches SQL/Polars semantics.
  # - Strings (`Utf8ViewArray`) write a 4-byte `UInt32` length prefix + raw bytes.
  # - Encoded keys can be decoded directly back into `ColumnArray`s via `#decode`.
  struct EncodedRows
    getter data : AlignedBuffer
    getter offsets : AlignedBuffer # UInt64[row_count + 1]
    getter row_count : Int32

    def initialize(@data : AlignedBuffer, @offsets : AlignedBuffer, @row_count : Int32)
    end

    @[AlwaysInline]
    def offsets_ptr : Pointer(UInt64)
      @offsets.as_ptr(UInt64)
    end

    @[AlwaysInline]
    def row_ptr(row : Int32) : Pointer(UInt8)
      @data.data_ptr + offsets_ptr[row]
    end

    @[AlwaysInline]
    def row_len(row : Int32) : Int32
      (offsets_ptr[row + 1] - offsets_ptr[row]).to_i32
    end

    @[AlwaysInline]
    def row_bytes(row : Int32) : Bytes
      Bytes.new(row_ptr(row), row_len(row))
    end

    def release : Nil
      @data.release
      @offsets.release
    end
  end

  module RowEncoder
    extend self

    CANONICAL_F32_NAN_BITS =           0x7FC0_0000_u32
    CANONICAL_F64_NAN_BITS = 0x7FF8_0000_0000_0000_u64

    @[AlwaysInline]
    def canonical_f32_bits(v : Float32) : UInt32
      return CANONICAL_F32_NAN_BITS if v.nan?
      v = 0.0_f32 if v == 0.0_f32
      v.unsafe_as(UInt32)
    end

    @[AlwaysInline]
    def canonical_f64_bits(v : Float64) : UInt64
      return CANONICAL_F64_NAN_BITS if v.nan?
      v = 0.0_f64 if v == 0.0_f64
      v.unsafe_as(UInt64)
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
      total = 5 + slen
      if slen < 8
        tmp = uninitialized StaticArray(UInt8, 16)
        tp = tmp.to_unsafe
        tp[0] = 1_u8
        (tp + 1).as(Pointer(UInt32)).value = slen.to_u32
        AlignedLibC.memcpy((tp + 5).as(Void*), str_ptr.as(Void*), slen.to_u64) if slen > 0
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

    # Encodes `columns` (all of equal length `row_count`) into an `EncodedRows` arena.
    def encode(
      columns : Array(ColumnArray),
      row_count : Int32,
      pool : MemoryPool = MemoryPool.default,
    ) : EncodedRows
      offsets_buf = AlignedBuffer.allocate((row_count.to_i64 + 1) * sizeof(UInt64), pool: pool, zero: false)
      off_ptr = offsets_buf.as_ptr(UInt64)

      # Fast paths: single-pass exact-sized encoding for common 1- and 2-column non-null keys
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

      est_per_row = columns.sum(0_i64) { |c| estimated_col_width(c.data_type).to_i64 }
      builder = begin
        BufferBuilder.new(Math.max(64_i64, row_count.to_i64 * est_per_row), pool: pool)
      rescue ex
        offsets_buf.release
        raise ex
      end

      begin
        row_count.times do |row|
          off_ptr[row] = builder.byte_length.to_u64
          columns.each do |col|
            encode_cell(builder, col, row)
          end
        end
        off_ptr[row_count] = builder.byte_length.to_u64
        EncodedRows.new(builder.finish, offsets_buf, row_count)
      rescue ex
        builder.release
        offsets_buf.release
        raise ex
      end
    end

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
        AlignedBuffer.allocate(Math.max(1_i64, total_bytes), pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        buf_ptrs = c0.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs.to_unsafe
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
        AlignedBuffer.allocate(Math.max(1_i64, total_bytes), pool: pool, zero: false)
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
    end

    private def encode_prim64_utf8_fast(
      c0 : PrimitiveArray(T),
      c1 : Utf8ViewArray,
      row_count : Int32,
      offsets_buf : AlignedBuffer,
      off_ptr : Pointer(UInt64),
      pool : MemoryPool,
    ) : EncodedRows forall T
      # Exact total byte size: per row = (1 + 8) + (1 + 4 + str_len) = 14 + str_len
      vptr = c1.views_ptr
      total_bytes = 0_i64
      row_count.times { |r| total_bytes += 14_i64 + vptr[r].length }
      data_buf = begin
        AlignedBuffer.allocate(Math.max(1_i64, total_bytes), pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        pptr = c0.values_ptr
        buf_ptrs = c1.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs.to_unsafe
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
    end

    private def encode_utf8_prim64_fast(
      c0 : Utf8ViewArray,
      c1 : PrimitiveArray(T),
      row_count : Int32,
      offsets_buf : AlignedBuffer,
      off_ptr : Pointer(UInt64),
      pool : MemoryPool,
    ) : EncodedRows forall T
      # Exact total byte size: per row = (1 + 4 + str_len) + (1 + 8) = 14 + str_len
      vptr = c0.views_ptr
      total_bytes = 0_i64
      row_count.times { |r| total_bytes += 14_i64 + vptr[r].length }
      data_buf = begin
        AlignedBuffer.allocate(Math.max(1_i64, total_bytes), pool: pool, zero: false)
      rescue ex
        offsets_buf.release
        raise ex
      end
      begin
        dst = data_buf.data_ptr
        pptr = c1.values_ptr
        buf_ptrs = c0.data_buffers.map(&.data_ptr)
        bptrs = buf_ptrs.to_unsafe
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
    end

    # Decodes `row_count` canonical rows back into typed `ColumnArray`s (64-bit offsets).
    def decode(
      data_ptr : Pointer(UInt8),
      offsets_ptr : Pointer(UInt64),
      row_count : Int32,
      data_types : Array(DataType),
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      # Track current byte cursor for each row so we decode column-by-column cleanly.
      cursors = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
      cur_ptr = cursors.as_ptr(UInt64)
      row_count.times { |r| cur_ptr[r] = offsets_ptr[r] }
      decode_with_cursors(data_ptr, cursors, row_count, data_types, pool)
    end

    # Backward-compatible overload for callers passing 32-bit offsets.
    def decode(
      data_ptr : Pointer(UInt8),
      offsets_ptr : Pointer(UInt32),
      row_count : Int32,
      data_types : Array(DataType),
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      cursors = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
      cur_ptr = cursors.as_ptr(UInt64)
      row_count.times { |r| cur_ptr[r] = offsets_ptr[r].to_u64 }
      decode_with_cursors(data_ptr, cursors, row_count, data_types, pool)
    end

    private def decode_with_cursors(
      data_ptr : Pointer(UInt8),
      cursors : AlignedBuffer,
      row_count : Int32,
      data_types : Array(DataType),
      pool : MemoryPool,
    ) : Array(ColumnArray)
      cur_ptr = cursors.as_ptr(UInt64)
      out_cols = Array(ColumnArray).new(data_types.size)
      begin
        data_types.each do |dt|
          out_cols << decode_column(data_ptr, cur_ptr, row_count, dt, pool)
        end
        out_cols
      rescue ex
        out_cols.each(&.release)
        raise ex
      ensure
        cursors.release
      end
    end

    # Order-preserving big-endian sign-flipped key encoding for memcmp sorting.
    # Supports `Int8..Int64`, `UInt8..UInt64`, `Float32`, `Float64`, `Boolean`,
    # `Utf8View`, `BinaryView`, `Decimal128`, `Interval`, `ConstantArray`,
    # `NullColumnArray`, and `DictionaryArray`.
    def encode_sortable(
      columns : Array(ColumnArray),
      row_count : Int32,
      descending : Array(Bool)? = nil,
      nulls_first : Array(Bool)? = nil,
      pool : MemoryPool = MemoryPool.default,
    ) : EncodedRows
      if desc = descending
        unless desc.size == columns.size
          raise ArgumentError.new("descending size (#{desc.size}) != columns size (#{columns.size})")
        end
      end
      if nf = nulls_first
        unless nf.size == columns.size
          raise ArgumentError.new("nulls_first size (#{nf.size}) != columns size (#{columns.size})")
        end
      end

      offsets_buf = AlignedBuffer.allocate((row_count.to_i64 + 1) * sizeof(UInt64), pool: pool, zero: false)
      off_ptr = offsets_buf.as_ptr(UInt64)
      est_per_row = columns.sum(0_i64) { |c| estimated_col_width(c.data_type).to_i64 + 2_i64 }
      builder = begin
        BufferBuilder.new(Math.max(64_i64, row_count.to_i64 * est_per_row), pool: pool)
      rescue ex
        offsets_buf.release
        raise ex
      end

      begin
        row_count.times do |row|
          off_ptr[row] = builder.byte_length.to_u64
          columns.each_with_index do |col, ci|
            is_desc = descending ? descending[ci] : false
            is_nf = nulls_first ? nulls_first[ci] : false
            encode_sortable_cell(builder, col, row, is_desc, is_nf)
          end
        end
        off_ptr[row_count] = builder.byte_length.to_u64
        EncodedRows.new(builder.finish, offsets_buf, row_count)
      rescue ex
        builder.release
        offsets_buf.release
        raise ex
      end
    end

    # Compares two sortable encoded byte slices using `memcmp`.
    @[AlwaysInline]
    def compare_sortable_bytes(a : Bytes, b : Bytes) : Int32
      min_len = Math.min(a.size, b.size)
      if min_len > 0
        cmp = AlignedLibC.memcmp(a.to_unsafe.as(Void*), b.to_unsafe.as(Void*), min_len.to_u64)
        return cmp if cmp != 0
      end
      a.size <=> b.size
    end

    private def estimated_col_width(dt : DataType) : Int32
      if bw = dt.primitive_byte_width
        bw + 1
      elsif dt.boolean?
        2
      elsif dt.null?
        1
      else
        16
      end
    end

    @[AlwaysInline]
    private def encode_cell(builder : BufferBuilder, col : ColumnArray, row : Int32) : Nil
      if col.is_a?(ConstantArray)
        encode_cell(builder, col.value, 0)
        return
      end
      if col.is_a?(NullColumnArray) || col.null?(row)
        builder.append_value(0_u8)
        return
      end
      if col.is_a?(DictionaryArray)
        encode_cell(builder, col.values, col.key_at(row))
        return
      end

      builder.append_value(1_u8)
      case col
      when Int8Array       then builder.append_value(col.raw_value(row))
      when Int16Array      then builder.append_value(col.raw_value(row))
      when Int32Array      then builder.append_value(col.raw_value(row))
      when Int64Array      then builder.append_value(col.raw_value(row))
      when UInt8Array      then builder.append_value(col.raw_value(row))
      when UInt16Array     then builder.append_value(col.raw_value(row))
      when UInt32Array     then builder.append_value(col.raw_value(row))
      when UInt64Array     then builder.append_value(col.raw_value(row))
      when Float32Array    then builder.append_value(canonical_f32_bits(col.raw_value(row)))
      when Float64Array    then builder.append_value(canonical_f64_bits(col.raw_value(row)))
      when BooleanArray    then builder.append_value(col.raw_value(row) ? 1_u8 : 0_u8)
      when Decimal128Array then builder.append_value(col.raw_value(row))
      when IntervalArray
        case col.unit
        when .year_month?     then builder.append_value(col.raw_year_month(row))
        when .day_time?       then builder.append_value(col.raw_day_time_i64(row))
        when .month_day_nano? then builder.append_value(col.raw_month_day_nano(row))
        end
      when Utf8ViewArray
        bytes = col.raw_bytes(row)
        builder.append_value(bytes.size.to_u32)
        builder.append(bytes)
      when BinaryViewArray
        bytes = col.raw_bytes(row)
        builder.append_value(bytes.size.to_u32)
        builder.append(bytes)
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
    end

    private def encode_sortable_cell(
      builder : BufferBuilder,
      col : ColumnArray,
      row : Int32,
      descending : Bool,
      nulls_first : Bool,
    ) : Nil
      if col.is_a?(ConstantArray)
        encode_sortable_cell(builder, col.value, 0, descending, nulls_first)
        return
      end
      if col.is_a?(NullColumnArray) || col.null?(row)
        builder.append_value(nulls_first ? 0x00_u8 : 0xFF_u8)
        return
      end
      if col.is_a?(DictionaryArray)
        encode_sortable_cell(builder, col.values, col.key_at(row), descending, nulls_first)
        return
      end

      builder.append_value(0x01_u8)
      inv = descending ? 0xFF_u8 : 0x00_u8

      case col
      when Int8Array
        u = col.raw_value(row).to_u8! ^ 0x80_u8
        builder.append_value(u ^ inv)
      when Int16Array
        u = col.raw_value(row).to_u16! ^ 0x8000_u16
        write_be_u16(builder, u, inv)
      when Int32Array
        u = col.raw_value(row).to_u32! ^ 0x8000_0000_u32
        write_be_u32(builder, u, inv)
      when Int64Array
        u = col.raw_value(row).to_u64! ^ 0x8000_0000_0000_0000_u64
        write_be_u64(builder, u, inv)
      when UInt8Array
        builder.append_value(col.raw_value(row) ^ inv)
      when UInt16Array
        write_be_u16(builder, col.raw_value(row), inv)
      when UInt32Array
        write_be_u32(builder, col.raw_value(row), inv)
      when UInt64Array
        write_be_u64(builder, col.raw_value(row), inv)
      when Float32Array
        bits = canonical_f32_bits(col.raw_value(row))
        ordered = (bits & 0x8000_0000_u32) != 0_u32 ? ~bits : (bits ^ 0x8000_0000_u32)
        write_be_u32(builder, ordered, inv)
      when Float64Array
        bits = canonical_f64_bits(col.raw_value(row))
        ordered = (bits & 0x8000_0000_0000_0000_u64) != 0_u64 ? ~bits : (bits ^ 0x8000_0000_0000_0000_u64)
        write_be_u64(builder, ordered, inv)
      when BooleanArray
        builder.append_value((col.raw_value(row) ? 0x01_u8 : 0x00_u8) ^ inv)
      when Decimal128Array
        u = col.raw_value(row).to_u128!
        hi = ((u >> 64).to_u64!) ^ 0x8000_0000_0000_0000_u64
        lo = (u & 0xFFFF_FFFF_FFFF_FFFF_u128).to_u64!
        write_be_u64(builder, hi, inv)
        write_be_u64(builder, lo, inv)
      when IntervalArray
        case col.unit
        when .year_month?
          u = col.raw_year_month(row).to_u32! ^ 0x8000_0000_u32
          write_be_u32(builder, u, inv)
        when .day_time?
          dt = col.raw_day_time(row)
          write_be_u32(builder, dt.days.to_u32! ^ 0x8000_0000_u32, inv)
          write_be_u32(builder, dt.milliseconds.to_u32! ^ 0x8000_0000_u32, inv)
        when .month_day_nano?
          mdn = col.raw_month_day_nano(row)
          write_be_u32(builder, mdn.months.to_u32! ^ 0x8000_0000_u32, inv)
          write_be_u32(builder, mdn.days.to_u32! ^ 0x8000_0000_u32, inv)
          write_be_u64(builder, mdn.nanoseconds.to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
        end
      when Utf8ViewArray
        write_sortable_bytes(builder, col.raw_bytes(row), inv)
      when BinaryViewArray
        write_sortable_bytes(builder, col.raw_bytes(row), inv)
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
    end

    @[AlwaysInline]
    private def write_be_u16(builder : BufferBuilder, val : UInt16, inv : UInt8) : Nil
      buf = uninitialized StaticArray(UInt8, 2)
      buf[0] = ((val >> 8) & 0xFF_u16).to_u8 ^ inv
      buf[1] = (val & 0xFF_u16).to_u8 ^ inv
      builder.append_bytes(buf.to_unsafe, 2)
    end

    @[AlwaysInline]
    private def write_be_u32(builder : BufferBuilder, val : UInt32, inv : UInt8) : Nil
      buf = uninitialized StaticArray(UInt8, 4)
      buf[0] = ((val >> 24) & 0xFF_u32).to_u8 ^ inv
      buf[1] = ((val >> 16) & 0xFF_u32).to_u8 ^ inv
      buf[2] = ((val >> 8) & 0xFF_u32).to_u8 ^ inv
      buf[3] = (val & 0xFF_u32).to_u8 ^ inv
      builder.append_bytes(buf.to_unsafe, 4)
    end

    @[AlwaysInline]
    private def write_be_u64(builder : BufferBuilder, val : UInt64, inv : UInt8) : Nil
      buf = uninitialized StaticArray(UInt8, 8)
      buf[0] = ((val >> 56) & 0xFF_u64).to_u8 ^ inv
      buf[1] = ((val >> 48) & 0xFF_u64).to_u8 ^ inv
      buf[2] = ((val >> 40) & 0xFF_u64).to_u8 ^ inv
      buf[3] = ((val >> 32) & 0xFF_u64).to_u8 ^ inv
      buf[4] = ((val >> 24) & 0xFF_u64).to_u8 ^ inv
      buf[5] = ((val >> 16) & 0xFF_u64).to_u8 ^ inv
      buf[6] = ((val >> 8) & 0xFF_u64).to_u8 ^ inv
      buf[7] = (val & 0xFF_u64).to_u8 ^ inv
      builder.append_bytes(buf.to_unsafe, 8)
    end

    # Prefix-free, order-preserving variable-length byte encoding:
    # escapes 0x00 -> [0x00, 0xFF] and terminates with [0x00, 0x00] (XORed with `inv`).
    private def write_sortable_bytes(builder : BufferBuilder, bytes : Bytes, inv : UInt8) : Nil
      builder.ensure_capacity(bytes.size + 2)
      bytes.each do |b|
        if b == 0x00_u8
          builder.append_value(0x00_u8 ^ inv)
          builder.append_value(0xFF_u8 ^ inv)
        else
          builder.append_value(b ^ inv)
        end
      end
      builder.append_value(0x00_u8 ^ inv)
      builder.append_value(0x00_u8 ^ inv)
    end

    private def decode_column(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
    ) : ColumnArray
      case dt.kind
      when .int8?  then decode_primitive(Int8, data_ptr, cur_ptr, row_count, dt, pool)
      when .int16? then decode_primitive(Int16, data_ptr, cur_ptr, row_count, dt, pool)
      when .int32?, .date32?
        decode_primitive(Int32, data_ptr, cur_ptr, row_count, dt, pool)
      when .int64?, .timestamp?, .duration?
        decode_primitive(Int64, data_ptr, cur_ptr, row_count, dt, pool)
      when .uint8?   then decode_primitive(UInt8, data_ptr, cur_ptr, row_count, dt, pool)
      when .uint16?  then decode_primitive(UInt16, data_ptr, cur_ptr, row_count, dt, pool)
      when .uint32?  then decode_primitive(UInt32, data_ptr, cur_ptr, row_count, dt, pool)
      when .uint64?  then decode_primitive(UInt64, data_ptr, cur_ptr, row_count, dt, pool)
      when .float32? then decode_float(Float32, UInt32, data_ptr, cur_ptr, row_count, dt, pool)
      when .float64? then decode_float(Float64, UInt64, data_ptr, cur_ptr, row_count, dt, pool)
      when .boolean? then decode_boolean(data_ptr, cur_ptr, row_count, pool)
      when .utf8_view?
        decode_utf8_view(data_ptr, cur_ptr, row_count, pool)
      when .binary_view?
        decode_binary_view(data_ptr, cur_ptr, row_count, pool)
      when .decimal128?
        decode_decimal128(data_ptr, cur_ptr, row_count, dt, pool)
      when .interval?
        decode_interval(data_ptr, cur_ptr, row_count, dt, pool)
      when .null?
        row_count.times { |r| cur_ptr[r] += 1_u64 }
        NullColumnArray.new(row_count)
      else
        raise UnsupportedError.new("RowEncoder.decode does not support #{dt}")
      end
    end

    private def decode_primitive(
      type : T.class,
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
    ) : PrimitiveArray(T) forall T
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(T), pool: pool, zero: true)
      vb = ValidityBitmapBuilder.new(row_count, pool: pool)
      begin
        out_ptr = out_buf.as_ptr(T)

        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            vb.append(false)
          else
            val = uninitialized T
            Intrinsics.memcpy(pointerof(val).as(Void*), (data_ptr + pos).as(Void*), sizeof(T).to_u64, false)
            out_ptr[r] = val
            pos += sizeof(T).to_u64
            vb.append(true)
          end
          cur_ptr[r] = pos
        end

        PrimitiveArray(T).new(out_buf, row_count, vb.finish, dt)
      rescue ex
        vb.release
        out_buf.release
        raise ex
      end
    end

    private def decode_float(
      type : F.class,
      bits_type : U.class,
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
    ) : PrimitiveArray(F) forall F, U
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(F), pool: pool, zero: true)
      vb = ValidityBitmapBuilder.new(row_count, pool: pool)
      begin
        out_ptr = out_buf.as_ptr(F)

        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            vb.append(false)
          else
            bits = uninitialized U
            Intrinsics.memcpy(pointerof(bits).as(Void*), (data_ptr + pos).as(Void*), sizeof(U).to_u64, false)
            out_ptr[r] = bits.unsafe_as(F)
            pos += sizeof(U).to_u64
            vb.append(true)
          end
          cur_ptr[r] = pos
        end

        PrimitiveArray(F).new(out_buf, row_count, vb.finish, dt)
      rescue ex
        vb.release
        out_buf.release
        raise ex
      end
    end

    private def decode_boolean(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      pool : MemoryPool,
    ) : BooleanArray
      words = ValidityBitmap.words_for_bits(row_count)
      val_buf = AlignedBuffer.allocate(words.to_i64 * 8, pool: pool, zero: true)
      vb = ValidityBitmapBuilder.new(row_count, pool: pool)
      begin
        val_ptr = val_buf.data_ptr

        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            vb.append(false)
          else
            v = data_ptr[pos]
            pos += 1_u64
            val_ptr[r >> 3] |= (1_u8 << (r & 7)) if v != 0_u8
            vb.append(true)
          end
          cur_ptr[r] = pos
        end

        BooleanArray.new(ValidityBitmap.new(val_buf, 0, row_count), vb.finish, row_count)
      rescue ex
        vb.release
        val_buf.release
        raise ex
      end
    end

    private def decode_utf8_view(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      pool : MemoryPool,
    ) : Utf8ViewArray
      builder = Utf8ViewArrayBuilder.new(row_count, pool: pool)
      begin
        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            builder.append_null
          else
            len_u32 = 0_u32
            Intrinsics.memcpy(pointerof(len_u32).as(Void*), (data_ptr + pos).as(Void*), 4_u64, false)
            len = len_u32.to_i32
            pos += 4_u64
            builder.append_bytes(Bytes.new(data_ptr + pos, len))
            pos += len.to_u64
          end
          cur_ptr[r] = pos
        end
        builder.finish
      rescue ex
        builder.release
        raise ex
      end
    end

    private def decode_binary_view(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      pool : MemoryPool,
    ) : BinaryViewArray
      builder = BinaryViewArrayBuilder.new(row_count, pool: pool)
      begin
        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            builder.append_null
          else
            len_u32 = 0_u32
            Intrinsics.memcpy(pointerof(len_u32).as(Void*), (data_ptr + pos).as(Void*), 4_u64, false)
            len = len_u32.to_i32
            pos += 4_u64
            builder.append_bytes(Bytes.new(data_ptr + pos, len))
            pos += len.to_u64
          end
          cur_ptr[r] = pos
        end
        builder.finish
      rescue ex
        builder.release
        raise ex
      end
    end

    private def decode_decimal128(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
    ) : Decimal128Array
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * Decimal128Array::BYTE_WIDTH, pool: pool, zero: true)
      vb = ValidityBitmapBuilder.new(row_count, pool: pool)
      begin
        out_ptr = out_buf.as_ptr(Int128)
        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            vb.append(false)
          else
            val = 0_i128
            Intrinsics.memcpy(pointerof(val).as(Void*), (data_ptr + pos).as(Void*), 16_u64, false)
            out_ptr[r] = val
            pos += 16_u64
            vb.append(true)
          end
          cur_ptr[r] = pos
        end
        Decimal128Array.new(out_buf, row_count, vb.finish, dt)
      rescue ex
        vb.release
        out_buf.release
        raise ex
      end
    end

    private def decode_interval(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
    ) : IntervalArray
      bw = dt.primitive_byte_width.not_nil!
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * bw, pool: pool, zero: true)
      vb = ValidityBitmapBuilder.new(row_count, pool: pool)
      begin
        dst = out_buf.data_ptr
        row_count.times do |r|
          pos = cur_ptr[r]
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            vb.append(false)
          else
            Intrinsics.memcpy((dst + r.to_i64 * bw).as(Void*), (data_ptr + pos).as(Void*), bw.to_u64, false)
            pos += bw.to_u64
            vb.append(true)
          end
          cur_ptr[r] = pos
        end
        IntervalArray.new(out_buf, row_count, vb.finish, dt)
      rescue ex
        vb.release
        out_buf.release
        raise ex
      end
    end
  end
end
