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
    @[AlwaysInline]
    def offsets_ptr : Pointer(UInt64)
      @offsets.as_ptr(UInt64)
    end

    # Raw pointer to the first encoded byte of `row`.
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
    @[AlwaysInline]
    def row_bytes(row : Int32) : Bytes
      Bytes.new(row_ptr(row), row_len(row))
    end

    # Releases the backing `data` and `offsets` buffers back to their `MemoryPool`.
    def release : Nil
      @data.release
      @offsets.release
    end

    private struct SortEntry
      property key : UInt64
      property idx : UInt32
      property pad : UInt32

      def initialize(@key : UInt64, @idx : UInt32)
        @pad = 0_u32
      end
    end

    # Returns row indices sorted in ascending lexicographic order of the encoded
    # sortable bytes (as produced by `RowEncoder.encode_sortable`).
    # Uses an adaptive skip-constant-byte LSD radix sort on the 8-byte big-endian
    # key prefix, followed by full-key tie-breaking via `compare_sortable_bytes`.
    def sort_indices(pool : MemoryPool = MemoryPool.default) : SelectionVector
      n = @row_count
      if n == 0
        return SelectionVector.new(AlignedBuffer.allocate(0_i64, pool: pool, zero: false), 0)
      end

      out_buf = AlignedBuffer.allocate(n.to_i64 * sizeof(UInt32).to_i64, pool: pool, zero: false)
      if n == 1
        out_buf.as_ptr(UInt32)[0] = 0_u32
        return SelectionVector.new(out_buf, 1)
      end

      buf_a : AlignedBuffer? = nil
      buf_b : AlignedBuffer? = nil
      begin
        data_ptr = @data.data_ptr
        off_ptr = offsets_ptr

        # Small inputs: direct insertion/quicksort without radix overhead
        if n < 256
          out_ptr = out_buf.as_ptr(UInt32)
          n.times { |i| out_ptr[i] = i.to_u32 }
          Slice(UInt32).new(out_ptr, n).unstable_sort! do |a, b|
            oa = off_ptr[a]
            ob = off_ptr[b]
            la = (off_ptr[a + 1] - oa).to_i32
            lb = (off_ptr[b + 1] - ob).to_i32
            RowEncoder.compare_sortable_bytes(Bytes.new(data_ptr + oa, la), Bytes.new(data_ptr + ob, lb))
          end
          return SelectionVector.new(out_buf, n)
        end

        buf_a = AlignedBuffer.allocate(n.to_i64 * sizeof(SortEntry).to_i64, pool: pool, zero: false)
        buf_b = AlignedBuffer.allocate(n.to_i64 * sizeof(SortEntry).to_i64, pool: pool, zero: false)
        src = buf_a.as_ptr(SortEntry)
        dst = buf_b.as_ptr(SortEntry)

        # Single pass: extract big-endian 8-byte prefix keys + all 8 byte histograms
        hists = StaticArray(UInt32, 2048).new(0_u32) # 8 * 256
        hp = hists.to_unsafe
        n.times do |r|
          oa = off_ptr[r]
          len = (off_ptr[r + 1] - oa).to_i32
          k = if len >= 8
                w = 0_u64
                Intrinsics.memcpy(pointerof(w).as(Void*), (data_ptr + oa).as(Void*), 8_u64, false)
                {% if flag?(:big_endian) %} w {% else %} Intrinsics.bswap64(w) {% end %}
              else
                w = 0_u64
                p = data_ptr + oa
                len.times { |bi| w |= p[bi].to_u64 << (56 - (bi << 3)) }
                w
              end
          src[r] = SortEntry.new(k, r.to_u32)
          hp[(k & 0xFF_u64)] += 1_u32
          hp[256 + ((k >> 8) & 0xFF_u64)] += 1_u32
          hp[512 + ((k >> 16) & 0xFF_u64)] += 1_u32
          hp[768 + ((k >> 24) & 0xFF_u64)] += 1_u32
          hp[1024 + ((k >> 32) & 0xFF_u64)] += 1_u32
          hp[1280 + ((k >> 40) & 0xFF_u64)] += 1_u32
          hp[1536 + ((k >> 48) & 0xFF_u64)] += 1_u32
          hp[1792 + (k >> 56)] += 1_u32
        end

        n_u32 = n.to_u32
        8.times do |pass|
          h = hp + (pass << 8)
          shift = pass << 3
          # Skip pass if all entries share the same byte value
          first_b = ((src[0].key >> shift) & 0xFF_u64).to_i32
          next if h[first_b] == n_u32

          # Prefix sum -> bucket start offsets
          acc = 0_u32
          256.times do |b|
            c = h[b]
            h[b] = acc
            acc += c
          end

          n.times do |r|
            e = src[r]
            bucket = (e.key >> shift) & 0xFF_u64
            pos = h[bucket]
            h[bucket] = pos + 1_u32
            dst[pos] = e
          end
          src, dst = dst, src
        end

        # Tie-break runs with equal 8-byte prefix using exact full-row comparison
        i = 0
        while i < n - 1
          if src[i].key == src[i + 1].key
            run_end = i + 2
            k = src[i].key
            while run_end < n && src[run_end].key == k
              run_end += 1
            end
            run_len = run_end - i
            if run_len == 2
              ra = src[i].idx
              rb = src[i + 1].idx
              oa = off_ptr[ra]
              ob = off_ptr[rb]
              la = (off_ptr[ra + 1] - oa).to_i32
              lb = (off_ptr[rb + 1] - ob).to_i32
              if RowEncoder.compare_sortable_bytes(Bytes.new(data_ptr + oa, la), Bytes.new(data_ptr + ob, lb)) > 0
                tmp = src[i]
                src[i] = src[i + 1]
                src[i + 1] = tmp
              end
            else
              Slice(SortEntry).new(src + i, run_len).unstable_sort! do |ea, eb|
                ra = ea.idx
                rb = eb.idx
                oa = off_ptr[ra]
                ob = off_ptr[rb]
                la = (off_ptr[ra + 1] - oa).to_i32
                lb = (off_ptr[rb + 1] - ob).to_i32
                RowEncoder.compare_sortable_bytes(Bytes.new(data_ptr + oa, la), Bytes.new(data_ptr + ob, lb))
              end
            end
            i = run_end
          else
            i += 1
          end
        end

        out_ptr = out_buf.as_ptr(UInt32)
        n.times { |r| out_ptr[r] = src[r].idx }
        SelectionVector.new(out_buf, n)
      rescue ex
        out_buf.release
        raise ex
      ensure
        buf_b.try(&.release)
        buf_a.try(&.release)
      end
    end
  end

  # Multi-column canonical hash-key and order-preserving `memcmp`-sortable
  # row encoder/decoder operating on off-GC `Arrow::ColumnArray`s.
  #
  # ```
  # pool = Arrow::MemoryPool.new
  # col = Arrow::Utf8ViewArray.from_values(["b", "a", "c"], pool: pool)
  # rows = Arrow::RowEncoder.encode([col] of Arrow::ColumnArray, 3, pool: pool)
  # decoded = Arrow::RowEncoder.decode(rows.data.data_ptr, rows.offsets_ptr, 3, [Arrow::DataType.utf8_view], pool: pool)
  # decoded[0].as(Arrow::Utf8ViewArray).to_a # => ["b", "a", "c"]
  # decoded.each(&.release)
  # rows.release
  # col.release
  # ```
  module RowEncoder
    extend self

    # Canonical quiet NaN bit pattern used for `Float32` key normalization.
    CANONICAL_F32_NAN_BITS = 0x7FC0_0000_u32
    # Canonical quiet NaN bit pattern used for `Float64` key normalization.
    CANONICAL_F64_NAN_BITS = 0x7FF8_0000_0000_0000_u64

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
      columns.each { |c| validate_supported_column(c) }

      if row_count == 0
        offsets_buf = AlignedBuffer.allocate(sizeof(UInt64).to_i64, pool: pool, zero: false)
        offsets_buf.as_ptr(UInt64)[0] = 0_u64
        return EncodedRows.new(AlignedBuffer.allocate(0_i64, pool: pool), offsets_buf, 0)
      end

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
      sel_ptr = selection ? selection.indices_ptr : Pointer(UInt32).null
      data_buf : AlignedBuffer? = nil
      cursors_buf : AlignedBuffer? = nil
      begin
        AlignedLibC.memset(off_ptr.as(Void*), 0, ((row_count.to_i64 + 1) * sizeof(UInt64)).to_u64)
        fixed_per_row = 0_u64
        row_lens = off_ptr + 1
        columns.each do |col|
          fixed_per_row += measure_column(col, row_count, sel_ptr, row_lens)
        end

        acc = 0_u64
        off_ptr[0] = 0_u64
        row_count.times do |r|
          acc += off_ptr[r + 1] + fixed_per_row
          off_ptr[r + 1] = acc
        end
        total_bytes = acc

        data_buf = AlignedBuffer.allocate(total_bytes.to_i64, pool: pool, zero: false)
        dst = data_buf.data_ptr

        if columns.size == 1
          scatter_column(columns[0], row_count, sel_ptr, dst, off_ptr, update_cursors: false)
        elsif columns.size > 1
          cursors_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
          cur_ptr = cursors_buf.as_ptr(UInt64)
          AlignedLibC.memcpy(cur_ptr.as(Void*), off_ptr.as(Void*), (row_count.to_i64 * sizeof(UInt64)).to_u64)
          columns.each do |col|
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
      raise ArgumentError.new("Negative row_count: #{row_count}") if row_count < 0
      return [] of ColumnArray if data_types.empty?

      if data_types.size == 1 || row_count == 0
        out_cols = Array(ColumnArray).new(data_types.size)
        begin
          data_types.each do |dt|
            out_cols << decode_column(data_ptr, offsets_ptr, row_count, dt, pool, update_cursors: false)
          end
          return out_cols
        rescue ex
          out_cols.each(&.release)
          raise ex
        end
      end

      cursors = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
      cur_ptr = cursors.as_ptr(UInt64)
      AlignedLibC.memcpy(cur_ptr.as(Void*), offsets_ptr.as(Void*), (row_count.to_i64 * sizeof(UInt64)).to_u64)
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
      raise ArgumentError.new("Negative row_count: #{row_count}") if row_count < 0
      return [] of ColumnArray if data_types.empty?

      if data_types.size == 1 || row_count == 0
        out_cols = Array(ColumnArray).new(data_types.size)
        begin
          data_types.each do |dt|
            out_cols << decode_column(data_ptr, offsets_ptr, row_count, dt, pool, update_cursors: false)
          end
          return out_cols
        rescue ex
          out_cols.each(&.release)
          raise ex
        end
      end

      cursors = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
      cur_ptr = cursors.as_ptr(UInt64)
      row_count.times { |r| cur_ptr[r] = offsets_ptr[r].to_u64 }
      decode_with_cursors(data_ptr, cursors, row_count, data_types, pool)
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
      selection : SelectionVector? = nil,
    ) : EncodedRows
      validate_encode_inputs(columns, row_count, selection)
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
      columns.each { |c| validate_supported_column(c) }

      if row_count == 0
        offsets_buf = AlignedBuffer.allocate(sizeof(UInt64).to_i64, pool: pool, zero: false)
        offsets_buf.as_ptr(UInt64)[0] = 0_u64
        return EncodedRows.new(AlignedBuffer.allocate(0_i64, pool: pool), offsets_buf, 0)
      end

      offsets_buf = AlignedBuffer.allocate((row_count.to_i64 + 1) * sizeof(UInt64), pool: pool, zero: false)
      off_ptr = offsets_buf.as_ptr(UInt64)
      sel_ptr = selection ? selection.indices_ptr : Pointer(UInt32).null
      data_buf : AlignedBuffer? = nil
      cursors_buf : AlignedBuffer? = nil

      begin
        AlignedLibC.memset(off_ptr.as(Void*), 0, ((row_count.to_i64 + 1) * sizeof(UInt64)).to_u64)
        fixed_per_row = 0_u64
        row_lens = off_ptr + 1
        col_has_zeros = Array(Bool).new(columns.size, true)
        columns.each_with_index do |col, ci|
          fixed_part, has_z = measure_sortable_column(col, row_count, sel_ptr, row_lens)
          fixed_per_row += fixed_part
          col_has_zeros[ci] = has_z
        end

        acc = 0_u64
        off_ptr[0] = 0_u64
        row_count.times do |r|
          acc += off_ptr[r + 1] + fixed_per_row
          off_ptr[r + 1] = acc
        end
        total_bytes = acc

        data_buf = AlignedBuffer.allocate(total_bytes.to_i64, pool: pool, zero: false)
        dst = data_buf.data_ptr

        if columns.size == 1
          is_desc = descending ? descending[0] : false
          is_nf = nulls_first ? nulls_first[0] : false
          scatter_sortable_column(columns[0], row_count, sel_ptr, dst, off_ptr, is_desc, is_nf, update_cursors: false, has_zeros: col_has_zeros[0])
        elsif columns.size > 1
          cursors_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
          cur_ptr = cursors_buf.as_ptr(UInt64)
          AlignedLibC.memcpy(cur_ptr.as(Void*), off_ptr.as(Void*), (row_count.to_i64 * sizeof(UInt64)).to_u64)
          columns.each_with_index do |col, ci|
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
      end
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
    end

    private def validate_supported_column(col : ColumnArray) : Nil
      case col
      when ConstantArray
        validate_supported_column(col.value)
      when DictionaryArray
        validate_supported_column(col.values)
      when NullColumnArray,
           Int8Array, Int16Array, Int32Array, Int64Array,
           UInt8Array, UInt16Array, UInt32Array, UInt64Array,
           Float32Array, Float64Array, BooleanArray,
           Decimal128Array, IntervalArray, Utf8ViewArray, BinaryViewArray
        nil
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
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
      when Int16Array, UInt16Array
        return measure_fixed_width(col.validity, 2_u64, row_count, sel_ptr, row_lens)
      when Int32Array, UInt32Array, Float32Array
        return measure_fixed_width(col.validity, 4_u64, row_count, sel_ptr, row_lens)
      when Int64Array, UInt64Array, Float64Array
        return measure_fixed_width(col.validity, 8_u64, row_count, sel_ptr, row_lens)
      when Decimal128Array
        return measure_fixed_width(col.validity, 16_u64, row_count, sel_ptr, row_lens)
      when IntervalArray
        return measure_fixed_width(col.validity, col.byte_width.to_u64, row_count, sel_ptr, row_lens)
      when Utf8ViewArray
        measure_views_column(col.views_ptr, col.validity, row_count, sel_ptr, row_lens)
        return 0_u64
      when BinaryViewArray
        measure_views_column(col.views_ptr, col.validity, row_count, sel_ptr, row_lens)
        return 0_u64
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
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
    end

    # Recursive single-cell byte length helper (intentionally NOT @[AlwaysInline]).
    private def measure_single_cell(col : ColumnArray, row : Int32) : UInt64
      if col.is_a?(ConstantArray)
        return measure_single_cell(col.value, 0)
      end
      if col.is_a?(NullColumnArray) || col.null?(row)
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        k = col.key_at(row)
        if k < 0 || k >= col.values.length
          raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{col.values.length}")
        end
        return measure_single_cell(col.values, k)
      end
      case col
      when Int8Array, UInt8Array, BooleanArray   then 2_u64
      when Int16Array, UInt16Array               then 3_u64
      when Int32Array, UInt32Array, Float32Array then 5_u64
      when Int64Array, UInt64Array, Float64Array then 9_u64
      when Decimal128Array                       then 17_u64
      when IntervalArray                         then 1_u64 + col.byte_width.to_u64
      when Utf8ViewArray                         then 5_u64 + col.views_ptr[row].length.to_u64
      when BinaryViewArray                       then 5_u64 + col.views_ptr[row].length.to_u64
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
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
      when Int8Array       then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int16Array      then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int32Array      then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Int64Array      then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt8Array      then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt16Array     then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt32Array     then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when UInt64Array     then scatter_primitive(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Float32Array    then scatter_float32(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Float64Array    then scatter_float64(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when BooleanArray    then scatter_boolean(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Decimal128Array then scatter_decimal128(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when IntervalArray   then scatter_interval(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when Utf8ViewArray   then scatter_views(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      when BinaryViewArray then scatter_views(col, row_count, sel_ptr, dst, cur_ptr, update_cursors)
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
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
      sz = sizeof(T).to_u64
      step = 1_u64 + sz
      if (valid = col.validity) && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if valid.valid?(src_r)
            p[0] = 1_u8
            v = vals[src_r]
            Intrinsics.memcpy((p + 1).as(Void*), pointerof(v).as(Void*), sz, false)
            cur_ptr[r] = pos + step if update_cursors
          else
            p[0] = 0_u8
            cur_ptr[r] = pos + 1_u64 if update_cursors
          end
        end
      else
        if sel_ptr.null?
          row_count.times do |r|
            pos = cur_ptr[r]
            p = dst + pos
            p[0] = 1_u8
            v = vals[r]
            Intrinsics.memcpy((p + 1).as(Void*), pointerof(v).as(Void*), sz, false)
            cur_ptr[r] = pos + step if update_cursors
          end
        else
          row_count.times do |r|
            pos = cur_ptr[r]
            p = dst + pos
            p[0] = 1_u8
            v = vals[sel_ptr[r].to_i32]
            Intrinsics.memcpy((p + 1).as(Void*), pointerof(v).as(Void*), sz, false)
            cur_ptr[r] = pos + step if update_cursors
          end
        end
      end
    end

    private def scatter_float32(
      col : Float32Array,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      vals = col.values_ptr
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
          p[0] = 1_u8
          bits = canonical_f32_bits(vals[src_r])
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(bits).as(Void*), 4_u64, false)
          cur_ptr[r] = pos + 5_u64 if update_cursors
        end
      end
    end

    private def scatter_float64(
      col : Float64Array,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      vals = col.values_ptr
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
          p[0] = 1_u8
          bits = canonical_f64_bits(vals[src_r])
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(bits).as(Void*), 8_u64, false)
          cur_ptr[r] = pos + 9_u64 if update_cursors
        end
      end
    end

    private def scatter_boolean(
      col : BooleanArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      vals = col.values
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
          p[0] = 1_u8
          p[1] = vals.valid?(src_r) ? 1_u8 : 0_u8
          cur_ptr[r] = pos + 2_u64 if update_cursors
        end
      end
    end

    private def scatter_decimal128(
      col : Decimal128Array,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      vals = col.values_ptr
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
          p[0] = 1_u8
          v = vals[src_r]
          Intrinsics.memcpy((p + 1).as(Void*), pointerof(v).as(Void*), 16_u64, false)
          cur_ptr[r] = pos + 17_u64 if update_cursors
        end
      end
    end

    private def scatter_interval(
      col : IntervalArray,
      row_count : Int32,
      sel_ptr : Pointer(UInt32),
      dst : Pointer(UInt8),
      cur_ptr : Pointer(UInt64),
      update_cursors : Bool,
    ) : Nil
      bw = col.byte_width
      bw_u64 = bw.to_u64
      step = 1_u64 + bw_u64
      src_base = col.values.data_ptr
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
          p[0] = 1_u8
          Intrinsics.memcpy((p + 1).as(Void*), (src_base + src_r.to_i64 * bw).as(Void*), bw_u64, false)
          cur_ptr[r] = pos + step if update_cursors
        end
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
      if col.is_a?(NullColumnArray) || col.null?(row)
        p[0] = 0_u8
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        return write_single_cell(p, col.values, col.key_at(row))
      end

      p[0] = 1_u8
      case col
      when Int8Array
        write_unaligned(p + 1, col.raw_value(row))
        2_u64
      when Int16Array
        write_unaligned(p + 1, col.raw_value(row))
        3_u64
      when Int32Array
        write_unaligned(p + 1, col.raw_value(row))
        5_u64
      when Int64Array
        write_unaligned(p + 1, col.raw_value(row))
        9_u64
      when UInt8Array
        p[1] = col.raw_value(row)
        2_u64
      when UInt16Array
        write_unaligned(p + 1, col.raw_value(row))
        3_u64
      when UInt32Array
        write_unaligned(p + 1, col.raw_value(row))
        5_u64
      when UInt64Array
        write_unaligned(p + 1, col.raw_value(row))
        9_u64
      when Float32Array
        write_unaligned(p + 1, canonical_f32_bits(col.raw_value(row)))
        5_u64
      when Float64Array
        write_unaligned(p + 1, canonical_f64_bits(col.raw_value(row)))
        9_u64
      when BooleanArray
        p[1] = col.raw_value(row) ? 1_u8 : 0_u8
        2_u64
      when Decimal128Array
        write_unaligned(p + 1, col.raw_value(row))
        17_u64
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
      else
        raise UnsupportedError.new("RowEncoder does not support #{col.class}")
      end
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
      when Int16Array, UInt16Array
        return {measure_fixed_width(col.validity, 2_u64, row_count, sel_ptr, row_lens), false}
      when Int32Array, UInt32Array, Float32Array
        return {measure_fixed_width(col.validity, 4_u64, row_count, sel_ptr, row_lens), false}
      when Int64Array, UInt64Array, Float64Array
        return {measure_fixed_width(col.validity, 8_u64, row_count, sel_ptr, row_lens), false}
      when Decimal128Array
        return {measure_fixed_width(col.validity, 16_u64, row_count, sel_ptr, row_lens), false}
      when IntervalArray
        return {measure_fixed_width(col.validity, col.byte_width.to_u64, row_count, sel_ptr, row_lens), false}
      when Utf8ViewArray
        has_z = measure_sortable_views_column(col, row_count, sel_ptr, row_lens)
        return {0_u64, has_z}
      when BinaryViewArray
        has_z = measure_sortable_views_column(col, row_count, sel_ptr, row_lens)
        return {0_u64, has_z}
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
      total_zeros = 0

      if !has_nulls && sel_ptr.null?
        row_count.times do |r|
          vp = vptr + r
          slen = vp.value.length
          src = slen <= StringView::INLINE_MAX_LEN ? (vp.as(Pointer(UInt8)) + 4) : (bptrs[vp.value.buffer_index] + vp.value.buffer_offset)
          zeros = count_zero_bytes(src, slen)
          total_zeros += zeros
          row_lens[r] += (3 + slen + zeros).to_u64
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
            row_lens[r] += (3 + slen + zeros).to_u64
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
            row_lens[r] += (3 + slen + zeros).to_u64
          end
        end
      end
      total_zeros > 0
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
              row_lens[r] += (3 + slen + zeros).to_u64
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
    end

    private def measure_sortable_single_cell(col : ColumnArray, row : Int32) : UInt64
      if col.is_a?(ConstantArray)
        return measure_sortable_single_cell(col.value, 0)
      end
      if col.is_a?(NullColumnArray) || col.null?(row)
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        k = col.key_at(row)
        if k < 0 || k >= col.values.length
          raise IndexOutOfBoundsError.new("Dictionary key #{k} out of bounds for dictionary size #{col.values.length}")
        end
        return measure_sortable_single_cell(col.values, k)
      end
      case col
      when Int8Array, UInt8Array, BooleanArray   then 2_u64
      when Int16Array, UInt16Array               then 3_u64
      when Int32Array, UInt32Array, Float32Array then 5_u64
      when Int64Array, UInt64Array, Float64Array then 9_u64
      when Decimal128Array                       then 17_u64
      when IntervalArray                         then 1_u64 + col.byte_width.to_u64
      when Utf8ViewArray
        b = col.raw_bytes(row)
        (3 + b.size + count_zero_bytes(b.to_unsafe, b.size)).to_u64
      when BinaryViewArray
        b = col.raw_bytes(row)
        (3 + b.size + count_zero_bytes(b.to_unsafe, b.size)).to_u64
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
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
      when Int8Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            p[1] = (vals[src_r].to_u8! ^ 0x80_u8) ^ inv
            cur_ptr[r] = pos + 2_u64 if update_cursors
          end
        end
      when Int16Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            write_be_u16_ptr(p + 1, vals[src_r].to_u16! ^ 0x8000_u16, inv)
            cur_ptr[r] = pos + 3_u64 if update_cursors
          end
        end
      when Int32Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            write_be_u32_ptr(p + 1, vals[src_r].to_u32! ^ 0x8000_0000_u32, inv)
            cur_ptr[r] = pos + 5_u64 if update_cursors
          end
        end
      when Int64Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        if !has_nulls && sel_ptr.null?
          inv64 = descending ? UInt64::MAX : 0_u64
          row_count.times do |r|
            pos = cur_ptr[r]
            p = dst + pos
            p[0] = 0x01_u8
            v = (vals[r].to_u64! ^ 0x8000_0000_0000_0000_u64) ^ inv64
            write_be_u64_fast(p + 1, v)
            cur_ptr[r] = pos + 9_u64 if update_cursors
          end
        else
          row_count.times do |r|
            src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
            pos = cur_ptr[r]
            p = dst + pos
            if has_nulls && valid.not_nil!.null?(src_r)
              p[0] = null_tag
              cur_ptr[r] = pos + 1_u64 if update_cursors
            else
              p[0] = 0x01_u8
              write_be_u64_ptr(p + 1, vals[src_r].to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
              cur_ptr[r] = pos + 9_u64 if update_cursors
            end
          end
        end
      when UInt8Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            p[1] = vals[src_r] ^ inv
            cur_ptr[r] = pos + 2_u64 if update_cursors
          end
        end
      when UInt16Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            write_be_u16_ptr(p + 1, vals[src_r], inv)
            cur_ptr[r] = pos + 3_u64 if update_cursors
          end
        end
      when UInt32Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            write_be_u32_ptr(p + 1, vals[src_r], inv)
            cur_ptr[r] = pos + 5_u64 if update_cursors
          end
        end
      when UInt64Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            write_be_u64_ptr(p + 1, vals[src_r], inv)
            cur_ptr[r] = pos + 9_u64 if update_cursors
          end
        end
      when Float32Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            bits = canonical_f32_bits(vals[src_r])
            ordered = (bits & 0x8000_0000_u32) != 0_u32 ? ~bits : (bits ^ 0x8000_0000_u32)
            write_be_u32_ptr(p + 1, ordered, inv)
            cur_ptr[r] = pos + 5_u64 if update_cursors
          end
        end
      when Float64Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        inv64 = descending ? UInt64::MAX : 0_u64
        if !has_nulls && sel_ptr.null?
          row_count.times do |r|
            pos = cur_ptr[r]
            p = dst + pos
            p[0] = 0x01_u8
            bits = canonical_f64_bits(vals[r])
            mask = (bits.to_i64! >> 63).to_u64! | 0x8000_0000_0000_0000_u64
            write_be_u64_fast(p + 1, (bits ^ mask) ^ inv64)
            cur_ptr[r] = pos + 9_u64 if update_cursors
          end
        else
          row_count.times do |r|
            src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
            pos = cur_ptr[r]
            p = dst + pos
            if has_nulls && valid.not_nil!.null?(src_r)
              p[0] = null_tag
              cur_ptr[r] = pos + 1_u64 if update_cursors
            else
              p[0] = 0x01_u8
              bits = canonical_f64_bits(vals[src_r])
              mask = (bits.to_i64! >> 63).to_u64! | 0x8000_0000_0000_0000_u64
              write_be_u64_fast(p + 1, (bits ^ mask) ^ inv64)
              cur_ptr[r] = pos + 9_u64 if update_cursors
            end
          end
        end
      when BooleanArray
        vals = col.values
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            p[1] = (vals.valid?(src_r) ? 0x01_u8 : 0x00_u8) ^ inv
            cur_ptr[r] = pos + 2_u64 if update_cursors
          end
        end
      when Decimal128Array
        vals = col.values_ptr
        valid = col.validity
        has_nulls = !valid.nil? && valid.null_count > 0
        row_count.times do |r|
          src_r = sel_ptr.null? ? r : sel_ptr[r].to_i32
          pos = cur_ptr[r]
          p = dst + pos
          if has_nulls && valid.not_nil!.null?(src_r)
            p[0] = null_tag
            cur_ptr[r] = pos + 1_u64 if update_cursors
          else
            p[0] = 0x01_u8
            u = vals[src_r].to_u128!
            hi = ((u >> 64).to_u64!) ^ 0x8000_0000_0000_0000_u64
            lo = (u & 0xFFFF_FFFF_FFFF_FFFF_u128).to_u64!
            write_be_u64_ptr(p + 1, hi, inv)
            write_be_u64_ptr(p + 9, lo, inv)
            cur_ptr[r] = pos + 17_u64 if update_cursors
          end
        end
      when IntervalArray
        scatter_sortable_interval(col, row_count, sel_ptr, dst, cur_ptr, null_tag, inv, update_cursors)
      when Utf8ViewArray
        scatter_sortable_views(col, row_count, sel_ptr, dst, cur_ptr, null_tag, inv, update_cursors, has_zeros)
      when BinaryViewArray
        scatter_sortable_views(col, row_count, sel_ptr, dst, cur_ptr, null_tag, inv, update_cursors, has_zeros)
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
      end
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
      if col.is_a?(NullColumnArray) || col.null?(row)
        p[0] = nulls_first ? 0x00_u8 : 0xFF_u8
        return 1_u64
      end
      if col.is_a?(DictionaryArray)
        return write_sortable_single_cell(p, col.values, col.key_at(row), descending, nulls_first)
      end

      p[0] = 0x01_u8
      inv = descending ? 0xFF_u8 : 0x00_u8

      case col
      when Int8Array
        p[1] = (col.raw_value(row).to_u8! ^ 0x80_u8) ^ inv
        2_u64
      when Int16Array
        write_be_u16_ptr(p + 1, col.raw_value(row).to_u16! ^ 0x8000_u16, inv)
        3_u64
      when Int32Array
        write_be_u32_ptr(p + 1, col.raw_value(row).to_u32! ^ 0x8000_0000_u32, inv)
        5_u64
      when Int64Array
        write_be_u64_ptr(p + 1, col.raw_value(row).to_u64! ^ 0x8000_0000_0000_0000_u64, inv)
        9_u64
      when UInt8Array
        p[1] = col.raw_value(row) ^ inv
        2_u64
      when UInt16Array
        write_be_u16_ptr(p + 1, col.raw_value(row), inv)
        3_u64
      when UInt32Array
        write_be_u32_ptr(p + 1, col.raw_value(row), inv)
        5_u64
      when UInt64Array
        write_be_u64_ptr(p + 1, col.raw_value(row), inv)
        9_u64
      when Float32Array
        bits = canonical_f32_bits(col.raw_value(row))
        ordered = (bits & 0x8000_0000_u32) != 0_u32 ? ~bits : (bits ^ 0x8000_0000_u32)
        write_be_u32_ptr(p + 1, ordered, inv)
        5_u64
      when Float64Array
        bits = canonical_f64_bits(col.raw_value(row))
        ordered = (bits & 0x8000_0000_0000_0000_u64) != 0_u64 ? ~bits : (bits ^ 0x8000_0000_0000_0000_u64)
        write_be_u64_ptr(p + 1, ordered, inv)
        9_u64
      when BooleanArray
        p[1] = (col.raw_value(row) ? 0x01_u8 : 0x00_u8) ^ inv
        2_u64
      when Decimal128Array
        u = col.raw_value(row).to_u128!
        hi = ((u >> 64).to_u64!) ^ 0x8000_0000_0000_0000_u64
        lo = (u & 0xFFFF_FFFF_FFFF_FFFF_u128).to_u64!
        write_be_u64_ptr(p + 1, hi, inv)
        write_be_u64_ptr(p + 9, lo, inv)
        17_u64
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
      else
        raise UnsupportedError.new("RowEncoder.encode_sortable does not support #{col.class}")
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

    # ------------------------------------------------------------------
    # Decoding
    # ------------------------------------------------------------------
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
          out_cols << decode_column(data_ptr, cur_ptr, row_count, dt, pool, update_cursors: true)
        end
        out_cols
      rescue ex
        out_cols.each(&.release)
        raise ex
      ensure
        cursors.release
      end
    end

    private def decode_column(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool = true,
    ) : ColumnArray forall O
      case dt.kind
      when .int8?  then decode_primitive(Int8, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .int16? then decode_primitive(Int16, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .int32?, .date32?
        decode_primitive(Int32, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .int64?, .timestamp?, .duration?
        decode_primitive(Int64, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .uint8?   then decode_primitive(UInt8, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .uint16?  then decode_primitive(UInt16, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .uint32?  then decode_primitive(UInt32, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .uint64?  then decode_primitive(UInt64, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .float32? then decode_float(Float32, UInt32, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .float64? then decode_float(Float64, UInt64, data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .boolean? then decode_boolean(data_ptr, cur_ptr, row_count, pool, update_cursors)
      when .utf8_view?
        decode_utf8_view(data_ptr, cur_ptr, row_count, pool, update_cursors)
      when .binary_view?
        decode_binary_view(data_ptr, cur_ptr, row_count, pool, update_cursors)
      when .decimal128?
        decode_decimal128(data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .interval?
        decode_interval(data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .dictionary?
        decode_dictionary(data_ptr, cur_ptr, row_count, dt, pool, update_cursors)
      when .null?
        {% if O == UInt64 %}
          if update_cursors
            row_count.times { |r| cur_ptr[r] += 1_u64 }
          end
        {% end %}
        NullColumnArray.new(row_count)
      else
        raise UnsupportedError.new("RowEncoder.decode does not support #{dt}")
      end
    end

    private def decode_primitive(
      type : T.class,
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : PrimitiveArray(T) forall T, O
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(T), pool: pool, zero: false)
      valid_buf : AlignedBuffer? = nil
      valid : ValidityBitmap? = nil
      begin
        out_ptr = out_buf.as_ptr(T)
        valid_words = Pointer(UInt64).null
        full_words = row_count >> 6
        rem = row_count & 63
        has_nulls = false

        full_words.times do |w|
          base = w << 6
          nw = 0_u64
          64.times do |bit|
            r = base + bit
            pos = cur_ptr[r].to_u64
            tag = data_ptr[pos]
            pos += 1_u64
            if tag == 0_u8
              out_ptr[r] = T.zero
            else
              val = uninitialized T
              Intrinsics.memcpy(pointerof(val).as(Void*), (data_ptr + pos).as(Void*), sizeof(T).to_u64, false)
              out_ptr[r] = val
              pos += sizeof(T).to_u64
              nw |= (1_u64 << bit)
            end
            {% if O == UInt64 %}
              cur_ptr[r] = pos if update_cursors
            {% end %}
          end
          if nw != UInt64::MAX
            unless has_nulls
              words_cnt = ValidityBitmap.words_for_bits(row_count)
              valid_buf = AlignedBuffer.allocate(words_cnt.to_i64 * 8_i64, pool: pool, zero: true)
              valid_words = valid_buf.not_nil!.as_ptr(UInt64)
              AlignedLibC.memset(valid_words.as(Void*), 0xFF, (w.to_i64 * 8_i64).to_u64) if w > 0
              has_nulls = true
            end
            valid_words[w] = nw
          elsif has_nulls
            valid_words[w] = UInt64::MAX
          end
        end

        if rem > 0
          base = full_words << 6
          nw = 0_u64
          rem.times do |bit|
            r = base + bit
            pos = cur_ptr[r].to_u64
            tag = data_ptr[pos]
            pos += 1_u64
            if tag == 0_u8
              out_ptr[r] = T.zero
            else
              val = uninitialized T
              Intrinsics.memcpy(pointerof(val).as(Void*), (data_ptr + pos).as(Void*), sizeof(T).to_u64, false)
              out_ptr[r] = val
              pos += sizeof(T).to_u64
              nw |= (1_u64 << bit)
            end
            {% if O == UInt64 %}
              cur_ptr[r] = pos if update_cursors
            {% end %}
          end
          tail_mask = (1_u64 << rem) - 1_u64
          if nw != tail_mask
            unless has_nulls
              words_cnt = ValidityBitmap.words_for_bits(row_count)
              valid_buf = AlignedBuffer.allocate(words_cnt.to_i64 * 8_i64, pool: pool, zero: true)
              valid_words = valid_buf.not_nil!.as_ptr(UInt64)
              AlignedLibC.memset(valid_words.as(Void*), 0xFF, (full_words.to_i64 * 8_i64).to_u64) if full_words > 0
              has_nulls = true
            end
            valid_words[full_words] = nw
          elsif has_nulls
            valid_words[full_words] = nw
          end
        end

        if has_nulls
          vb = valid_buf.not_nil!
          valid_buf = nil
          valid = ValidityBitmap.new(vb, 0, row_count)
        end
        PrimitiveArray(T).new(out_buf, row_count, valid, dt)
      rescue ex
        valid.try(&.release)
        valid_buf.try(&.release)
        out_buf.release
        raise ex
      end
    end

    private def decode_float(
      type : F.class,
      bits_type : U.class,
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : PrimitiveArray(F) forall F, U, O
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(F), pool: pool, zero: false)
      valid_buf : AlignedBuffer? = nil
      valid : ValidityBitmap? = nil
      begin
        out_ptr = out_buf.as_ptr(F)
        valid_words = Pointer(UInt64).null
        full_words = row_count >> 6
        rem = row_count & 63
        has_nulls = false

        full_words.times do |w|
          base = w << 6
          nw = 0_u64
          64.times do |bit|
            r = base + bit
            pos = cur_ptr[r].to_u64
            tag = data_ptr[pos]
            pos += 1_u64
            if tag == 0_u8
              out_ptr[r] = F.zero
            else
              bits = uninitialized U
              Intrinsics.memcpy(pointerof(bits).as(Void*), (data_ptr + pos).as(Void*), sizeof(U).to_u64, false)
              out_ptr[r] = bits.unsafe_as(F)
              pos += sizeof(U).to_u64
              nw |= (1_u64 << bit)
            end
            {% if O == UInt64 %}
              cur_ptr[r] = pos if update_cursors
            {% end %}
          end
          if nw != UInt64::MAX
            unless has_nulls
              words_cnt = ValidityBitmap.words_for_bits(row_count)
              valid_buf = AlignedBuffer.allocate(words_cnt.to_i64 * 8_i64, pool: pool, zero: true)
              valid_words = valid_buf.not_nil!.as_ptr(UInt64)
              AlignedLibC.memset(valid_words.as(Void*), 0xFF, (w.to_i64 * 8_i64).to_u64) if w > 0
              has_nulls = true
            end
            valid_words[w] = nw
          elsif has_nulls
            valid_words[w] = UInt64::MAX
          end
        end

        if rem > 0
          base = full_words << 6
          nw = 0_u64
          rem.times do |bit|
            r = base + bit
            pos = cur_ptr[r].to_u64
            tag = data_ptr[pos]
            pos += 1_u64
            if tag == 0_u8
              out_ptr[r] = F.zero
            else
              bits = uninitialized U
              Intrinsics.memcpy(pointerof(bits).as(Void*), (data_ptr + pos).as(Void*), sizeof(U).to_u64, false)
              out_ptr[r] = bits.unsafe_as(F)
              pos += sizeof(U).to_u64
              nw |= (1_u64 << bit)
            end
            {% if O == UInt64 %}
              cur_ptr[r] = pos if update_cursors
            {% end %}
          end
          tail_mask = (1_u64 << rem) - 1_u64
          if nw != tail_mask
            unless has_nulls
              words_cnt = ValidityBitmap.words_for_bits(row_count)
              valid_buf = AlignedBuffer.allocate(words_cnt.to_i64 * 8_i64, pool: pool, zero: true)
              valid_words = valid_buf.not_nil!.as_ptr(UInt64)
              AlignedLibC.memset(valid_words.as(Void*), 0xFF, (full_words.to_i64 * 8_i64).to_u64) if full_words > 0
              has_nulls = true
            end
            valid_words[full_words] = nw
          elsif has_nulls
            valid_words[full_words] = nw
          end
        end

        if has_nulls
          vb = valid_buf.not_nil!
          valid_buf = nil
          valid = ValidityBitmap.new(vb, 0, row_count)
        end
        PrimitiveArray(F).new(out_buf, row_count, valid, dt)
      rescue ex
        valid.try(&.release)
        valid_buf.try(&.release)
        out_buf.release
        raise ex
      end
    end

    private def decode_boolean(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : BooleanArray forall O
      words = ValidityBitmap.words_for_bits(row_count)
      val_buf = AlignedBuffer.allocate(words.to_i64 * 8, pool: pool, zero: true)
      vb : ValidityBitmapBuilder? = nil
      valid : ValidityBitmap? = nil
      begin
        vb = ValidityBitmapBuilder.new(row_count, pool: pool)
        val_ptr = val_buf.data_ptr

        row_count.times do |r|
          pos = cur_ptr[r].to_u64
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
          {% if O == UInt64 %}
            cur_ptr[r] = pos if update_cursors
          {% end %}
        end

        valid = vb.finish
        BooleanArray.new(ValidityBitmap.new(val_buf, 0, row_count), valid, row_count)
      rescue ex
        valid.try(&.release)
        vb.try(&.release)
        val_buf.release
        raise ex
      end
    end

    private def decode_utf8_view(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : Utf8ViewArray forall O
      builder = Utf8ViewArrayBuilder.new(row_count, pool: pool)
      begin
        row_count.times do |r|
          pos = cur_ptr[r].to_u64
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
          {% if O == UInt64 %}
            cur_ptr[r] = pos if update_cursors
          {% end %}
        end
        builder.finish
      rescue ex
        builder.release
        raise ex
      end
    end

    private def decode_binary_view(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : BinaryViewArray forall O
      builder = BinaryViewArrayBuilder.new(row_count, pool: pool)
      begin
        row_count.times do |r|
          pos = cur_ptr[r].to_u64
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
          {% if O == UInt64 %}
            cur_ptr[r] = pos if update_cursors
          {% end %}
        end
        builder.finish
      rescue ex
        builder.release
        raise ex
      end
    end

    private def decode_decimal128(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : Decimal128Array forall O
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * Decimal128Array::BYTE_WIDTH, pool: pool, zero: false)
      vb : ValidityBitmapBuilder? = nil
      valid : ValidityBitmap? = nil
      begin
        vb = ValidityBitmapBuilder.new(row_count, pool: pool)
        out_ptr = out_buf.as_ptr(Int128)
        row_count.times do |r|
          pos = cur_ptr[r].to_u64
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            out_ptr[r] = 0_i128
            vb.append(false)
          else
            val = 0_i128
            Intrinsics.memcpy(pointerof(val).as(Void*), (data_ptr + pos).as(Void*), 16_u64, false)
            out_ptr[r] = val
            pos += 16_u64
            vb.append(true)
          end
          {% if O == UInt64 %}
            cur_ptr[r] = pos if update_cursors
          {% end %}
        end
        valid = vb.finish
        Decimal128Array.new(out_buf, row_count, valid, dt)
      rescue ex
        valid.try(&.release)
        vb.try(&.release)
        out_buf.release
        raise ex
      end
    end

    private def decode_interval(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : IntervalArray forall O
      bw = dt.primitive_byte_width.not_nil!
      out_buf = AlignedBuffer.allocate(row_count.to_i64 * bw, pool: pool, zero: false)
      vb : ValidityBitmapBuilder? = nil
      valid : ValidityBitmap? = nil
      begin
        vb = ValidityBitmapBuilder.new(row_count, pool: pool)
        dst = out_buf.data_ptr
        row_count.times do |r|
          pos = cur_ptr[r].to_u64
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            AlignedLibC.memset((dst + r.to_i64 * bw).as(Void*), 0, bw.to_u64)
            vb.append(false)
          else
            Intrinsics.memcpy((dst + r.to_i64 * bw).as(Void*), (data_ptr + pos).as(Void*), bw.to_u64, false)
            pos += bw.to_u64
            vb.append(true)
          end
          {% if O == UInt64 %}
            cur_ptr[r] = pos if update_cursors
          {% end %}
        end
        valid = vb.finish
        IntervalArray.new(out_buf, row_count, valid, dt)
      rescue ex
        valid.try(&.release)
        vb.try(&.release)
        out_buf.release
        raise ex
      end
    end

    private def decode_dictionary(
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : DictionaryArray forall O
      val_dt = dt.dict_value_type
      norm_dt = if dt.dict_index_type.kind.int32?
                  dt
                else
                  DataType.new(TypeKind::Dictionary, child_types: [DataType.int32, val_dt], keys_sorted: dt.keys_sorted?)
                end

      if val_dt.kind.utf8_view?
        return decode_dictionary_views(Utf8ViewArrayBuilder, data_ptr, cur_ptr, row_count, norm_dt, pool, update_cursors)
      elsif val_dt.kind.binary_view?
        return decode_dictionary_views(BinaryViewArrayBuilder, data_ptr, cur_ptr, row_count, norm_dt, pool, update_cursors)
      end

      raw_values = decode_column(data_ptr, cur_ptr, row_count, val_dt, pool, update_cursors)
      keys_buf : AlignedBuffer? = nil
      valid_bm : ValidityBitmap? = nil
      keys_arr : Int32Array? = nil
      begin
        keys_buf = AlignedBuffer.allocate(row_count.to_i64 * sizeof(Int32), pool: pool, zero: false)
        keys_ptr = keys_buf.as_ptr(Int32)
        if rv_valid = raw_values.validity
          row_count.times { |r| keys_ptr[r] = rv_valid.valid?(r) ? r.to_i32 : 0_i32 }
          valid_bm = rv_valid.retain
        else
          row_count.times { |r| keys_ptr[r] = r.to_i32 }
        end
        kb = keys_buf.not_nil!
        keys_buf = nil
        keys_arr = Int32Array.new(kb, row_count, valid_bm)
        valid_bm = nil
        DictionaryArray.new(keys_arr, raw_values, nil, norm_dt)
      rescue ex
        keys_arr.try(&.release)
        valid_bm.try(&.release)
        keys_buf.try(&.release)
        raw_values.release
        raise ex
      end
    end

    private def decode_dictionary_views(
      builder_type : B.class,
      data_ptr : Pointer(UInt8),
      cur_ptr : Pointer(O),
      row_count : Int32,
      norm_dt : DataType,
      pool : MemoryPool,
      update_cursors : Bool,
    ) : DictionaryArray forall B, O
      keys_buf : AlignedBuffer? = AlignedBuffer.allocate(row_count.to_i64 * sizeof(Int32), pool: pool, zero: false)
      vb : ValidityBitmapBuilder? = nil
      dict_builder : B? = nil
      valid_bm : ValidityBitmap? = nil
      keys_arr : Int32Array? = nil
      dict_values : ColumnArray? = nil
      begin
        vb = ValidityBitmapBuilder.new(row_count, pool: pool)
        dict_builder = B.new(Math.min(row_count, 256), pool: pool)
        keys_ptr = keys_buf.not_nil!.as_ptr(Int32)
        dict_map = Hash(Bytes, Int32).new
        next_id = 0_i32

        row_count.times do |r|
          pos = cur_ptr[r].to_u64
          tag = data_ptr[pos]
          pos += 1_u64
          if tag == 0_u8
            keys_ptr[r] = 0_i32
            vb.append(false)
          else
            len_u32 = 0_u32
            Intrinsics.memcpy(pointerof(len_u32).as(Void*), (data_ptr + pos).as(Void*), 4_u64, false)
            len = len_u32.to_i32
            pos += 4_u64
            bytes = Bytes.new(data_ptr + pos, len)
            pos += len.to_u64
            if existing = dict_map[bytes]?
              keys_ptr[r] = existing
            else
              id = next_id
              next_id += 1
              dict_map[bytes] = id
              dict_builder.append_bytes(bytes)
              keys_ptr[r] = id
            end
            vb.append(true)
          end
          {% if O == UInt64 %}
            cur_ptr[r] = pos if update_cursors
          {% end %}
        end

        valid_bm = vb.finish
        kb = keys_buf.not_nil!
        keys_buf = nil
        keys_arr = Int32Array.new(kb, row_count, valid_bm)
        valid_bm = nil
        dict_values = dict_builder.finish
        DictionaryArray.new(keys_arr, dict_values, nil, norm_dt)
      rescue ex
        dict_values.try(&.release)
        keys_arr.try(&.release)
        valid_bm.try(&.release)
        keys_buf.try(&.release)
        vb.try(&.release)
        dict_builder.try(&.release)
        raise ex
      end
    end
  end
end
