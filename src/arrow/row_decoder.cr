require "arrow-array"

module Arrow
  module RowEncoder
    # Reads cells written by `RowEncoder.encode`: tag `0`/`1`, little-endian fixed
    # width values, `UInt32` length prefixes.
    private struct CanonicalCells
      # Whether value bytes are stored inverted.
      def inverted? : Bool
        false
      end

      # Returns `true` if the cell at `p` is null; raises on an unknown tag.
      @[AlwaysInline]
      def null?(p : Pointer(UInt8)) : Bool
        tag = p[0]
        return false if tag == 1_u8
        raise Error.new("Corrupt encoded row: invalid cell tag 0x#{tag.to_s(16)}") unless tag == 0_u8
        true
      end

      @[AlwaysInline]
      def read(type : T.class, p : Pointer(UInt8)) : T forall T
        v = uninitialized T
        Intrinsics.memcpy(pointerof(v).as(Void*), p.as(Void*), sizeof(T).to_u64, false)
        v
      end

      # Yields the encoded payload start and the decoded length; returns the end of the cell.
      @[AlwaysInline]
      def bytes(p : Pointer(UInt8), limit : Pointer(UInt8), & : Pointer(UInt8), Int32 ->) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 4)
        len = read(UInt32, p)
        p += 4
        if len > Int32::MAX || len.to_i64 > limit - p
          raise Error.new("Corrupt encoded row: byte length #{len} exceeds the #{limit - p} bytes left in the row")
        end
        yield p, len.to_i32
        p + len
      end

      # Decodes list elements by yielding each element start; the block returns its end.
      @[AlwaysInline]
      def elements(p : Pointer(UInt8), limit : Pointer(UInt8), & : Pointer(UInt8) -> Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 4)
        count = read(UInt32, p)
        p += 4
        count.times { p = yield p }
        p
      end
    end

    # Reads cells written by `RowEncoder.encode_sortable` for one sort direction.
    private struct SortableCells
      @inv : UInt8
      @null_tag : UInt8

      def initialize(descending : Bool, nulls_first : Bool)
        @inv = descending ? 0xFF_u8 : 0x00_u8
        @null_tag = nulls_first ? 0x00_u8 : 0xFF_u8
      end

      # Whether value bytes are stored inverted.
      def inverted? : Bool
        @inv != 0_u8
      end

      @[AlwaysInline]
      def null?(p : Pointer(UInt8)) : Bool
        tag = p[0]
        return false if tag == 1_u8
        raise Error.new("Corrupt encoded row: invalid sortable cell tag 0x#{tag.to_s(16)}") unless tag == @null_tag
        true
      end

      # Big-endian, sign-flipped, optionally inverted value.
      @[AlwaysInline]
      def read(type : T.class, p : Pointer(UInt8)) : T forall T
        {% begin %}
          {% if T == Float16 %}
            u = read(UInt16, p)
            Float16.from_bits(u & 0x8000_u16 == 0 ? ~u : u ^ 0x8000_u16)
          {% elsif T == Int256 %}
            Int256.new(read(Int128, p), (read(UInt64, p + 16).to_u128 << 64) | read(UInt64, p + 24))
          {% elsif T == Float32 || T == Float64 %}
            {% bits = T == Float32 ? UInt32 : UInt64 %}
            sign = {{bits}}.new(1) << (sizeof(T) * 8 - 1)
            u = read({{bits}}, p)
            (u & sign == 0 ? ~u : u ^ sign).unsafe_as(T)
          {% elsif T == Int128 %}
            hi = read(Int64, p)
            lo = read(UInt64, p + 8)
            (hi.to_i128 << 64) | lo.to_i128
          {% elsif T == IntervalDayTime %}
            IntervalDayTime.new(read(Int32, p), read(Int32, p + 4))
          {% elsif T == IntervalMonthDayNano %}
            IntervalMonthDayNano.new(read(Int32, p), read(Int32, p + 4), read(Int64, p + 8))
          {% elsif T == Int8 || T == Int16 || T == Int32 || T == Int64 %}
            (read(U{{T}}, p) ^ (U{{T}}.new(1) << (sizeof(T) * 8 - 1))).unsafe_as(T)
          {% else %}
            v = uninitialized T
            Intrinsics.memcpy(pointerof(v).as(Void*), p.as(Void*), sizeof(T).to_u64, false)
            {% unless flag?(:big_endian) %}
              {% if T == UInt16 %}
                v = Intrinsics.bswap16(v)
              {% elsif T == UInt32 %}
                v = Intrinsics.bswap32(v)
              {% elsif T == UInt64 %}
                v = Intrinsics.bswap64(v)
              {% end %}
            {% end %}
            @inv == 0_u8 ? v : ~v
          {% end %}
        {% end %}
      end

      @[AlwaysInline]
      def bytes(p : Pointer(UInt8), limit : Pointer(UInt8), & : Pointer(UInt8), Int32 ->) : Pointer(UInt8)
        zero = @inv
        q = p
        escapes = 0_i64
        loop do
          # Zero bytes often come in runs, which need no search.
          unless q < limit && q.value == zero
            q = LibC.memchr(q.as(Void*), zero.to_i32, LibC::SizeT.new(limit - q)).as(Pointer(UInt8))
          end
          raise Error.new("Corrupt encoded row: unterminated byte string") if q.null? || limit - q < 2
          mark = q[1] ^ @inv
          break if mark == 0x00_u8
          raise Error.new("Corrupt encoded row: invalid byte escape") unless mark == 0xFF_u8
          escapes += 1
          q += 2
        end
        len = (q - p) - escapes
        raise Error.new("Corrupt encoded row: byte string of #{len} bytes is too long") if len > Int32::MAX
        yield p, len.to_i32
        q + 2
      end

      @[AlwaysInline]
      def copy_bytes(dst : Pointer(UInt8), src : Pointer(UInt8), len : Int32) : Nil
        inv = @inv
        done = 0
        while done < len
          if src[done] == inv
            dst[done] = 0_u8
            done += 1
            src += 1
            next
          end
          # Copy up to the next escaped zero byte, then skip its marker byte.
          hit = LibC.memchr((src + done).as(Void*), inv.to_i32, LibC::SizeT.new(len - done)).as(Pointer(UInt8))
          run = hit.null? ? len - done : (hit - (src + done)).to_i32 + 1
          if inv == 0_u8
            Intrinsics.memcpy((dst + done).as(Void*), (src + done).as(Void*), run.to_u64, false)
          else
            s = src + done
            d = dst + done
            run.times { |i| d[i] = ~s[i] }
          end
          done += run
          src += 1 unless hit.null?
        end
      end

      @[AlwaysInline]
      def elements(p : Pointer(UInt8), limit : Pointer(UInt8), & : Pointer(UInt8) -> Pointer(UInt8)) : Pointer(UInt8)
        loop do
          RowEncoder.check_room(p, limit, 1)
          mark = p[0] ^ @inv
          p += 1
          break if mark == 0x00_u8
          raise Error.new("Corrupt encoded row: invalid list element marker") unless mark == 0x01_u8
          p = yield p
        end
        p
      end
    end

    # :nodoc:
    @[AlwaysInline]
    def self.check_room(p : Pointer(UInt8), limit : Pointer(UInt8), needed : Int32) : Nil
      raise_truncated(limit - p, needed) if limit - p < needed
    end

    # :nodoc:
    @[NoInline]
    def self.raise_truncated(left : Int64, needed : Int32) : NoReturn
      raise Error.new("Corrupt encoded row: need #{needed} more bytes, only #{left} left in the row")
    end

    # Appends the cells of one column (or nested child). Every read is checked
    # against the end of its row.
    private abstract class CellDecoder
      # Decodes one cell starting at `p` and returns the position after it.
      abstract def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
      # Appends a null without reading a cell (children of a null struct).
      abstract def append_null : Nil
      # Appends a value nobody reads: the slot of the members a sparse union row does not
      # use. Unlike a null it also fits fields that are not nullable.
      abstract def append_filler : Nil
      abstract def finish : ColumnArray
      abstract def release : Nil

      # Column-major loop over `count` rows, instantiated per concrete decoder.
      # Row `r` starts at `cursors[r]` and ends at `offsets[r + 1]`. The end of each
      # cell is stored back into `cursors` unless this is the `last` column, which
      # must reach the end of the row when `exact`.
      def decode_rows(
        data : Pointer(UInt8),
        cursors : Pointer(UInt64),
        offsets : Pointer(UInt64),
        count : Int32,
        last : Bool,
        exact : Bool,
      ) : Nil
        leftover = 0_i64
        r = 0
        while r < count
          limit = data + offsets[r &+ 1]
          p = decode_cell(data + cursors[r], limit)
          if last
            leftover |= limit - p
          else
            cursors[r] = (p - data).to_u64
          end
          r &+= 1
        end
        raise_leftover if exact && leftover != 0
      end

      # `#decode_rows` for fixed-width cells: handles tags, cursors and validity one
      # 64-row word at a time. Yields the row and the position of its `width` value
      # bytes, or `nil` for a null cell. With *again* a row may be yielded a second time,
      # the first one with bytes that turn out to be no value.
      @[AlwaysInline]
      protected def decode_tagged_rows(
        cells : C,
        width : Int32,
        data : Pointer(UInt8),
        cursors : Pointer(UInt64),
        offsets : Pointer(UInt64),
        count : Int32,
        last : Bool,
        exact : Bool,
        pool : MemoryPool,
        again : Bool,
        & : Int32, Pointer(UInt8)? ->
      ) : ValidityBitmap? forall C
        bitmap : AlignedBuffer? = nil
        words = Pointer(UInt64).null
        leftover = 0_i64
        base = 0
        while base < count
          size = Math.min(64, count &- base)
          full = size == 64 ? UInt64::MAX : (1_u64 << size) &- 1_u64
          word = 0_u64
          stride = width &+ 1
          present = false
          if last && uniform_rows?(cursors, offsets, base, size, stride) &&
             (again || tagged_rows?(data + offsets[base], size, stride))
            # As long as one value for each row, which is what they hold unless a tag
            # tells otherwise.
            p = data + offsets[base]
            missing = 0_u8
            bit = 0
            while bit < size
              missing |= p[0] ^ 1_u8
              yield base &+ bit, p + 1
              p += stride
              bit &+= 1
            end
            present = missing == 0
          end
          if present
            word = full
          elsif last
            bit = 0
            while bit < size
              r = base &+ bit
              limit = data + offsets[r &+ 1]
              p = data + cursors[r]
              if limit - p > width && p[0] == 1_u8
                yield r, p + 1
                word |= 1_u64 << bit
                p += width &+ 1
              else
                check_null_cell(cells, width, p, limit)
                yield r, nil
                p += 1
              end
              leftover |= limit - p
              bit &+= 1
            end
          else
            bit = 0
            while bit < size
              r = base &+ bit
              limit = data + offsets[r &+ 1]
              p = data + cursors[r]
              if limit - p > width && p[0] == 1_u8
                yield r, p + 1
                word |= 1_u64 << bit
                p += width &+ 1
              else
                check_null_cell(cells, width, p, limit)
                yield r, nil
                p += 1
              end
              cursors[r] = (p - data).to_u64
              bit &+= 1
            end
          end
          if word != full && words.null?
            bitmap = AlignedBuffer.allocate(ValidityBitmap.words_for_bits(count).to_i64 * 8, pool: pool, zero: false)
            words = bitmap.as_ptr(UInt64)
            AlignedLibC.memset(words.as(Void*), 0xFF, (base >> 3).to_u64)
          end
          words[base >> 6] = word unless words.null?
          base &+= size
        end
        raise_leftover if exact && leftover != 0
        bitmap ? ValidityBitmap.new(bitmap, 0, count) : nil
      rescue ex
        bitmap.try(&.release)
        raise ex
      ensure
        Arrow.keep_alive(bitmap, words)
      end

      # Whether `size` rows from `base` have `stride` bytes each.
      @[AlwaysInline]
      private def uniform_rows?(cursors : Pointer(UInt64), offsets : Pointer(UInt64), base : Int32, size : Int32, stride : Int32) : Bool
        # Only a single column still reads its positions from the offsets.
        return false unless cursors == offsets
        other = 0_u64
        i = 0
        while i < size
          other |= (offsets[base &+ i &+ 1] &- offsets[base &+ i]) ^ stride.to_u64!
          i &+= 1
        end
        other == 0
      end

      # Whether each of `size` rows of `stride` bytes from `p` on has a value.
      @[AlwaysInline]
      private def tagged_rows?(p : Pointer(UInt8), size : Int32, stride : Int32) : Bool
        missing = 0_u8
        i = 0
        while i < size
          missing |= p[i &* stride] ^ 1_u8
          i &+= 1
        end
        missing == 0
      end

      # Raises unless the cell at `p` is a null.
      @[AlwaysInline]
      private def check_null_cell(cells : C, width : Int32, p : Pointer(UInt8), limit : Pointer(UInt8)) : Nil forall C
        RowEncoder.check_room(p, limit, 1)
        RowEncoder.check_room(p, limit, width + 1) unless cells.null?(p)
      end

      @[NoInline]
      protected def raise_leftover : NoReturn
        raise Error.new("Corrupt encoded row: bytes left after the last column")
      end
    end

    private class PrimitiveDecoder(T, F) < CellDecoder
      @values : TypedBufferBuilder(T)
      @validity : ValidityBitmapBuilder
      # Set by `#decode_rows` instead of the builders.
      @rows : {AlignedBuffer, ValidityBitmap?, Int32}?

      def initialize(@cells : F, @data_type : DataType, @capacity : Int32, @pool : MemoryPool)
        @values = TypedBufferBuilder(T).new(0, pool: @pool)
        @validity = ValidityBitmapBuilder.new(@capacity, pool: @pool)
      end

      def decode_rows(
        data : Pointer(UInt8),
        cursors : Pointer(UInt64),
        offsets : Pointer(UInt64),
        count : Int32,
        last : Bool,
        exact : Bool,
      ) : Nil
        cells = @cells
        buffer = AlignedBuffer.allocate(count.to_i64 * sizeof(T), pool: @pool, zero: false)
        values = buffer.as_ptr(T)
        begin
          validity = decode_tagged_rows(cells, sizeof(T), data, cursors, offsets, count, last, exact, @pool, again: true) do |r, p|
            values[r] = p ? cells.read(T, p) : T.zero
          end
        rescue ex
          buffer.release
          raise ex
        end
        @rows = {buffer, validity, count}
      end

      @[AlwaysInline]
      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        RowEncoder.check_room(p, limit, 1 + sizeof(T))
        append_value(@cells.read(T, p + 1))
        @validity.append(true)
        p + 1 + sizeof(T)
      end

      @[AlwaysInline]
      def append_null : Nil
        append_value(T.zero)
        @validity.append(false)
      end

      def append_filler : Nil
        append_value(T.zero)
        @validity.append(true)
      end

      @[AlwaysInline]
      private def append_value(value : T) : Nil
        # Nested children reserve their first block here, top-level columns never do.
        @values.ensure_capacity(@capacity) if @values.capacity == 0
        @values.append(value)
      end

      def finish : ColumnArray
        validity : ValidityBitmap? = nil
        if rows = @rows
          @rows = nil
          values, validity, len = rows
        else
          len = @values.length
          values = @values.finish
        end
        begin
          validity ||= @validity.finish
          {% if T == Int128 %}
            Decimal128Array.new(values, len, validity, @data_type)
          {% elsif T == IntervalDayTime || T == IntervalMonthDayNano %}
            IntervalArray.new(values, len, validity, @data_type)
          {% elsif T == Int32 %}
            if @data_type.kind.interval?
              IntervalArray.new(values, len, validity, @data_type)
            else
              PrimitiveArray(T).new(values, len, validity, @data_type)
            end
          {% else %}
            PrimitiveArray(T).new(values, len, validity, @data_type)
          {% end %}
        rescue ex
          validity.try(&.release)
          values.release
          raise ex
        end
      end

      def release : Nil
        if rows = @rows
          @rows = nil
          rows[0].release
          rows[1].try(&.release)
        end
        @values.release
        @validity.release
      end
    end

    private class BooleanDecoder(F) < CellDecoder
      # The value bits: `ValidityBitmapBuilder` reads "no buffer" as all `true`.
      @values : ValidityBitmapBuilder
      @validity : ValidityBitmapBuilder
      # Set by `#decode_rows` instead of the builders.
      @rows : {ValidityBitmap, ValidityBitmap?, Int32}?

      def initialize(@cells : F, capacity : Int32, @pool : MemoryPool)
        @values = ValidityBitmapBuilder.new(capacity, pool: @pool)
        @validity = ValidityBitmapBuilder.new(capacity, pool: @pool)
      end

      def decode_rows(
        data : Pointer(UInt8),
        cursors : Pointer(UInt64),
        offsets : Pointer(UInt64),
        count : Int32,
        last : Bool,
        exact : Bool,
      ) : Nil
        cells = @cells
        buffer = AlignedBuffer.allocate(ValidityBitmap.words_for_bits(count).to_i64 * 8, pool: @pool, zero: true)
        bits = buffer.data_ptr
        begin
          validity = decode_tagged_rows(cells, 1, data, cursors, offsets, count, last, exact, @pool, again: false) do |r, p|
            if p
              v = cells.read(UInt8, p)
              raise_bad_boolean(v) if v > 1_u8
              bits[r >> 3] |= v << (r & 7)
            end
          end
        rescue ex
          buffer.release
          raise ex
        end
        @rows = {ValidityBitmap.new(buffer, 0, count), validity, count}
      end

      @[NoInline]
      private def raise_bad_boolean(value : UInt8) : NoReturn
        raise Error.new("Corrupt encoded row: invalid boolean byte #{value}")
      end

      @[AlwaysInline]
      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        RowEncoder.check_room(p, limit, 2)
        v = @cells.read(UInt8, p + 1)
        raise_bad_boolean(v) if v > 1_u8
        @values.append(v == 1_u8)
        @validity.append(true)
        p + 2
      end

      @[AlwaysInline]
      def append_null : Nil
        @values.append(false)
        @validity.append(false)
      end

      def append_filler : Nil
        @values.append(false)
        @validity.append(true)
      end

      def finish : ColumnArray
        validity : ValidityBitmap? = nil
        if rows = @rows
          @rows = nil
          values, validity, len = rows
        else
          len = @values.length
          values = @values.finish || ValidityBitmap.new_filled(len, true, pool: @pool)
        end
        begin
          validity ||= @validity.finish
          BooleanArray.new(values, validity, len)
        rescue ex
          validity.try(&.release)
          values.release
          raise ex
        end
      end

      def release : Nil
        if rows = @rows
          @rows = nil
          rows[0].release
          rows[1].try(&.release)
        end
        @values.release
        @validity.release
      end
    end

    private class NullDecoder(F) < CellDecoder
      @length = 0

      def initialize(@cells : F)
      end

      @[AlwaysInline]
      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        raise Error.new("Corrupt encoded row: value cell in a Null column") unless @cells.null?(p)
        append_null
        p + 1
      end

      @[AlwaysInline]
      def append_null : Nil
        raise Error.new("Decoded column exceeds #{Int32::MAX} elements") if @length == Int32::MAX
        @length += 1
      end

      def append_filler : Nil
        append_null
      end

      def finish : ColumnArray
        NullColumnArray.new(@length)
      end

      def release : Nil
      end
    end

    private class ViewDecoder(B, F) < CellDecoder
      @builder : B
      @scratch : Bytes = Bytes.empty

      def initialize(@cells : F, capacity : Int32, pool : MemoryPool)
        @builder = B.new(capacity, pool: pool)
      end

      @[AlwaysInline]
      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        @cells.bytes(p + 1, limit) do |src, len|
          {% if F == CanonicalCells %}
            @builder.append_bytes(Bytes.new(src, len))
          {% elsif B == Utf8ViewArrayBuilder %}
            @builder.append_with_bytes(len) { |dst| @cells.copy_bytes(dst, src, len) }
          {% else %}
            @scratch = Bytes.new(Math.max(len, 64)) if @scratch.size < len
            @cells.copy_bytes(@scratch.to_unsafe, src, len)
            @builder.append_bytes(@scratch[0, len])
          {% end %}
        end
      end

      @[AlwaysInline]
      def append_null : Nil
        @builder.append_null
      end

      def append_filler : Nil
        @builder.append_bytes(Bytes.empty)
      end

      def finish : ColumnArray
        @builder.finish
      end

      def release : Nil
        @builder.release
      end
    end

    # Rebuilds a dictionary column. View values are deduplicated by their encoded
    # bytes; other values get one dictionary entry per non-null cell.
    private class DictionaryDecoder(F) < CellDecoder
      @keys : TypedBufferBuilder(Int32)
      @validity : ValidityBitmapBuilder
      @seen : Hash(Bytes, Int32)?
      @next_key = 0

      def initialize(@cells : F, @values : CellDecoder, @data_type : DataType, capacity : Int32, pool : MemoryPool)
        @keys = TypedBufferBuilder(Int32).new(capacity, pool: pool)
        @validity = ValidityBitmapBuilder.new(capacity, pool: pool)
        kind = @data_type.dict_value_type.kind
        @seen = Hash(Bytes, Int32).new if kind.utf8_view? || kind.binary_view?
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        if seen = @seen
          payload = Pointer(UInt8).null
          cell_end = @cells.bytes(p + 1, limit) { |src, _| payload = src }
          encoded = encoded_slice(payload, cell_end)
          if key = seen[encoded]?
            append_key(key)
            return cell_end
          end
          seen[encoded] = @next_key
        end
        cell_end = @values.decode_cell(p, limit)
        append_key(@next_key)
        @next_key += 1
        cell_end
      end

      private def encoded_slice(from : Pointer(UInt8), to : Pointer(UInt8)) : Bytes
        raise Error.new("Corrupt encoded row: cell of #{to - from} bytes is too long") if to - from > Int32::MAX
        Bytes.new(from, (to - from).to_i32)
      end

      private def append_key(key : Int32) : Nil
        @keys.append(key)
        @validity.append(true)
      end

      def append_null : Nil
        @keys.append(0)
        @validity.append(false)
      end

      def append_filler : Nil
        if @next_key == 0
          @values.append_filler
          @next_key = 1
        end
        append_key(0)
      end

      def finish : ColumnArray
        len = @keys.length
        keys_buf : AlignedBuffer? = @keys.finish
        validity : ValidityBitmap? = nil
        keys : Int32Array? = nil
        values : ColumnArray? = nil
        begin
          validity = @validity.finish
          keys = Int32Array.new(keys_buf.not_nil!, len, validity)
          keys_buf = validity = nil
          values = @values.finish
          DictionaryArray.new(keys, values, nil, @data_type)
        rescue ex
          values.try(&.release)
          keys.try(&.release)
          validity.try(&.release)
          keys_buf.try(&.release)
          raise ex
        end
      end

      def release : Nil
        @keys.release
        @validity.release
        @values.release
      end
    end

    private class FixedSizeBinaryDecoder(F) < CellDecoder
      @values : BufferBuilder
      @validity : ValidityBitmapBuilder
      @width : Int32
      @length = 0
      @padding : Bytes

      def initialize(@cells : F, @data_type : DataType, @inverted : Bool, pool : MemoryPool)
        @width = @data_type.fixed_byte_width
        # `#finish` restores inverted bytes in one go.
        @padding = Bytes.new(@width, @inverted ? 0xFF_u8 : 0x00_u8)
        @values = BufferBuilder.new(0, pool: pool)
        @validity = ValidityBitmapBuilder.new(0, pool: pool)
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        p += 1
        RowEncoder.check_room(p, limit, @width)
        append(Bytes.new(p, @width), true)
        p + @width
      end

      def append_null : Nil
        append(@padding, false)
      end

      def append_filler : Nil
        append(@padding, true)
      end

      private def append(value : Bytes, valid : Bool) : Nil
        raise Error.new("Decoded column exceeds #{Int32::MAX} elements") if @length == Int32::MAX
        @values.append(value)
        @validity.append(valid)
        @length += 1
      end

      def finish : ColumnArray
        values = @values.finish
        validity : ValidityBitmap? = nil
        begin
          if @inverted
            bytes = values.data_ptr
            (@length.to_i64 * @width).times { |i| bytes[i] = ~bytes[i] }
          end
          validity = @validity.finish
          FixedSizeBinaryArray.new(values, @length, validity, @data_type)
        rescue ex
          validity.try(&.release)
          values.release
          raise ex
        end
      end

      def release : Nil
        @values.release
        @validity.release
      end
    end

    # Decodes list and list view cells, and map cells as lists of their entry structs.
    private class ListDecoder(F) < CellDecoder
      @offsets : TypedBufferBuilder(Int32)
      @validity : ValidityBitmapBuilder
      @child_length = 0

      def initialize(@cells : F, @child : CellDecoder, @data_type : DataType, capacity : Int32, pool : MemoryPool)
        @offsets = TypedBufferBuilder(Int32).new(capacity + (capacity < Int32::MAX ? 1 : 0), pool: pool)
        @validity = ValidityBitmapBuilder.new(capacity, pool: pool)
        @offsets.append(0)
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        p = @cells.elements(p + 1, limit) do |q|
          raise Error.new("Decoded lists hold more than #{Int32::MAX} elements") if @child_length == Int32::MAX
          @child_length += 1
          @child.decode_cell(q, limit)
        end
        @offsets.append(@child_length)
        @validity.append(true)
        p
      end

      def append_null : Nil
        @offsets.append(@child_length)
        @validity.append(false)
      end

      def append_filler : Nil
        @offsets.append(@child_length)
        @validity.append(true)
      end

      def finish : ColumnArray
        len = @offsets.length - 1
        offsets = @offsets.finish
        validity : ValidityBitmap? = nil
        child : ColumnArray? = nil
        begin
          validity = @validity.finish
          child = @child.finish
          if @data_type.list_view?
            list_view(offsets, child, len, validity)
          elsif @data_type.map?
            MapArray.new(offsets, child.as(StructArray), len, validity, 0, @data_type)
          else
            ListArray.new(offsets, child, len, validity, 0, @data_type)
          end
        rescue ex
          child.try(&.release)
          validity.try(&.release)
          offsets.release
          raise ex
        end
      end

      private def list_view(offsets : AlignedBuffer, child : ColumnArray, len : Int32, validity : ValidityBitmap?) : ColumnArray
        sizes = AlignedBuffer.allocate(len.to_i64 * sizeof(Int32), pool: offsets.pool, zero: false)
        begin
          starts = offsets.as_ptr(Int32)
          target = sizes.as_ptr(Int32)
          len.times { |i| target[i] = starts[i + 1] - starts[i] }
          ListViewArray.new(offsets, sizes, child, len, validity, @data_type)
        rescue ex
          sizes.release
          raise ex
        end
      end

      def release : Nil
        @offsets.release
        @validity.release
        @child.release
      end
    end

    private class FixedSizeListDecoder(F) < CellDecoder
      @validity : ValidityBitmapBuilder
      @length = 0
      @size : Int32

      def initialize(@cells : F, @child : CellDecoder, @data_type : DataType, pool : MemoryPool)
        @size = @data_type.fixed_list_size
        @validity = ValidityBitmapBuilder.new(0, pool: pool)
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        p += 1
        append(true)
        @size.times { p = @child.decode_cell(p, limit) }
        p
      end

      def append_null : Nil
        append(false)
        @size.times { @child.append_null }
      end

      def append_filler : Nil
        append(true)
        @size.times { @child.append_filler }
      end

      private def append(valid : Bool) : Nil
        if (@length.to_i64 + 1) * Math.max(@size, 1) > Int32::MAX
          raise Error.new("Decoded lists hold more than #{Int32::MAX} elements")
        end
        @validity.append(valid)
        @length += 1
      end

      def finish : ColumnArray
        validity : ValidityBitmap? = nil
        child : ColumnArray? = nil
        begin
          validity = @validity.finish
          child = @child.finish
          FixedSizeListArray.new(child, @size, @length, validity, @data_type)
        rescue ex
          child.try(&.release)
          validity.try(&.release)
          raise ex
        end
      end

      def release : Nil
        @validity.release
        @child.release
      end
    end

    # Rebuilds a union in the mode of its type. A null row becomes a null of the first
    # member that may be null.
    private class UnionDecoder(F) < CellDecoder
      @ids : Array(Int8)
      @type_ids : TypedBufferBuilder(Int8)
      @offsets : TypedBufferBuilder(Int32)?
      @lengths : Array(Int32)
      @null_member : Int32
      @length = 0

      def initialize(@cells : F, @members : Array(CellDecoder), @data_type : DataType, @inverted : Bool, pool : MemoryPool)
        ids = @data_type.union_type_ids
        raise TypeError.new("Union without type ids: #{@data_type}") unless ids && ids.size == @members.size
        @ids = ids
        @lengths = Array(Int32).new(ids.size, 0)
        @null_member = @data_type.child_fields.try(&.index(&.nullable?)) || 0
        @type_ids = TypedBufferBuilder(Int8).new(0, pool: pool)
        @offsets = TypedBufferBuilder(Int32).new(0, pool: pool) if @data_type.union_mode.try(&.dense?)
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        RowEncoder.check_room(p, limit, 2)
        id = (@inverted ? ~p[1] : p[1]).to_i8!
        member = @ids.index(id)
        raise Error.new("Corrupt encoded row: type id #{id} is not a member of #{@data_type}") unless member
        append(member)
        @members[member].decode_cell(p + 2, limit)
      end

      def append_null : Nil
        raise Error.new("Corrupt encoded row: null in the empty union #{@data_type}") if @members.empty?
        append(@null_member)
        @members[@null_member].append_null
      end

      def append_filler : Nil
        raise Error.new("Corrupt encoded row: value in the empty union #{@data_type}") if @members.empty?
        append(0)
        @members[0].append_filler
      end

      # Appends the type id and offset of a row; its value is up to the caller.
      private def append(member : Int32) : Nil
        raise Error.new("Decoded column exceeds #{Int32::MAX} elements") if @length == Int32::MAX
        @type_ids.append(@ids[member])
        if offsets = @offsets
          offsets.append(@lengths[member])
          @lengths[member] += 1
        else
          @members.each_with_index { |other, i| other.append_filler unless i == member }
        end
        @length += 1
      end

      def finish : ColumnArray
        children = Array(ColumnArray).new(@members.size)
        type_ids = @type_ids.finish
        offsets : AlignedBuffer? = nil
        begin
          offsets = @offsets.try(&.finish)
          @members.each { |member| children << member.finish }
          UnionArray.new(type_ids, children, @length, @data_type, offsets)
        rescue ex
          children.each(&.release)
          offsets.try(&.release)
          type_ids.release
          raise ex
        end
      end

      def release : Nil
        @type_ids.release
        @offsets.try(&.release)
        @members.each(&.release)
      end
    end

    # Rebuilds runs: a cell with the same bytes as the one before it extends its run.
    private class RunEndDecoder(F) < CellDecoder
      @ends : TypedBufferBuilder(Int64)
      @length = 0
      @last = Pointer(UInt8).null
      @last_size = 0_i64
      @last_filler : Bool? = nil

      def initialize(@cells : F, @values : CellDecoder, @data_type : DataType, @pool : MemoryPool)
        @ends = TypedBufferBuilder(Int64).new(0, pool: @pool)
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        size = @last_size
        # No cell is a prefix of another one, so equal bytes are an equal cell.
        if size > 0 && size <= limit - p && AlignedLibC.memcmp(p.as(Void*), @last.as(Void*), size.to_u64) == 0
          extend_run
          return p + size
        end
        stop = @values.decode_cell(p, limit)
        start_run
        @last = p
        @last_size = stop - p
        stop
      end

      def append_null : Nil
        append_made_up(false)
      end

      def append_filler : Nil
        append_made_up(true)
      end

      private def append_made_up(filler : Bool) : Nil
        return extend_run if @last_filler == filler
        filler ? @values.append_filler : @values.append_null
        start_run
        @last_filler = filler
      end

      private def start_run : Nil
        grow
        @ends.append(@length.to_i64)
        @last_size = 0_i64
        @last_filler = nil
      end

      private def extend_run : Nil
        grow
        @ends.unsafe_put(@ends.size - 1, @length.to_i64)
      end

      private def grow : Nil
        raise Error.new("Decoded column exceeds #{Int32::MAX} elements") if @length == Int32::MAX
        @length += 1
      end

      def finish : ColumnArray
        run_ends : ColumnArray? = nil
        values : ColumnArray? = nil
        begin
          run_ends = case @data_type.run_end_type.kind
                     when .int16? then narrow_ends(Int16)
                     when .int32? then narrow_ends(Int32)
                     else              narrow_ends(Int64)
                     end
          values = @values.finish
          RunEndEncodedArray.new(run_ends, values, @length, 0, @data_type)
        rescue ex
          values.try(&.release)
          run_ends.try(&.release)
          raise ex
        end
      end

      private def narrow_ends(type : T.class) : ColumnArray forall T
        if @length > T::MAX
          raise Error.new("#{@length} decoded rows do not fit the #{@data_type.run_end_type} run ends of #{@data_type}")
        end
        count = @ends.size
        buffer = AlignedBuffer.allocate(count.to_i64 * sizeof(T), pool: @pool, zero: false)
        begin
          count.times { |i| buffer.as_ptr(T)[i] = T.new!(@ends.unsafe_fetch(i)) }
          PrimitiveArray(T).new(buffer, count, nil, @data_type.run_end_type).as(ColumnArray)
        rescue ex
          buffer.release
          raise ex
        end
      end

      def release : Nil
        @ends.release
        @values.release
      end
    end

    private class StructDecoder(F) < CellDecoder
      @length = 0
      @validity : ValidityBitmapBuilder

      def initialize(
        @cells : F,
        @names : Array(String),
        @children : Array(CellDecoder),
        @data_type : DataType?,
        capacity : Int32,
        pool : MemoryPool,
      )
        @validity = ValidityBitmapBuilder.new(capacity, pool: pool)
      end

      def decode_cell(p : Pointer(UInt8), limit : Pointer(UInt8)) : Pointer(UInt8)
        RowEncoder.check_room(p, limit, 1)
        if @cells.null?(p)
          append_null
          return p + 1
        end
        p += 1
        @children.each { |child| p = child.decode_cell(p, limit) }
        append_validity(true)
        p
      end

      def append_null : Nil
        @children.each(&.append_null)
        append_validity(false)
      end

      def append_filler : Nil
        @children.each(&.append_filler)
        append_validity(true)
      end

      private def append_validity(valid : Bool) : Nil
        raise Error.new("Decoded column exceeds #{Int32::MAX} elements") if @length == Int32::MAX
        @validity.append(valid)
        @length += 1
      end

      def finish : ColumnArray
        validity : ValidityBitmap? = nil
        children = Array(ColumnArray).new(@children.size)
        begin
          validity = @validity.finish
          @children.each { |child| children << child.finish }
          StructArray.new(@names, children, @length, validity, @data_type)
        rescue ex
          children.each(&.release)
          validity.try(&.release)
          raise ex
        end
      end

      def release : Nil
        @validity.release
        @children.each(&.release)
      end
    end

    # Decodes rows produced by `RowEncoder.encode` back into one `ColumnArray` per
    # entry of `data_types`.
    #
    # Every offset, tag and length is checked against the extent of its row and of
    # `rows.data`, so damaged input raises `Arrow::Error` instead of reading out of
    # bounds. UTF-8 validity and decimal precision are not re-validated.
    #
    # Values round-trip, their representation may not: constant columns come back as
    # plain columns, dictionaries and runs are rebuilt, floats are normalized and null
    # union rows belong to the first member that may be null.
    #
    # ```
    # rows = Arrow::RowEncoder.encode(columns, n, pool: pool)
    # copy = Arrow::RowEncoder.decode(rows, columns.map(&.data_type), pool: pool)
    # ```
    def decode(rows : EncodedRows, data_types : Array(DataType), pool : MemoryPool = MemoryPool.default) : Array(ColumnArray)
      decode_checked(*row_extents(rows), data_types, pool, exact: true) do |dt, _, capacity|
        cell_decoder(CanonicalCells.new, dt, capacity, pool)
      end
    ensure
      Arrow.keep_alive(rows)
    end

    # Bounds-checked `.decode` of rows kept outside an `EncodedRows`, for example
    # read back from disk. Row `i` is `data[offsets[i]...offsets[i + 1]]`, so
    # `offsets` has one entry more than there are rows.
    def decode(
      data : Bytes,
      offsets : Slice(UInt64) | Slice(UInt32),
      data_types : Array(DataType),
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      decode_checked(data.to_unsafe, data.size.to_i64, offsets, data_types, pool, exact: true) do |dt, _, capacity|
        cell_decoder(CanonicalCells.new, dt, capacity, pool)
      end
    end

    # Decodes rows produced by `RowEncoder.encode_sortable`. `data_types`,
    # `descending` and `nulls_first` must be the ones the rows were encoded with.
    # Bounds-checked like `.decode`.
    #
    # ```
    # rows = Arrow::RowEncoder.encode_sortable(columns, n, descending: [true], pool: pool)
    # copy = Arrow::RowEncoder.decode_sortable(rows, columns.map(&.data_type), descending: [true], pool: pool)
    # ```
    def decode_sortable(
      rows : EncodedRows,
      data_types : Array(DataType),
      descending : Array(Bool)? = nil,
      nulls_first : Array(Bool)? = nil,
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      validate_sort_options(data_types.size, descending, nulls_first)
      decode_checked(*row_extents(rows), data_types, pool, exact: true) do |dt, ci, capacity|
        cell_decoder(SortableCells.new(sort_option(descending, ci), sort_option(nulls_first, ci)), dt, capacity, pool)
      end
    ensure
      Arrow.keep_alive(rows)
    end

    # `.decode_sortable` for rows kept outside an `EncodedRows`.
    def decode_sortable(
      data : Bytes,
      offsets : Slice(UInt64) | Slice(UInt32),
      data_types : Array(DataType),
      descending : Array(Bool)? = nil,
      nulls_first : Array(Bool)? = nil,
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      validate_sort_options(data_types.size, descending, nulls_first)
      decode_checked(data.to_unsafe, data.size.to_i64, offsets, data_types, pool, exact: true) do |dt, ci, capacity|
        cell_decoder(SortableCells.new(sort_option(descending, ci), sort_option(nulls_first, ci)), dt, capacity, pool)
      end
    end

    # Decodes canonical rows from raw pointers.
    #
    # UNSAFE: `offsets_ptr` must point to `row_count + 1` readable offsets, all of
    # them inside the memory at `data_ptr`; neither can be verified here. Cells are
    # checked against the extent of their row only. Use `.decode` with an
    # `EncodedRows` or slices whenever the sizes are known.
    def unsafe_decode(
      data_ptr : Pointer(UInt8),
      offsets_ptr : Pointer(UInt64) | Pointer(UInt32),
      row_count : Int32,
      data_types : Array(DataType),
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      raise ArgumentError.new("Negative row_count: #{row_count}") if row_count < 0
      raise ArgumentError.new("row_count #{row_count} is too large") if row_count == Int32::MAX
      return [] of ColumnArray if data_types.empty?
      if row_count == 0
        empty = uninitialized UInt64[1]
        empty[0] = 0_u64
        return decode(Bytes.empty, empty.to_slice, data_types, pool)
      end
      # A trailing part of each row may be ignored: callers decode key prefixes.
      decode_checked(data_ptr, Int64::MAX, offsets_ptr.to_slice(row_count + 1), data_types, pool, exact: false) do |dt, _, capacity|
        cell_decoder(CanonicalCells.new, dt, capacity, pool)
      end
    end

    # Former name of `.unsafe_decode`.
    @[Deprecated("Use `RowEncoder.decode(rows, data_types)` (bounds-checked) or `RowEncoder.unsafe_decode`")]
    def decode(
      data_ptr : Pointer(UInt8),
      offsets_ptr : Pointer(UInt64) | Pointer(UInt32),
      row_count : Int32,
      data_types : Array(DataType),
      pool : MemoryPool = MemoryPool.default,
    ) : Array(ColumnArray)
      unsafe_decode(data_ptr, offsets_ptr, row_count, data_types, pool)
    end

    private def row_extents(rows : EncodedRows) : {Pointer(UInt8), Int64, Slice(UInt64)}
      count = rows.row_count
      raise Error.new("Cannot decode released EncodedRows") if rows.data.released? || rows.offsets.released?
      raise ArgumentError.new("Negative row_count: #{count}") if count < 0
      raise ArgumentError.new("row_count #{count} is too large") if count == Int32::MAX
      if rows.offsets.byte_length // sizeof(UInt64) <= count
        raise Error.new("EncodedRows offsets hold #{rows.offsets.byte_length} bytes, too few for #{count} rows")
      end
      {rows.data.data_ptr, rows.data.byte_length, Slice(UInt64).new(rows.offsets_ptr, count + 1, read_only: true)}
    end

    private def sort_option(options : Array(Bool)?, column : Int32) : Bool
      options ? options[column] : false
    end

    private def validate_sort_options(columns : Int32, descending : Array(Bool)?, nulls_first : Array(Bool)?) : Nil
      if (desc = descending) && desc.size != columns
        raise ArgumentError.new("descending size (#{desc.size}) != columns size (#{columns})")
      end
      if (nf = nulls_first) && nf.size != columns
        raise ArgumentError.new("nulls_first size (#{nf.size}) != columns size (#{columns})")
      end
    end

    # Validates `offsets` against `data_length`, then decodes column by column.
    # The block builds the decoder for a data type, column index and row capacity.
    private def decode_checked(
      data : Pointer(UInt8),
      data_length : Int64,
      offsets : Slice(O),
      data_types : Array(DataType),
      pool : MemoryPool,
      exact : Bool,
      & : DataType, Int32, Int32 -> CellDecoder
    ) : Array(ColumnArray) forall O
      raise ArgumentError.new("Row offsets must have at least one entry") if offsets.empty?
      count = offsets.size - 1
      first = offsets[0].to_u64
      total = offsets[count].to_u64
      op = offsets.to_unsafe
      descents = O.zero
      i = 0
      while i < count
        descents |= op[i] > op[i &+ 1] ? O.new(1) : O.new(0)
        i &+= 1
      end
      unless descents == 0 && total <= data_length
        raise Error.new("Corrupt encoded rows: offsets are not ascending within #{data_length} data bytes")
      end
      if exact && data_types.empty? && total != first
        raise Error.new("Encoded rows hold #{total - first} bytes but no column types were given")
      end

      columns = Array(ColumnArray).new(data_types.size)
      return columns if data_types.empty?
      wide : AlignedBuffer? = nil
      cursors : AlignedBuffer? = nil
      begin
        if offsets.is_a?(Slice(UInt64))
          ends = offsets.to_unsafe
        else
          wide = AlignedBuffer.allocate(offsets.size.to_i64 * sizeof(UInt64), pool: pool, zero: false)
          ends = wide.as_ptr(UInt64)
          offsets.each_with_index { |offset, row| ends[row] = offset.to_u64 }
        end
        starts = ends
        if data_types.size > 1
          cursors = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt64), pool: pool, zero: false)
          starts = cursors.as_ptr(UInt64)
          AlignedLibC.memcpy(starts.as(Void*), ends.as(Void*), (count.to_i64 * sizeof(UInt64)).to_u64)
        end
        data_types.each_with_index do |dt, ci|
          decoder = yield dt, ci, count
          begin
            decoder.decode_rows(data, starts, ends, count, ci == data_types.size - 1, exact)
            columns << decoder.finish
          ensure
            decoder.release
          end
        end
        columns
      rescue ex
        columns.each(&.release)
        # Builders report a column past Int32::MAX elements with the stdlib error.
        raise ex.is_a?(OverflowError) ? Error.new("Decoded column is too large: #{ex.message}", cause: ex) : ex
      ensure
        cursors.try(&.release)
        wide.try(&.release)
      end
    ensure
      Arrow.keep_alive(wide, cursors)
    end

    # The type decoded columns report: dictionaries always get `Int32` indices.
    private def decoded_type(dt : DataType) : DataType
      if dt.dictionary?
        types = [DataType.int32, decoded_type(dt.dict_value_type)]
        return DataType.new(TypeKind::Dictionary, child_types: types, keys_sorted: dt.keys_sorted?)
      end
      return dt unless fields = dt.child_fields
      decoded = fields.map do |field|
        Field.new(field.name, decoded_type(field.data_type).as(DataType), nullable: field.nullable?, metadata: field.metadata)
      end
      case dt.kind
      when .list?            then DataType.list(decoded[0])
      when .list_view?       then DataType.list_view(decoded[0])
      when .fixed_size_list? then DataType.fixed_size_list(decoded[0], dt.fixed_list_size)
      when .struct?          then DataType.struct_type(decoded)
      when .map?             then DataType.map(decoded[0], decoded[1], keys_sorted: dt.keys_sorted?)
      when .union?           then DataType.union(decoded, dt.union_mode || UnionMode::Sparse, dt.union_type_ids)
      when .run_end_encoded? then DataType.run_end_encoded(decoded.last, dt.run_end_type)
      else                        dt
      end
    end

    private def cell_decoder(cells : F, dt : DataType, capacity : Int32, pool : MemoryPool) : CellDecoder forall F
      case dt.kind
      when .int8?                                                            then PrimitiveDecoder(Int8, F).new(cells, dt, capacity, pool)
      when .int16?                                                           then PrimitiveDecoder(Int16, F).new(cells, dt, capacity, pool)
      when .int32?, .date32?, .time32?, .decimal32?                          then PrimitiveDecoder(Int32, F).new(cells, dt, capacity, pool)
      when .int64?, .timestamp?, .duration?, .date64?, .time64?, .decimal64? then PrimitiveDecoder(Int64, F).new(cells, dt, capacity, pool)
      when .uint8?                                                           then PrimitiveDecoder(UInt8, F).new(cells, dt, capacity, pool)
      when .uint16?                                                          then PrimitiveDecoder(UInt16, F).new(cells, dt, capacity, pool)
      when .uint32?                                                          then PrimitiveDecoder(UInt32, F).new(cells, dt, capacity, pool)
      when .uint64?                                                          then PrimitiveDecoder(UInt64, F).new(cells, dt, capacity, pool)
      when .float16?                                                         then PrimitiveDecoder(Float16, F).new(cells, dt, capacity, pool)
      when .float32?                                                         then PrimitiveDecoder(Float32, F).new(cells, dt, capacity, pool)
      when .float64?                                                         then PrimitiveDecoder(Float64, F).new(cells, dt, capacity, pool)
      when .decimal128?                                                      then PrimitiveDecoder(Int128, F).new(cells, dt, capacity, pool)
      when .decimal256?                                                      then PrimitiveDecoder(Int256, F).new(cells, dt, capacity, pool)
      when .fixed_size_binary?                                               then FixedSizeBinaryDecoder(F).new(cells, dt, cells.inverted?, pool)
      when .boolean?                                                         then BooleanDecoder(F).new(cells, capacity, pool)
      when .null?                                                            then NullDecoder(F).new(cells)
      when .utf8_view?                                                       then ViewDecoder(Utf8ViewArrayBuilder, F).new(cells, capacity, pool)
      when .binary_view?                                                     then ViewDecoder(BinaryViewArrayBuilder, F).new(cells, capacity, pool)
      when .interval?
        case dt.interval_unit
        when IntervalUnit::YearMonth then PrimitiveDecoder(Int32, F).new(cells, dt, capacity, pool)
        when IntervalUnit::DayTime   then PrimitiveDecoder(IntervalDayTime, F).new(cells, dt, capacity, pool)
        else                              PrimitiveDecoder(IntervalMonthDayNano, F).new(cells, dt, capacity, pool)
        end
      when .dictionary?
        values = cell_decoder(cells, dt.dict_value_type, Math.min(capacity, 256), pool)
        guard_children([values]) { DictionaryDecoder(F).new(cells, values, decoded_type(dt), capacity, pool) }
      when .list?, .list_view?
        child = cell_decoder(cells, dt.list_element_type, capacity, pool)
        guard_children([child]) { ListDecoder(F).new(cells, child, decoded_type(dt), capacity, pool) }
      when .fixed_size_list?
        child = cell_decoder(cells, dt.list_element_type, 0, pool)
        guard_children([child]) { FixedSizeListDecoder(F).new(cells, child, decoded_type(dt), pool) }
      when .union?
        members = Array(CellDecoder).new
        guard_children(members) do
          dt.child_types.try(&.each { |type| members << cell_decoder(cells, type, 0, pool) })
          UnionDecoder(F).new(cells, members, decoded_type(dt), cells.inverted?, pool)
        end
      when .run_end_encoded?
        values = cell_decoder(cells, dt.run_value_type, 0, pool)
        guard_children([values]) { RunEndDecoder(F).new(cells, values, decoded_type(dt), pool) }
      when .struct?
        names = dt.struct_fields.map(&.[0])
        struct_decoder(cells, names, dt.struct_fields.map(&.[1]), decoded_type(dt), capacity, pool)
      when .map?
        names = [dt.map_key_name, dt.map_value_name]
        entries = struct_decoder(cells, names, [dt.map_key_type, dt.map_value_type], nil, capacity, pool)
        guard_children([entries]) { ListDecoder(F).new(cells, entries, decoded_type(dt), capacity, pool) }
      else
        raise UnsupportedError.new("RowEncoder cannot decode #{dt}")
      end
    end

    private def struct_decoder(
      cells : F,
      names : Array(String),
      types : Array(DataType),
      dt : DataType?,
      capacity : Int32,
      pool : MemoryPool,
    ) : CellDecoder forall F
      children = Array(CellDecoder).new(types.size)
      guard_children(children) do
        types.each { |t| children << cell_decoder(cells, t, capacity, pool) }
        StructDecoder(F).new(cells, names, children, dt, capacity, pool)
      end
    end

    # Releases `children` if building their parent fails.
    private def guard_children(children : Array, &)
      yield
    rescue ex
      children.each(&.release)
      raise ex
    end
  end
end
