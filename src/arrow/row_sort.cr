require "arrow-array"

module Arrow
  # Stable sort of row indices by the unsigned lexicographic order of their bytes.
  #
  # Works on ranges of indices whose rows agree on their first `depth` bytes:
  #
  # 1. Skip the prefix the rows still share.
  # 2. Pack the bits that actually vary in the next `WINDOW` bytes into a `UInt64`.
  # 3. Sort by that key: counting sort for a small key range, otherwise LSD radix.
  # 4. Resolve equal keys that do not cover the whole row.
  #
  # When too many bits vary but the first byte has only a few values (a null tag),
  # the range is split on that byte first, so nulls do not cost the values key bits.
  #
  # Rows shorter than a window position read as zero there. That can only make a row
  # equal to one it is a prefix of; the row length breaks such ties.
  private class RowSorter
    # Ranges shorter than this use a comparison sort.
    SMALL = 256
    # Bytes after the shared prefix that are considered for the key.
    WINDOW = 32
    # Maximum number of first-byte values that are split into separate ranges.
    MAX_SPLIT = 4
    # Nesting limit; deeper ranges fall back to the comparison sort.
    MAX_LEVEL = 16
    # Radix digit size.
    DIGIT_BITS = 11
    DIGITS     = 1 << DIGIT_BITS

    private record KeyByte, position : Int32, shift : Int32, width : Int32

    private struct WideEntry
      getter key : UInt64
      getter row : UInt32

      def initialize(@key : UInt64, @row : UInt32)
      end
    end

    @data : Pointer(UInt8)
    @data_end : Pointer(UInt8)
    @offsets : Pointer(UInt64)
    @row_bits : Int32

    def initialize(rows : EncodedRows, @pool : MemoryPool)
      @data = rows.data.data_ptr
      @data_end = @data + rows.data.byte_length
      @offsets = rows.offsets_ptr
      @row_bits = 32 - rows.row_count.to_u32.leading_zeros_count.to_i32
    end

    # Sorts the `count` row indices at `rows`, which agree on their first `depth` bytes.
    def sort(rows : Pointer(UInt32), count : Int32, depth : Int32 = 0, level : Int32 = 0) : Nil
      return if count < 2
      return compare_sort(rows, count, depth) if count < SMALL || level > MAX_LEVEL

      shortest, longest = length_range(rows, count)
      # Constant leading bytes only matter when the window does not reach the end.
      skipped = longest &- depth > WINDOW
      depth = shared_prefix(rows, count, depth) if skipped
      return if shortest == longest && depth == longest

      same = StaticArray(UInt64, 4).new(UInt64::MAX)
      any = StaticArray(UInt64, 4).new(0_u64)
      firsts = StaticArray(UInt64, 4).new(0_u64)
      scan_window(rows, count, depth, longest, same.to_unsafe, any.to_unsafe, firsts.to_unsafe)

      plan = StaticArray(KeyByte, WINDOW).new(KeyByte.new(0, 0, 0))
      size, bits, complete = plan_key(same.to_unsafe, any.to_unsafe, plan.to_unsafe)
      complete &&= longest &- depth <= WINDOW
      if !complete
        if !skipped && firsts.sum(&.popcount) == 1
          prefix = shared_prefix(rows, count, depth)
          return sort(rows, count, prefix, level + 1) if prefix > depth
        end
        return if firsts.sum(&.popcount) <= MAX_SPLIT && split(rows, count, depth, firsts.to_unsafe, level)
      end
      # Zero padding hides the length of a row; add it as the least significant key part.
      with_length = complete && shortest != longest && bits + 6 <= 64
      complete = false if shortest != longest && !with_length

      keys_buf = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt64), pool: @pool, zero: false)
      begin
        keys = keys_buf.as_ptr(UInt64)
        min, max = extract_keys(rows, count, depth, shortest &- depth, plan.to_unsafe, size, with_length, keys)
        sort_keys(rows, count, depth, keys, min, max, complete, level)
      ensure
        keys_buf.release
      end
    end

    @[AlwaysInline]
    private def row_length(row : UInt32) : Int32
      (@offsets[row &+ 1] &- @offsets[row]).to_i32!
    end

    private def compare(a : UInt32, b : UInt32, depth : Int32) : Int32
      RowEncoder.compare_sortable_bytes(
        Bytes.new(@data + @offsets[a] + depth, row_length(a) - depth),
        Bytes.new(@data + @offsets[b] + depth, row_length(b) - depth)
      )
    end

    private def compare_sort(rows : Pointer(UInt32), count : Int32, depth : Int32) : Nil
      # Ranges list their rows in input order, so equal rows are already in place.
      sorted = 1
      while sorted < count && compare(rows[sorted &- 1], rows[sorted], depth) <= 0
        sorted &+= 1
      end
      return if sorted == count
      return rows.swap(0, 1) if count == 2
      Slice(UInt32).new(rows, count).unstable_sort! do |a, b|
        order = compare(a, b, depth)
        order == 0 ? a <=> b : order
      end
    end

    private def length_range(rows : Pointer(UInt32), count : Int32) : {Int32, Int32}
      shortest = longest = row_length(rows[0])
      i = 1
      while i < count
        length = row_length(rows[i])
        shortest = length if length < shortest
        longest = length if length > longest
        i &+= 1
      end
      {shortest, longest}
    end

    # Returns the length of the prefix common to all rows, at least `depth`.
    private def shared_prefix(rows : Pointer(UInt32), count : Int32, depth : Int32) : Int32
      first = @data + @offsets[rows[0]]
      shared = row_length(rows[0])
      i = 1
      while i < count
        row = rows[i]
        p = @data + @offsets[row]
        limit = Math.min(row_length(row), shared)
        unless limit == shared && same_bytes?(p + depth, first + depth, shared &- depth)
          shared = depth
          while shared < limit && p[shared] == first[shared]
            shared &+= 1
          end
          return depth if shared == depth
        end
        i &+= 1
      end
      shared
    ensure
      Arrow.keep_alive(self)
    end

    @[AlwaysInline]
    private def same_bytes?(a : Pointer(UInt8), b : Pointer(UInt8), length : Int32) : Bool
      return a[0] == b[0] if length == 1
      return true if length <= 0
      AlignedLibC.memcmp(a.as(Void*), b.as(Void*), length.to_u64!) == 0
    end

    # Loads the big-endian word at `p`, reading bytes past `left` as zero.
    @[AlwaysInline]
    private def load_padded(p : Pointer(UInt8), left : Int32) : UInt64
      return 0_u64 if left <= 0
      if p + 8 <= @data_end
        word = 0_u64
        Intrinsics.memcpy(pointerof(word).as(Void*), p.as(Void*), 8_u64, false)
        {% unless flag?(:big_endian) %} word = Intrinsics.bswap64(word) {% end %}
        left >= 8 ? word : word & (UInt64::MAX << (64 &- (left &* 8)))
      else
        word = 0_u64
        Math.min(left, 8).times { |i| word |= p[i].to_u64! << (56 &- (i &* 8)) }
        word
      end
    end

    # Computes the AND (`same`) and OR (`any`) of the window over all rows, and the
    # set of values its first byte takes.
    private def scan_window(
      rows : Pointer(UInt32),
      count : Int32,
      depth : Int32,
      longest : Int32,
      same : Pointer(UInt64),
      any : Pointer(UInt64),
      firsts : Pointer(UInt64),
    ) : Nil
      words = Math.min((longest &- depth &+ 7) // 8, WINDOW // 8)
      words.times do |w|
        skip = depth &+ w &* 8
        all = UInt64::MAX
        some = 0_u64
        i = 0
        while i < count
          row = rows[i]
          word = load_padded(@data + @offsets[row] + skip, row_length(row) &- skip)
          all &= word
          some |= word
          if w == 0
            byte = (word >> 56).to_i32!
            firsts[byte >> 6] |= 1_u64 << (byte & 63)
          end
          i &+= 1
        end
        same[w] = all
        any[w] = some
      end
      (words...WINDOW // 8).each { |w| same[w] = 0_u64 }
    ensure
      Arrow.keep_alive(self)
    end

    # Selects the varying bits of each window byte until the key is full. Returns the
    # number of planned bytes, their total bits and whether every varying bit fit.
    private def plan_key(same : Pointer(UInt64), any : Pointer(UInt64), plan : Pointer(KeyByte)) : {Int32, Int32, Bool}
      size = bits = 0
      WINDOW.times do |position|
        shift = 56 &- ((position & 7) &* 8)
        varying = ((same[position >> 3] ^ any[position >> 3]) >> shift).to_u8!
        next if varying == 0
        return {size, bits, false} if bits == 64
        low = varying.trailing_zeros_count.to_i32
        width = 8 - varying.leading_zeros_count.to_i32 - low
        if bits + width > 64
          low += bits + width - 64
          plan[size] = KeyByte.new(position, low, 64 - bits)
          return {size + 1, 64, false}
        end
        plan[size] = KeyByte.new(position, low, width)
        size += 1
        bits += width
      end
      {size, bits, true}
    end

    # Builds the key of every row; returns the smallest and largest key.
    private def extract_keys(
      rows : Pointer(UInt32),
      count : Int32,
      depth : Int32,
      shortest : Int32,
      plan : Pointer(KeyByte),
      size : Int32,
      with_length : Bool,
      keys : Pointer(UInt64),
    ) : {UInt64, UInt64}
      min = UInt64::MAX
      max = 0_u64
      first = size > 0 ? plan[0].position : 0
      span = size > 0 ? plan[size - 1].position - first + 1 : 0
      # Within one word, constant bits between the varying ones may stay in the key as
      # long as a row index still fits next to it.
      top = size > 0 ? 64 - (8 - plan[0].shift - plan[0].width) : 0
      low = size > 0 ? 64 - span * 8 + plan[size - 1].shift : 0
      in_place = span <= 8 && top > low &&
                 ((top - low == 64 && !with_length) || top - low + @row_bits + (with_length ? 6 : 0) <= 64)
      in_place_mask = top - low == 64 ? UInt64::MAX : (1_u64 << (top - low)) &- 1
      i = 0
      while i < count
        row = rows[i]
        p = @data + @offsets[row] + depth
        length = row_length(row) &- depth
        key = 0_u64
        if in_place
          key = (load_padded(p + first, length &- first) >> low) & in_place_mask
        elsif span <= 8
          word = load_padded(p + first, length &- first)
          j = 0
          while j < size
            part = plan[j]
            byte = word >> (56 &- ((part.position &- first) &* 8) &+ part.shift)
            key = (key << part.width) | (byte & ((1_u64 << part.width) &- 1))
            j &+= 1
          end
        else
          j = 0
          while j < size
            part = plan[j]
            byte = part.position < length ? p[part.position].to_u64! >> part.shift : 0_u64
            key = (key << part.width) | (byte & ((1_u64 << part.width) &- 1))
            j &+= 1
          end
        end
        key = (key << 6) | length.to_u64! if with_length
        keys[i] = key
        min = key if key < min
        max = key if key > max
        i &+= 1
      end
      {min, max}
    ensure
      Arrow.keep_alive(self)
    end

    # Stable partition on the first byte. Returns `false` if that gains nothing.
    private def split(rows : Pointer(UInt32), count : Int32, depth : Int32, firsts : Pointer(UInt64), level : Int32) : Bool
      starts = StaticArray(Int32, 256).new(0)
      i = 0
      while i < count
        starts.to_unsafe[first_byte(rows[i], depth)] &+= 1
        i &+= 1
      end
      total = 0
      256.times do |b|
        size = starts.unsafe_fetch(b)
        return false if size == count
        starts.to_unsafe[b] = total
        total &+= size
      end
      ends = starts
      buf = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt32), pool: @pool, zero: false)
      begin
        out_rows = buf.as_ptr(UInt32)
        i = 0
        while i < count
          b = first_byte(rows[i], depth)
          out_rows[ends.unsafe_fetch(b)] = rows[i]
          ends.to_unsafe[b] &+= 1
          i &+= 1
        end
        rows.copy_from(out_rows, count)
      ensure
        buf.release
      end
      256.times do |byte|
        next if firsts[byte >> 6].bit(byte & 63) == 0
        sort(rows + starts.unsafe_fetch(byte), ends.unsafe_fetch(byte) &- starts.unsafe_fetch(byte), depth, level + 1)
      end
      true
    end

    @[AlwaysInline]
    private def first_byte(row : UInt32, depth : Int32) : Int32
      row_length(row) > depth ? (@data + @offsets[row])[depth].to_i32! : 0
    end

    private def sort_keys(
      rows : Pointer(UInt32),
      count : Int32,
      depth : Int32,
      keys : Pointer(UInt64),
      min : UInt64,
      max : UInt64,
      complete : Bool,
      level : Int32,
    ) : Nil
      range = max &- min
      if range == 0
        compare_sort(rows, count, depth) unless complete
      elsif range < Math.max(count, 65_536)
        counting_sort(rows, count, depth, keys, min, range.to_i32! &+ 1, complete, level)
      else
        range_bits = 64 - range.leading_zeros_count.to_i32
        if range_bits + @row_bits <= 64
          packed_sort(rows, count, depth, keys, min, range_bits, complete, level)
        else
          wide_sort(rows, count, depth, keys, complete, level)
        end
      end
    end

    private def counting_sort(
      rows : Pointer(UInt32),
      count : Int32,
      depth : Int32,
      keys : Pointer(UInt64),
      min : UInt64,
      buckets : Int32,
      complete : Bool,
      level : Int32,
    ) : Nil
      ends_buf = AlignedBuffer.allocate(buckets.to_i64 * sizeof(UInt32), pool: @pool, zero: true)
      out_buf : AlignedBuffer? = nil
      begin
        out_buf = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt32), pool: @pool, zero: false)
        ends = ends_buf.as_ptr(UInt32)
        out_rows = out_buf.as_ptr(UInt32)
        i = 0
        while i < count
          ends[keys[i] &- min] &+= 1
          i &+= 1
        end
        prefix_sum(ends, buckets)
        i = 0
        while i < count
          k = keys[i] &- min
          at = ends[k]
          out_rows[at] = rows[i]
          ends[k] = at &+ 1
          i &+= 1
        end
        rows.copy_from(out_rows, count)
        return if complete
        start = 0
        buckets.times do |b|
          stop = ends[b].to_i32!
          sort(rows + start, stop &- start, depth, level + 1) if stop &- start > 1
          start = stop
        end
      ensure
        out_buf.try(&.release)
        ends_buf.release
      end
    ensure
      Arrow.keep_alive(out_buf)
    end

    @[AlwaysInline]
    private def prefix_sum(counts : Pointer(UInt32), size : Int32) : Nil
      total = 0_u32
      i = 0
      while i < size
        n = counts[i]
        counts[i] = total
        total &+= n
        i &+= 1
      end
    end

    # LSD radix sort of `key << row_bits | row` words.
    private def packed_sort(
      rows : Pointer(UInt32),
      count : Int32,
      depth : Int32,
      keys : Pointer(UInt64),
      min : UInt64,
      range_bits : Int32,
      complete : Bool,
      level : Int32,
    ) : Nil
      passes = (range_bits + DIGIT_BITS - 1) // DIGIT_BITS
      digit_bits = (range_bits + passes - 1) // passes
      digits = 1 << digit_bits
      mask = (digits - 1).to_u64
      row_bits = @row_bits
      row_mask = (1_u64 << row_bits) &- 1
      tmp_buf = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt64), pool: @pool, zero: false)
      hist_buf : AlignedBuffer? = nil
      begin
        hist_buf = AlignedBuffer.allocate(passes.to_i64 * digits * sizeof(UInt32), pool: @pool, zero: true)
        hist = hist_buf.as_ptr(UInt32)
        i = 0
        while i < count
          key = keys[i] &- min
          keys[i] = (key << row_bits) | rows[i]
          pass = 0
          while pass < passes
            hist[(pass << digit_bits) &+ (key & mask).to_i32!] &+= 1
            key >>= digit_bits
            pass &+= 1
          end
          i &+= 1
        end
        src = keys
        dst = tmp_buf.as_ptr(UInt64)
        passes.times do |pass|
          h = hist + (pass << digit_bits)
          shift = row_bits &+ pass &* digit_bits
          next if h[(src[0] >> shift) & mask] == count
          prefix_sum(h, digits)
          i = 0
          while i < count
            e = src[i]
            d = (e >> shift) & mask
            at = h[d]
            h[d] = at &+ 1
            dst[at] = e
            i &+= 1
          end
          src, dst = dst, src
        end
        i = 0
        while i < count
          rows[i] = (src[i] & row_mask).to_u32!
          i &+= 1
        end
        resolve_ties(rows, count, depth, level) { |j| src[j] >> row_bits } unless complete
      ensure
        hist_buf.try(&.release)
        tmp_buf.release
      end
    ensure
      Arrow.keep_alive(hist_buf)
    end

    # Sorts each run of equal keys by the full rows.
    @[AlwaysInline]
    private def resolve_ties(rows : Pointer(UInt32), count : Int32, depth : Int32, level : Int32, & : Int32 -> UInt64) : Nil
      start = 0
      while start < count
        key = yield start
        stop = start &+ 1
        while stop < count && (yield stop) == key
          stop &+= 1
        end
        sort(rows + start, stop &- start, depth, level + 1) if stop &- start > 1
        start = stop
      end
    end

    private def wide_sort(
      rows : Pointer(UInt32),
      count : Int32,
      depth : Int32,
      keys : Pointer(UInt64),
      complete : Bool,
      level : Int32,
    ) : Nil
      src_buf = AlignedBuffer.allocate(count.to_i64 * sizeof(WideEntry), pool: @pool, zero: false)
      tmp_buf : AlignedBuffer? = nil
      begin
        tmp_buf = AlignedBuffer.allocate(count.to_i64 * sizeof(WideEntry), pool: @pool, zero: false)
        entries = src_buf.as_ptr(WideEntry)
        i = 0
        while i < count
          entries[i] = WideEntry.new(keys[i], rows[i])
          i &+= 1
        end
        sort_entries(entries, tmp_buf.as_ptr(WideEntry), count, 0)
        i = 0
        while i < count
          rows[i] = entries[i].row
          i &+= 1
        end
        resolve_ties(rows, count, depth, level) { |j| entries[j].key } unless complete
      ensure
        tmp_buf.try(&.release)
        src_buf.release
      end
    ensure
      Arrow.keep_alive(tmp_buf)
    end

    # Stable sort of `entries` by key: radix on the top digits of the key range, then
    # each run that still agrees on those digits on its own.
    private def sort_entries(entries : Pointer(WideEntry), tmp : Pointer(WideEntry), count : Int32, level : Int32) : Nil
      if count < SMALL || level > MAX_LEVEL
        Slice(WideEntry).new(entries, count).unstable_sort! do |a, b|
          a.key == b.key ? a.row <=> b.row : a.key <=> b.key
        end
        return
      end
      min = UInt64::MAX
      max = 0_u64
      i = 0
      while i < count
        key = entries[i].key
        min = key if key < min
        max = key if key > max
        i &+= 1
      end
      return if min == max
      lead = (max &- min).leading_zeros_count.to_i32
      hist = StaticArray(UInt32, 6144).new(0_u32) # 3 * DIGITS
      h = hist.to_unsafe
      i = 0
      while i < count
        key = (entries[i].key &- min) << lead
        h[(key >> 31) & 2047] &+= 1
        h[2048 &+ ((key >> 42) & 2047)] &+= 1
        h[4096 &+ (key >> 53)] &+= 1
        i &+= 1
      end
      src = entries
      dst = tmp
      3.times do |pass|
        h = hist.to_unsafe + pass * DIGITS
        shift = 31 + pass * DIGIT_BITS
        next if h[(((src[0].key &- min) << lead) >> shift) & 2047] == count
        prefix_sum(h, DIGITS)
        i = 0
        while i < count
          e = src[i]
          d = (((e.key &- min) << lead) >> shift) & 2047
          at = h[d]
          h[d] = at &+ 1
          dst[at] = e
          i &+= 1
        end
        src, dst = dst, src
      end
      entries.copy_from(src, count) if src != entries
      return if lead >= 31 # every key bit took part

      start = 0
      while start < count
        top = ((entries[start].key &- min) << lead) >> 31
        stop = start &+ 1
        while stop < count && ((entries[stop].key &- min) << lead) >> 31 == top
          stop &+= 1
        end
        size = stop &- start
        if size == 2
          entries.swap(start, start &+ 1) if entries[start].key > entries[start &+ 1].key
        elsif size > 2
          sort_entries(entries + start, tmp + start, size, level + 1)
        end
        start = stop
      end
    end
  end

  module RowEncoder
    # Returns the row indices that sort `columns` (stable), without keeping the
    # encoded rows: same result as `encode_sortable(...)` followed by
    # `EncodedRows#sort_indices`.
    #
    # A single integer, date or timestamp column spanning a small range of values is
    # counting-sorted directly instead of being encoded.
    #
    # ```
    # order = Arrow::RowEncoder.sort_indices(columns, n, descending: [true, false], pool: pool)
    # ```
    def sort_indices(
      columns : Array(ColumnArray),
      row_count : Int32,
      descending : Array(Bool)? = nil,
      nulls_first : Array(Bool)? = nil,
      pool : MemoryPool = MemoryPool.default,
      selection : SelectionVector? = nil,
    ) : SelectionVector
      if columns.size == 1 && selection.nil? && row_count > 1 && columns[0].length >= row_count
        validate_sort_options(1, descending, nulls_first)
        desc = sort_option(descending, 0)
        nf = sort_option(nulls_first, 0)
        order = case column = columns[0]
                when Int8Array   then counting_sort_indices(column, row_count, desc, nf, pool)
                when Int16Array  then counting_sort_indices(column, row_count, desc, nf, pool)
                when Int32Array  then counting_sort_indices(column, row_count, desc, nf, pool)
                when Int64Array  then counting_sort_indices(column, row_count, desc, nf, pool)
                when UInt8Array  then counting_sort_indices(column, row_count, desc, nf, pool)
                when UInt16Array then counting_sort_indices(column, row_count, desc, nf, pool)
                when UInt32Array then counting_sort_indices(column, row_count, desc, nf, pool)
                when UInt64Array then counting_sort_indices(column, row_count, desc, nf, pool)
                end
        return order if order
      end
      rows = encode_sortable(columns, row_count, descending, nulls_first, pool, selection)
      begin
        rows.sort_indices(pool)
      ensure
        rows.release
      end
    end

    # Returns `nil` when the values span too large a range.
    private def counting_sort_indices(
      column : PrimitiveArray(T),
      count : Int32,
      descending : Bool,
      nulls_first : Bool,
      pool : MemoryPool,
    ) : SelectionVector? forall T
      values = column.values_ptr
      validity = column.validity
      validity = nil if validity && validity.null_count == 0
      min = T::MAX
      max = T::MIN
      nulls = 0
      i = 0
      if validity
        while i < count
          if validity.valid?(i)
            v = values[i]
            min = v if v < min
            max = v if v > max
          else
            nulls &+= 1
          end
          i &+= 1
        end
      else
        while i < count
          v = values[i]
          min = v if v < min
          max = v if v > max
          i &+= 1
        end
      end
      range = nulls == count ? 0_u64 : max.to_u64! &- min.to_u64!
      # Beyond that the counters outweigh the rows and radix passes win.
      return nil if range >= Math.max(count, 1024)
      buckets = range.to_i32! &+ 1
      base = min.to_u64!

      counts_buf = AlignedBuffer.allocate(buckets.to_i64 * sizeof(UInt32), pool: pool, zero: true)
      begin
        buf = AlignedBuffer.allocate(count.to_i64 * sizeof(UInt32), pool: pool, zero: false)
        counts = counts_buf.as_ptr(UInt32)
        order = buf.as_ptr(UInt32)
        i = 0
        while i < count
          counts[values[i].to_u64! &- base] &+= 1 if validity.nil? || validity.valid?(i)
          i &+= 1
        end
        at = nulls_first ? nulls.to_u32! : 0_u32
        i = 0
        while i < buckets
          b = descending ? buckets &- 1 &- i : i
          size = counts[b]
          counts[b] = at
          at &+= size
          i &+= 1
        end
        null_at = nulls_first ? 0_u32 : (count &- nulls).to_u32!
        i = 0
        while i < count
          if validity.nil? || validity.valid?(i)
            k = values[i].to_u64! &- base
            order[counts[k]] = i.to_u32!
            counts[k] &+= 1
          else
            order[null_at] = i.to_u32!
            null_at &+= 1
          end
          i &+= 1
        end
        SelectionVector.new(buf, count)
      ensure
        counts_buf.release
      end
    ensure
      Arrow.keep_alive(column)
    end
  end
end
