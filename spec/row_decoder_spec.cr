require "./spec_helper"

private alias RowEncoder = Arrow::RowEncoder

private def offsets(values : Array(Int32), pool) : Arrow::AlignedBuffer
  buf = Arrow::AlignedBuffer.allocate(values.size * 4, pool: pool)
  values.each_with_index { |v, i| buf.as_ptr(Int32)[i] = v }
  buf
end

private def bitmap(bits : Array(Bool), pool) : Arrow::ValidityBitmap
  Arrow::ValidityBitmap.from_bools(bits, pool: pool)
end

private def render(a : Arrow::ColumnArray, i : Int32) : String
  return "null" if a.null?(i)
  case a
  when Arrow::DictionaryArray then render(a.values, a.key_at(i))
  when Arrow::ConstantArray   then render(a.value, 0)
  when Arrow::StructArray     then "{#{a.children.map { |c| render(c, i).as(String) }.join(",")}}"
  when Arrow::ListArray       then "[#{Range.new(*a.value_range(i), exclusive: true).map { |j| render(a.values, j) }.join(",")}]"
  when Arrow::MapArray        then "<#{Range.new(*a.entry_range(i), exclusive: true).map { |j| render(a.entries, j) }.join(",")}>"
  when Arrow::Utf8ViewArray   then a[i].to_s.inspect
  when Arrow::BinaryViewArray then a[i].not_nil!.hexstring
  when Arrow::IntervalArray   then a.to_a[i].to_s
  when Arrow::Int8Array, Arrow::Int32Array, Arrow::Int64Array, Arrow::UInt16Array, Arrow::UInt64Array,
       Arrow::Float32Array, Arrow::Float64Array, Arrow::BooleanArray, Arrow::Decimal128Array
    a[i].to_s
  else raise "render #{a.class}"
  end
end

private def render_all(a : Arrow::ColumnArray) : Array(String)
  Array(String).new(a.length) { |i| render(a, i) }
end

# One 6-row column of every kind, including nested and nested-null shapes.
private def every_kind(pool) : Array(Arrow::ColumnArray)
  cols = [] of Arrow::ColumnArray
  cols << Arrow::Int8Array.from_nullable([1_i8, nil, Int8::MIN, Int8::MAX, 0_i8, -1_i8], pool: pool)
  cols << Arrow::UInt16Array.from_nullable([1_u16, nil, 0_u16, UInt16::MAX, 256_u16, 255_u16], pool: pool)
  cols << Arrow::Int64Array.from_nullable([1_i64, nil, Int64::MIN, Int64::MAX, 0_i64, -1_i64], pool: pool)
  cols << Arrow::Float32Array.from_nullable([1.5_f32, nil, -Float32::INFINITY, Float32::MAX, 0_f32, -1.25_f32], pool: pool)
  cols << Arrow::Float64Array.from_nullable([1.5, nil, -Float64::INFINITY, Float64::MAX, 0.0, -1.25], pool: pool)
  cols << Arrow::BooleanArray.from_nullable([true, nil, false, true, false, true], pool: pool)
  cols << Arrow::Utf8ViewArray.from_nullable(["", nil, "a\0b", "a", "a longer string than inline", "\0"], pool: pool)
  cols << Arrow::BinaryViewArray.from_nullable([Bytes.empty, nil, Bytes[0, 0], Bytes[0], Bytes[0, 255], Bytes[255]], pool: pool)
  cols << Arrow::Decimal128Array.from_nullable([1_i128, nil, -(10_i128 ** 37), 10_i128 ** 37, 0_i128, -1_i128], 38, 2, pool: pool)
  cols << Arrow::IntervalArray.from_year_month([1, nil, -1, Int32::MAX, 0, 12], pool: pool)
  cols << Arrow::IntervalArray.from_day_time([Arrow::IntervalDayTime.new(1, -1), nil, Arrow::IntervalDayTime.new(-1, 5)] + [Arrow::IntervalDayTime.new(0, 0)] * 3, pool: pool)
  cols << Arrow::IntervalArray.from_month_day_nano([Arrow::IntervalMonthDayNano.new(1, -1, 7_i64), nil, Arrow::IntervalMonthDayNano.new(-1, 5, -7_i64)] + [Arrow::IntervalMonthDayNano.new(0, 0, 0_i64)] * 3, pool: pool)
  cols << Arrow::NullColumnArray.new(6)
  cols << Arrow::DictionaryArray.new(
    Arrow::Int32Array.from_nullable([1, nil, 0, 2, 1, 1], pool: pool),
    Arrow::Utf8ViewArray.from_nullable(["x", "a longer dictionary value", nil], pool: pool))
  # list<int64>, one null row covering elements, offsets starting past zero
  cols << Arrow::ListArray.new(offsets([1, 3, 4, 4, 5, 7, 8], pool),
    Arrow::Int64Array.from_nullable([99_i64, 1_i64, 2_i64, 3_i64, nil, 5_i64, nil, 1_i64], pool: pool),
    6, bitmap([true, false, true, true, true, true], pool))
  # list<struct<utf8, dictionary<int64>>>
  inner = Arrow::StructArray.new(%w(s d), [
    Arrow::Utf8ViewArray.from_nullable(["p", nil, "q\0", ""], pool: pool),
    Arrow::DictionaryArray.new(Arrow::Int32Array.from_values([0, 1, 1, 0], pool: pool), Arrow::Int64Array.from_values([7_i64, 8_i64], pool: pool)),
  ] of Arrow::ColumnArray, 4, bitmap([true, true, false, true], pool))
  cols << Arrow::ListArray.new(offsets([0, 1, 1, 3, 3, 4, 4], pool), inner, 6)
  # map<utf8, float64>
  entries = Arrow::StructArray.new(%w(key value), [
    Arrow::Utf8ViewArray.from_values(["k1", "k2", "k1"], pool: pool),
    Arrow::Float64Array.from_nullable([1.0, nil, 2.5], pool: pool),
  ] of Arrow::ColumnArray, 3)
  cols << Arrow::MapArray.new(offsets([0, 2, 2, 2, 3, 3, 3], pool), entries, 6, bitmap([true, true, false, true, true, true], pool))
  cols << Arrow::ConstantArray.new(Arrow::Utf8ViewArray.from_values(["const"], pool: pool), 6)
  cols
end

private OPTIONS = [{false, false}, {false, true}, {true, false}, {true, true}]

describe "Arrow::RowEncoder decoding" do
  it "round-trips every type through both encodings, alone and combined" do
    with_checked_pool do |pool|
      cols = every_kind(pool)
      (cols.map { |c| [c] } << cols).each do |set|
        types = set.map(&.data_type)
        expected = set.map { |c| render_all(c) }
        rows = RowEncoder.encode(set, 6, pool)
        decoded = RowEncoder.decode(rows, types, pool)
        decoded.map { |c| render_all(c) }.should eq(expected)
        decoded.map(&.data_type).zip(types) { |got, want| got.should eq(want) }
        decoded.each(&.release)
        rows.release

        OPTIONS.each do |desc, nulls_first|
          d = [desc] * set.size
          nf = [nulls_first] * set.size
          rows = RowEncoder.encode_sortable(set, 6, d, nf, pool)
          decoded = RowEncoder.decode_sortable(rows, types, d, nf, pool)
          decoded.map { |c| render_all(c) }.should eq(expected)
          decoded.each(&.release)
          rows.release
        end
      end
      cols.each(&.release)
    end
  end

  it "encodes nested cells with documented, stable bytes" do
    with_checked_pool do |pool|
      list = Arrow::ListArray.new(offsets([0, 2, 2], pool), Arrow::Int8Array.from_nullable([5_i8, nil], pool: pool), 2)
      set = [list] of Arrow::ColumnArray
      rows = RowEncoder.encode(set, 2, pool)
      rows.row_bytes(0).should eq(Bytes[1, 2, 0, 0, 0, 1, 5, 0])
      rows.row_bytes(1).should eq(Bytes[1, 0, 0, 0, 0])
      rows.release
      rows = RowEncoder.encode_sortable(set, 2, pool: pool)
      rows.row_bytes(0).should eq(Bytes[1, 1, 1, 0x85, 1, 0xFF, 0])
      rows.row_bytes(1).should eq(Bytes[1, 0])
      rows.release
      rows = RowEncoder.encode_sortable(set, 2, [true], [true], pool)
      rows.row_bytes(0).should eq(Bytes[1, 0xFE, 1, 0x7A, 0xFE, 0, 0xFF])
      rows.release
      set.each(&.release)
    end
  end

  it "orders lists lexicographically and structs by field, honouring direction and null placement" do
    with_checked_pool do |pool|
      # [], [1], [1, null], [1, 2], [2], null
      list = Arrow::ListArray.new(offsets([0, 0, 1, 3, 5, 6, 6], pool),
        Arrow::Int64Array.from_nullable([1_i64, 1_i64, nil, 1_i64, 2_i64, 2_i64], pool: pool),
        6, bitmap([true, true, true, true, true, false], pool))
      set = [list] of Arrow::ColumnArray
      {
        {false, false} => [0, 1, 3, 2, 4, 5],
        {false, true}  => [5, 0, 1, 2, 3, 4],
        {true, false}  => [4, 3, 2, 1, 0, 5],
        {true, true}   => [5, 4, 2, 3, 1, 0],
      }.each do |(desc, nulls_first), want|
        rows = RowEncoder.encode_sortable(set, 6, [desc], [nulls_first], pool)
        order = rows.sort_indices(pool)
        order.to_a.map(&.to_i).should eq(want)
        order.release
        rows.release
      end
      list.release

      struct_col = Arrow::StructArray.new(%w(a b), [
        Arrow::Int64Array.from_values([2_i64, 1_i64, 1_i64], pool: pool),
        Arrow::Utf8ViewArray.from_values(["a", "b", "ab"], pool: pool),
      ] of Arrow::ColumnArray)
      rows = RowEncoder.encode_sortable([struct_col] of Arrow::ColumnArray, 3, pool: pool)
      order = rows.sort_indices(pool)
      order.to_a.map(&.to_i).should eq([2, 1, 0])
      order.release
      rows.release
      struct_col.release
    end
  end

  it "raises Arrow::Error for damaged rows instead of reading out of bounds" do
    with_checked_pool do |pool|
      cols = every_kind(pool)
      types = cols.map(&.data_type)
      canonical = RowEncoder.encode(cols, 6, pool)
      sortable = RowEncoder.encode_sortable(cols, 6, pool: pool)
      {canonical, sortable}.each_with_index do |rows, which|
        offs = Slice(UInt64).new(7) { |i| rows.offsets_ptr[i] }
        decode = ->(data : Bytes, o : Slice(UInt64)) do
          out_cols = which == 0 ? RowEncoder.decode(data, o, types, pool) : RowEncoder.decode_sortable(data, o, types, pool: pool)
          out_cols.each { |c| c.length.should eq(o.size - 1) }
          out_cols.each(&.release)
        end
        data = rows.data.to_slice
        decode.call(data, offs)

        data.size.times do |at|
          {0_u8, 1_u8, 2_u8, 0x7F_u8, 0xFF_u8}.each do |byte|
            damaged = data.dup
            damaged[at] = byte
            begin
              decode.call(damaged, offs)
            rescue Arrow::Error
            end
          end
        end
        # Every shortened or lengthened row must be noticed.
        offs[1].times do |cut|
          expect_raises(Arrow::Error, /Corrupt/) { decode.call(data, Slice[0_u64, cut]) }
        end
        expect_raises(Arrow::Error, /Corrupt/) { decode.call(data, Slice[0_u64, offs[1] + 1]) }
      end
      canonical.release
      sortable.release
      cols.each(&.release)
    end
  end

  it "validates offsets, released rows and options" do
    with_checked_pool do |pool|
      col = Arrow::Int64Array.from_values([1_i64, 2_i64], pool: pool)
      set = [col] of Arrow::ColumnArray
      types = [Arrow::DataType.int64]
      rows = RowEncoder.encode(set, 2, pool)
      data = rows.data.to_slice

      expect_raises(Arrow::Error, /not ascending/) { RowEncoder.decode(data, Slice[0_u64, 9_u64, 19_u64], types, pool) }
      expect_raises(Arrow::Error, /not ascending/) { RowEncoder.decode(data, Slice[9_u64, 0_u64, 18_u64], types, pool) }
      expect_raises(Arrow::Error, /not ascending/) { RowEncoder.decode(data, Slice[0_u32, UInt32::MAX, 18_u32], types, pool) }
      expect_raises(ArgumentError) { RowEncoder.decode(data, Slice(UInt64).empty, types, pool) }
      expect_raises(Arrow::Error, /no column types/) { RowEncoder.decode(rows, [] of Arrow::DataType, pool) }
      expect_raises(ArgumentError) { RowEncoder.decode_sortable(rows, types, [true, false], pool: pool) }

      # A sub-range of rows, with 32-bit offsets.
      part = RowEncoder.decode(data, Slice[9_u32, 18_u32], types, pool)
      part[0].as(Arrow::Int64Array).to_a.should eq([2_i64])
      part.each(&.release)

      # The raw variant ignores trailing key columns, but stays inside each row.
      raw = RowEncoder.unsafe_decode(rows.data.data_ptr, rows.offsets_ptr, 2, types, pool)
      raw[0].as(Arrow::Int64Array).to_a.should eq([1_i64, 2_i64])
      raw.each(&.release)
      expect_raises(Arrow::Error, /Corrupt/) do
        RowEncoder.unsafe_decode(rows.data.data_ptr, rows.offsets_ptr, 2, types + types, pool)
      end

      short = Arrow::EncodedRows.new(rows.data.retain, rows.offsets.slice(0, 16), 2)
      expect_raises(Arrow::Error, /too few/) { RowEncoder.decode(short, types, pool) }
      short.release
      rows.release
      expect_raises(Arrow::Error, /released/) { RowEncoder.decode(rows, types, pool) }
      col.release
    end
  end

  it "keeps the element count of a list from driving allocations" do
    with_checked_pool(limit_bytes: 65_536_i64) do |pool|
      types = [Arrow::DataType.list(Arrow::DataType.null)]
      expect_raises(Arrow::Error, /Corrupt/) do
        RowEncoder.decode(Bytes[1, 0xFF, 0xFF, 0xFF, 0xFF, 0, 0], Slice[0_u64, 7_u64], types, pool)
      end
    end
  end

  it "releases everything when nested encoding or decoding hits the memory limit" do
    with_checked_pool do |src|
      cols = every_kind(src)
      types = cols.map(&.data_type)
      rows = RowEncoder.encode(cols, 6, src)
      sortable = RowEncoder.encode_sortable(cols, 6, pool: src)
      (0..40).each do |step|
        with_checked_pool(limit_bytes: 64_i64 + step * 192) do |pool|
          [
            -> { RowEncoder.decode(rows, types, pool).each(&.release) },
            -> { RowEncoder.decode_sortable(sortable, types, pool: pool).each(&.release) },
            -> { RowEncoder.encode(cols, 6, pool).release },
            -> { RowEncoder.encode_sortable(cols, 6, pool: pool).release },
          ].each do |action|
            begin
              action.call
            rescue Arrow::MemoryLimitError
            end
          end
        end
      end
      rows.release
      sortable.release
      cols.each(&.release)
    end
  end

  it "restores runs of escaped zero bytes" do
    pool = Arrow::MemoryPool.new
    values = [Bytes[0], Bytes[0, 0, 0], Bytes[0, 0, 1, 0, 0], Bytes[1, 0, 0, 0xFF, 0], Bytes.new(40), Bytes[0xFF, 0xFF, 0], Bytes.empty]
    column = Arrow::BinaryViewArray.from_values(values, pool: pool)
    [false, true].each do |descending|
      rows = Arrow::RowEncoder.encode_sortable([column] of Arrow::ColumnArray, values.size, descending: [descending], nulls_first: [false], pool: pool)
      decoded = Arrow::RowEncoder.decode_sortable(rows, [Arrow::DataType.binary_view], descending: [descending], nulls_first: [false], pool: pool)
      decoded[0].as(Arrow::BinaryViewArray).to_a.should eq(values)
      decoded.each &.release
      rows.release
    end
    column.release
    pool.used_bytes.should eq(0)
  end
end
