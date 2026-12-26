require "./spec_helper"

private alias DT = Arrow::DataType

private def bytes(values : Slice, pool)
  Arrow::AlignedBuffer.from_bytes(values.to_unsafe_bytes, pool: pool)
end

private def ints(values : Array(Int32?), pool, type = DT.int32)
  Arrow::Int32Array.from_nullable(values, pool: pool, data_type: type)
end

# `column` holds distinct values in ascending order, nulls last. Encodes it shuffled in
# every way and checks order, equality of keys and both decoders.
private def check(column : Arrow::ColumnArray, pool : Arrow::MemoryPool)
  count = column.length
  picks = Array(UInt32).new(count * 3) { |i| ((i * 7 + 3) % count).to_u32 }
  columns = [column] of Arrow::ColumnArray
  selection = Arrow::SelectionVector.from_indices(picks, pool: pool)

  rows = Arrow::RowEncoder.encode(columns, picks.size, pool: pool, selection: selection)
  picks.each_with_index do |a, i|
    picks.each_with_index { |b, j| (rows.row_bytes(i) == rows.row_bytes(j)).should eq(a == b) }
  end
  check_decoded(Arrow::RowEncoder.decode(rows, [column.data_type], pool: pool), column, picks)
  check_damaged(rows, pool) { |data, offsets| Arrow::RowEncoder.decode(data, offsets, [column.data_type], pool: pool) }
  rows.release

  {false, true}.each_cartesian({false, true}) do |descending, nulls_first|
    options = {[descending], [nulls_first]}
    rows = Arrow::RowEncoder.encode_sortable(columns, picks.size, *options, pool: pool, selection: selection)
    order = rows.sort_indices(pool)
    sorted = order.to_a.map { |i| picks[i].to_i }
    order.release
    nulls, values = (0...count).to_a.partition { |i| column.null?(i) }
    values.reverse! if descending
    expected = nulls_first ? nulls + values : values + nulls
    sorted.should eq(expected.flat_map { |i| [i] * 3 })
    check_decoded(Arrow::RowEncoder.decode_sortable(rows, [column.data_type], *options, pool: pool), column, picks)
    check_damaged(rows, pool) { |data, offsets| Arrow::RowEncoder.decode_sortable(data, offsets, [column.data_type], *options, pool: pool) }
    rows.release

    # Without a selection, next to another column.
    rows = Arrow::RowEncoder.encode_sortable([column, column], count, options[0] * 2, options[1] * 2, pool: pool)
    decoded = Arrow::RowEncoder.decode_sortable(rows, [column.data_type] * 2, options[0] * 2, options[1] * 2, pool: pool)
    decoded.each { |copy| check_decoded([copy], column, Array(UInt32).new(count, &.to_u32)) }
    rows.release
  end
  selection.release
  column.release
end

private def check_decoded(decoded : Array(Arrow::ColumnArray), column, picks)
  copy = decoded[0]
  copy.validate!(values: true)
  copy.data_type.should eq(column.data_type)
  picks.each_with_index { |row, i| text(copy, i).should eq(text(column, row.to_i)) }
  decoded.each(&.release)
end

# Every single changed byte must decode to something valid or raise `Arrow::Error`.
private def check_damaged(rows, pool, &)
  offsets = Slice(UInt64).new(rows.row_count + 1) { |i| rows.offsets_ptr[i] }
  offsets[-1].times do |at|
    {0x00_u8, 0x7F_u8, 0xFF_u8}.each do |value|
      data = rows.data.to_slice.dup
      data[at] = value
      begin
        (yield data, offsets).each do |column|
          column.validate!
          column.release
        end
      rescue Arrow::Error
      end
    end
  end
end

private def text(column : Arrow::ColumnArray, i : Int32) : String
  return "-" if column.null?(i)
  case column
  when Arrow::Int32Array, Arrow::Int64Array, Arrow::Int256Array, Arrow::Float16Array then column.raw_value(i).to_s
  when Arrow::FixedSizeBinaryArray                                                   then column.raw_bytes(i).hexstring
  when Arrow::Utf8ViewArray                                                          then String.new(column.raw_bytes(i))
  when Arrow::ListViewArray, Arrow::FixedSizeListArray
    from, to = column.value_range(i)
    "[#{(from...to).join(" ") { |k| text(column.values, k) }}]"
  when Arrow::UnionArray
    child, row = column.locate(i)
    "#{column.type_id(i)}:#{text(child, row)}"
  when Arrow::RunEndEncodedArray then text(column.values, column.physical_index(i))
  when Arrow::DictionaryArray    then text(column.values, column.key_at(i))
  else                                raise "unexpected #{column.class}"
  end
end

describe "Arrow::RowEncoder with every logical type" do
  it "keeps the order and values of fixed-width types" do
    with_checked_pool do |pool|
      half = [-Float64::INFINITY, -2.5, -0.5, 0.0, 0.5, 65504.0, Float64::INFINITY, Float64::NAN]
      check(Arrow::Float16Array.from_nullable(half.map { |v| Arrow::Float16.new(v).as(Arrow::Float16?) } + [nil], pool: pool), pool)

      largest = Arrow::Int256.pow10(76) &- Arrow::Int256.new(1)
      wide = [-largest, Arrow::Int256.new(-1) &- Arrow::Int256.pow10(40), Arrow::Int256.new(-1), Arrow::Int256.new(0),
              Arrow::Int256.new(1), Arrow::Int256.new(UInt64::MAX), Arrow::Int256.pow10(60), largest].map(&.as(Arrow::Int256?))
      check(Arrow::Int256Array.from_nullable(wide + [nil], pool: pool, data_type: DT.decimal256(76, -100)), pool)

      check(ints([-99999, -1, 0, 7, 99999, nil], pool, DT.decimal32(5, 2)), pool)
      check(ints([0, 1, 86_399, nil], pool, DT.time32(Arrow::TimeUnit::Second)), pool)
      {DT.decimal64(18, 20), DT.date64, DT.time64, DT.duration}.each do |type|
        check(Arrow::Int64Array.from_nullable([0_i64, 86_400_000_i64, 172_800_000_i64, nil], pool: pool, data_type: type), pool)
      end
    end
  end

  it "keeps the order and values of FixedSizeBinary" do
    with_checked_pool do |pool|
      validity = -> { Arrow::ValidityBitmap.from_bools([true, true, true, false], pool: pool) }
      data = Bytes[0, 0, 0, 0, 0, 1, 0xFF, 0, 0, 9, 9, 9]
      check(Arrow::FixedSizeBinaryArray.new(bytes(data, pool), 4, validity.call, DT.fixed_size_binary(3)), pool)
      check(Arrow::FixedSizeBinaryArray.new(bytes(Bytes[0, 0], pool), 1, nil, DT.fixed_size_binary(2)), pool)
      check(Arrow::FixedSizeBinaryArray.new(bytes(Bytes.empty, pool), 1, nil, DT.fixed_size_binary(0)), pool)
    end
  end

  it "keeps the order and values of FixedSizeList and ListView" do
    with_checked_pool do |pool|
      validity = -> { Arrow::ValidityBitmap.from_bools([true, true, true, false], pool: pool) }
      check(Arrow::FixedSizeListArray.new(ints([-1, 5, 2, 0, 2, 1, 8, 9], pool), 2, 4, validity.call), pool)
      offsets, sizes = Slice[3, 0, 1, 7], Slice[0, 1, 3, 1]
      check(Arrow::ListViewArray.new(bytes(offsets, pool), bytes(sizes, pool), ints([-1, 2, 2, 3, 4, 5, 6, 7], pool), 4, validity.call), pool)
      nested = Arrow::FixedSizeListArray.new(Arrow::FixedSizeListArray.new(ints([1, 2, 3, 4], pool), 1, 4), 2, 2)
      check(nested, pool)
    end
  end

  it "orders unions by type id, then value, and puts null members with the nulls" do
    with_checked_pool do |pool|
      fields = [Arrow::Field.new("s", DT.utf8), Arrow::Field.new("n", DT.int32)]
      sparse = DT.union(fields, Arrow::UnionMode::Sparse, [7_i8, 3_i8])
      dense = DT.union(fields, Arrow::UnionMode::Dense, [7_i8, 3_i8])
      text = Arrow::Utf8ViewArray.from_nullable(["", "", "a", "a string beyond the inline size", nil] of String?, pool: pool)
      check(Arrow::UnionArray.new(bytes(Bytes[3, 3, 7, 7, 7], pool), [text, ints([1, 2, 0, 0, 0], pool)] of Arrow::ColumnArray, 5, sparse), pool)
      text = Arrow::Utf8ViewArray.from_nullable(["a", "b", nil] of String?, pool: pool)
      check(Arrow::UnionArray.new(bytes(Bytes[3, 3, 7, 7, 7], pool), [text, ints([1, 2], pool)] of Arrow::ColumnArray, 5, dense, bytes(Slice[0, 1, 0, 1, 2], pool)), pool)
    end
  end

  it "gives a union row whose dictionary value is null the key of a null" do
    with_checked_pool do |pool|
      type = DT.union([Arrow::Field.new("d", DT.dictionary(DT.int32, DT.int32)), Arrow::Field.new("n", DT.int32)])
      dictionary = Arrow::DictionaryArray.new(ints([1, 0], pool), ints([5, nil], pool))
      union = Arrow::UnionArray.new(bytes(Bytes[0, 1], pool), [dictionary, ints([nil, nil], pool)] of Arrow::ColumnArray, 2, type)
      rows = Arrow::RowEncoder.encode([union] of Arrow::ColumnArray, 2, pool: pool)
      rows.row_bytes(0).should eq(Bytes[0])
      rows.row_bytes(1).should eq(Bytes[0])
      rows.release
      union.release
    end
  end

  it "looks through runs and rebuilds them" do
    with_checked_pool do |pool|
      {DT.int16, DT.int32, DT.int64}.each do |ends_type|
        ends = case ends_type.kind
               when .int16? then Arrow::Int16Array.from_values([1_i16, 2_i16, 3_i16, 9_i16], pool: pool)
               when .int32? then Arrow::Int32Array.from_values([1, 2, 3, 9], pool: pool)
               else              Arrow::Int64Array.from_values([1_i64, 2_i64, 3_i64, 9_i64], pool: pool)
               end
        check(Arrow::RunEndEncodedArray.new(ends, ints([-1, 4, 5, nil], pool), 4), pool)
      end
      # Runs in, runs out: equal neighbours share one, also inside a struct.
      runs = Arrow::RunEndEncodedArray.new(ints([3, 4, 8], pool), Arrow::Utf8ViewArray.from_nullable(["x", nil, "y"], pool: pool), 8)
      record = Arrow::StructArray.new(["r"], [runs] of Arrow::ColumnArray, 8)
      {runs, record}.each do |column|
        rows = Arrow::RowEncoder.encode([column] of Arrow::ColumnArray, 8, pool: pool)
        decoded = Arrow::RowEncoder.decode(rows, [column.data_type], pool: pool)[0]
        copy = decoded.is_a?(Arrow::StructArray) ? decoded.children[0] : decoded
        copy.as(Arrow::RunEndEncodedArray).run_ends.as(Arrow::Int32Array).to_a.should eq([3, 4, 8])
        decoded.release
        rows.release
      end
      record.release
    end
  end

  it "refuses more rows than Int16 run ends can count" do
    with_checked_pool do |pool|
      column = Arrow::ConstantArray.new(ints([1], pool), 40_000)
      rows = Arrow::RowEncoder.encode([column] of Arrow::ColumnArray, 40_000, pool: pool)
      expect_raises(Arrow::Error, /run ends/) do
        Arrow::RowEncoder.decode(rows, [DT.run_end_encoded(DT.int32, DT.int16)], pool: pool)
      end
      rows.release
      column.release
    end
  end

  it "keeps names, nullability and metadata of nested types" do
    with_checked_pool do |pool|
      item = Arrow::Field.new("entry", DT.int32, nullable: false, metadata: {"k" => "v"})
      column = Arrow::ListArray.new(bytes(Slice[0, 1], pool), ints([1], pool), 1, nil, 0, DT.list(item))
      rows = Arrow::RowEncoder.encode([column] of Arrow::ColumnArray, 1, pool: pool)
      decoded = Arrow::RowEncoder.decode(rows, [column.data_type], pool: pool)[0]
      decoded.data_type.equals_with_metadata?(column.data_type).should be_true
      {decoded, rows, column}.each(&.release)
    end
  end

  it "writes the elements of a list like cells of their own" do
    with_checked_pool do |pool|
      raw = Array(Int32?).new(200) { |i| i % 7 == 3 ? nil : i &* 77_777_777 }
      texts = raw.map { |v| v.try { |x| x % 3 == 0 ? "with a \0 zero #{x}" : x.to_s } }
      whole = ints(raw, pool)
      children = {% begin %} [
        {% for type in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64 Float16 Float32 Float64 Int256) %}
          Arrow::{{ type.id }}Array.from_nullable(raw.map { |v| v.try { |x| {% if type == "Int256" %} Arrow::Int256.new(x) {% elsif type == "Float16" %} Arrow::Float16.new(x) {% else %} x.to_{{ type.downcase.gsub(/uint/, "u").gsub(/int/, "i").gsub(/float/, "f").id }}! {% end %} } }, pool: pool),
        {% end %}
        Arrow::Decimal128Array.new(bytes(Slice.new(200) { |i| Int128.new(i - 100) << 64 }, pool), 200, whole.validity.try(&.retain), DT.decimal128(38, 2)),
        Arrow::BooleanArray.from_nullable(raw.map(&.try(&.even?)), pool: pool),
        Arrow::Utf8ViewArray.from_nullable(texts, pool: pool),
        Arrow::BinaryViewArray.from_nullable(texts.map(&.try(&.to_slice)), pool: pool),
        Arrow::FixedSizeBinaryArray.from_nullable(texts.map(&.try { |t| t.rjust(9)[0, 9].to_slice }), 9, pool: pool),
        Arrow::IntervalArray.from_day_time(raw.map(&.try { |x| Arrow::IntervalDayTime.new(x, -x) }), pool: pool),
        Arrow::StructArray.new(["n"], [whole.retain] of Arrow::ColumnArray, 200),
        whole,
      ] of Arrow::ColumnArray {% end %}
      # An empty list, short ones, and one across several words of the validity, all of
      # them in a slice that does not begin at a whole byte.
      ends = [0, 0, 1, 5, 190]
      children.each do |child|
        part = child.slice(5, 190)
        list = Arrow::ListArray.new(bytes(Slice.new(5) { |i| ends[i] }, pool), part, 4)
        plain = Arrow::RowEncoder.encode([list] of Arrow::ColumnArray, 4, pool: pool)
        ordered = Arrow::RowEncoder.encode_sortable([list] of Arrow::ColumnArray, 4, [true], [true], pool: pool)
        cells = Arrow::RowEncoder.encode([part] of Arrow::ColumnArray, 190, pool: pool)
        keys = Arrow::RowEncoder.encode_sortable([part] of Arrow::ColumnArray, 190, [true], [true], pool: pool)
        4.times do |row|
          range = ends[row]...ends[row + 1]
          expected = IO::Memory.new
          expected.write_byte(1_u8)
          expected.write_bytes(range.size.to_u32, IO::ByteFormat::LittleEndian)
          range.each { |i| expected.write(cells.row_bytes(i)) }
          plain.row_bytes(row).should eq(expected.to_slice)
          expected.clear
          expected.write_byte(1_u8)
          range.each { |i| expected.write_byte(0xFE_u8); expected.write(keys.row_bytes(i)) }
          expected.write_byte(0xFF_u8)
          ordered.row_bytes(row).should eq(expected.to_slice)
        end
        {plain, ordered, cells, keys, list, child}.each(&.release)
      end
    end
  end

  it "refuses rows whose length does not fit, before it reads them" do
    with_checked_pool do |pool|
      views = Arrow::AlignedBuffer.allocate(16, pool: pool)
      views.as_ptr(Arrow::StringView)[0] = Arrow::StringView.new(Int32::MAX - 2, 0_u32, 0, 0)
      data = Arrow::AlignedBuffer.allocate(64, pool: pool)
      text = Arrow::Utf8ViewArray.new(views, [data], 1)
      number = Arrow::Int64Array.from_values([1_i64], pool: pool)
      {[text], [text, number], [number, text]}.each do |columns|
        expect_raises(Arrow::UnsupportedError, /exceeds/) do
          Arrow::RowEncoder.encode(columns.map(&.as(Arrow::ColumnArray)), 1, pool: pool)
        end
      end
      {text, number}.each(&.release)
    end
  end

  it "raises for released columns and leaves no memory behind" do
    with_checked_pool do |pool|
      words = Arrow::Utf8ViewArray.from_values(["a", "b"], pool: pool)
      columns = [words, ints([1, 2], pool), Arrow::ConstantArray.new(ints([1], pool), 2)] of Arrow::ColumnArray
      columns.each do |column|
        column.release
        expect_raises(Arrow::ReleasedError) { Arrow::RowEncoder.encode([column], 2, pool: pool) }
        expect_raises(Arrow::ReleasedError) { Arrow::RowEncoder.encode_sortable([column], 2, pool: pool) }
      end
    end
  end
end
