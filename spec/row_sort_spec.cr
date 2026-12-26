require "./spec_helper"

private alias RowEncoder = Arrow::RowEncoder

private def check_order(rows : Arrow::EncodedRows, pool, label) : Array(UInt32)
  order = rows.sort_indices(pool)
  got = order.to_a
  order.release
  want = (0...rows.row_count).to_a.sort! do |a, b|
    c = rows.row_bytes(a) <=> rows.row_bytes(b)
    c == 0 ? a <=> b : c
  end
  fail "wrong order for #{label}" unless got.map(&.to_i) == want
  got
end

describe "Arrow::EncodedRows#sort_indices" do
  # Shapes picked to reach the counting sort, packed and wide radix passes, the
  # null-tag split, ties beyond the key and the nesting limit.
  it "sorts stably for every key shape" do
    rng = Random.new(11)
    n = 3000
    with_checked_pool do |pool|
      ints = {
        "constant"   => Array.new(n) { 7_i64 },
        "small"      => Array.new(n) { rng.rand(-50_i64..50_i64) },
        "medium"     => Array.new(n) { rng.rand(-10_i64 ** 9..10_i64 ** 9) },
        "full"       => Array.new(n) { rng.rand(Int64::MIN..Int64::MAX) },
        "outlier"    => Array.new(n) { |i| i == 17 ? Int64::MAX : i == 18 ? Int64::MIN : rng.rand(100_000_i64) },
        "powers"     => Array.new(n) { 1_i64 << rng.rand(63) },
        "descending" => Array.new(n) { |i| -i.to_i64 },
      }
      strings = {
        "short"    => Array.new(n) { "k#{rng.rand(1000)}" },
        "prefixed" => Array.new(n) { "a-long-shared-prefix-#{rng.rand(500)}" },
        "late"     => Array.new(n) { "#{rng.rand(3)}#{"m" * 45}#{rng.rand(40)}" },
        "lengths"  => Array.new(n) { "a" * rng.rand(200) },
        "zeros"    => Array.new(n) { "\0" * rng.rand(60) },
      }
      ints.each do |name, values|
        {0.0, 0.3}.each do |nulls|
          col = Arrow::Int64Array.from_nullable(values.map { |v| rng.rand < nulls ? nil : v }, pool: pool)
          set = [col] of Arrow::ColumnArray
          [{false, false}, {true, true}].each do |desc, nulls_first|
            rows = RowEncoder.encode_sortable(set, n, [desc], [nulls_first], pool)
            want = check_order(rows, pool, name)
            rows.release
            direct = RowEncoder.sort_indices(set, n, [desc], [nulls_first], pool)
            direct.to_a.should eq(want)
            direct.release
          end
          col.release
        end
      end
      low = Arrow::Int32Array.from_values(Array.new(n) { rng.rand(5) }, pool: pool)
      strings.each do |name, values|
        col = Arrow::Utf8ViewArray.from_values(values, pool: pool)
        [[col] of Arrow::ColumnArray, [low, col] of Arrow::ColumnArray].each do |set|
          rows = RowEncoder.encode_sortable(set, n, pool: pool)
          check_order(rows, pool, name)
          rows.release
        end
        # Rows that may be prefixes of each other (not produced by the encoder).
        data = Arrow::AlignedBuffer.from_bytes(values.join.to_slice, pool: pool)
        offsets = Arrow::AlignedBuffer.allocate((n + 1) * 8, pool: pool)
        at = 0_u64
        values.each_with_index { |v, i| offsets.as_ptr(UInt64)[i] = at; at += v.bytesize }
        offsets.as_ptr(UInt64)[n] = at
        rows = Arrow::EncodedRows.new(data, offsets, n)
        check_order(rows, pool, "raw #{name}")
        rows.release
        col.release
      end
      low.release
    end
  end

  it "sorts short strings whose first and last varying bits are 64 bits apart" do
    rng = Random.new(1)
    firsts = %w(É Z a Å é J ñ)
    texts = Array.new(1000) { firsts.sample(rng) + String.build { |io| rng.rand(0..6).times { io << 'a' + rng.rand(26) } } }
    with_checked_pool do |pool|
      col = Arrow::Utf8ViewArray.from_values(texts, pool: pool)
      order = RowEncoder.sort_indices([col] of Arrow::ColumnArray, texts.size, pool: pool)
      order.to_a.map { |row| texts[row] }.should eq(texts.sort)
      order.release
      col.release
    end
  end

  it "counting-sorts every integer width directly, including extremes and nulls" do
    with_checked_pool do |pool|
      {% for t in %w(Int8 Int16 Int32 Int64 UInt8 UInt16 UInt32 UInt64) %}
        {
          [{{t.id}}::MAX, {{t.id}}::MIN, nil, {{t.id}}::MAX, {{t.id}}::MIN] => [1, 4, 0, 3, 2],
          [{{t.id}}::MAX, {{t.id}}::MAX - 1, nil, {{t.id}}::MAX - 2]        => [3, 1, 0, 2],
          [nil, nil] of {{t.id}}?                                          => [0, 1],
        }.each do |values, want|
          col = Arrow::{{t.id}}Array.from_nullable(values.map(&.as({{t.id}}?)), pool: pool)
          order = RowEncoder.sort_indices([col] of Arrow::ColumnArray, values.size, pool: pool)
          order.to_a.map(&.to_i).should eq(want)
          order.release
          col.release
        end
      {% end %}
    end
  end

  it "releases its scratch buffers when the pool limit is hit" do
    with_checked_pool do |src|
      n = 5000
      ints = Arrow::Int64Array.from_values(Array.new(n) { |i| i.to_i64 &* 0x9E3779B97F4A7C15_u64.to_i64! }, pool: src)
      bits = Arrow::BooleanArray.from_nullable(Array.new(n) { |i| i % 3 == 0 ? nil : i.even? }, pool: src)
      rows = RowEncoder.encode_sortable([bits, ints] of Arrow::ColumnArray, n, pool: src)
      raised = 0
      (1..30).each do |step|
        limited = Arrow::MemoryPool.new(limit_bytes: step * 10_000_i64)
        begin
          rows.sort_indices(limited).release
        rescue Arrow::MemoryLimitError
          raised += 1
        end
        limited.live_allocations.should eq(0)
        limited.trim_cache
      end
      raised.should be > 0
      rows.release
      bits.release
      ints.release
    end
  end
end
