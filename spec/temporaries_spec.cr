require "./spec_helper"
require "arrow-buffer/arrow/eager_gc"

# Arguments that nothing else refers to may be collected while a kernel runs, together with
# their memory. Only optimised builds do so (`crystal spec --release`).

private module Temporary
  # Not inlined, or the caller may still have the address of the result on its stack.
  @[NoInline]
  def self.columns(pool : Arrow::MemoryPool) : Array(Arrow::ColumnArray)
    [
      Arrow::Int64Array.from_nullable(Array(Int64?).new(300) { |i| i % 5 == 0 ? nil : (i % 70).to_i64 }, pool: pool),
      Arrow::Utf8ViewArray.from_nullable(Array(String?).new(300) { |i| i % 7 == 0 ? nil : "a value of some length #{i % 9}" }, pool: pool),
    ] of Arrow::ColumnArray
  end

  @[NoInline]
  def self.encoded(pool : Arrow::MemoryPool, count : Int32) : Arrow::EncodedRows
    Arrow::RowEncoder.encode(columns(pool).first(count), 300, pool)
  end

  @[NoInline]
  def self.sortable(pool : Arrow::MemoryPool, count : Int32) : Arrow::EncodedRows
    Arrow::RowEncoder.encode_sortable(columns(pool).first(count), 300, pool: pool)
  end

  @[NoInline]
  def self.every_second(pool : Arrow::MemoryPool) : Arrow::SelectionVector
    Arrow::SelectionVector.from_indices(Array(UInt32).new(150) { |i| (i * 2).to_u32 }, pool: pool)
  end
end

describe "Arrow::RowEncoder with temporary arguments" do
  {1, 2}.each do |count|
    it "encodes, decodes and sorts #{count} column(s)" do
      pool = Arrow::MemoryPool.new
      columns = Temporary.columns(pool).first(count)
      types = columns.map(&.data_type)
      order = Temporary.sortable(pool, count).sort_indices(pool).to_a
      Arrow::EagerGC.run do
        decoded = Arrow::RowEncoder.decode(Temporary.encoded(pool, count), types, pool)
        decoded.zip(columns) { |copy, column| copy.value_equal?(column).should be_true }
        decoded = Arrow::RowEncoder.decode_sortable(Temporary.sortable(pool, count), types, pool: pool)
        decoded.zip(columns) { |copy, column| copy.value_equal?(column).should be_true }
        Temporary.sortable(pool, count).sort_indices(pool).to_a.should eq(order)
        Arrow::RowEncoder.sort_indices(Temporary.columns(pool).first(count), 300, pool: pool).to_a.should eq(order)
      end
      Arrow.keep_alive(columns)
    end
  end

  it "encodes and sorts selected rows" do
    pool = Arrow::MemoryPool.new
    columns = Temporary.columns(pool)
    selection = Temporary.every_second(pool)
    plain = Arrow::RowEncoder.encode(columns, 150, pool, selection)
    sortable = Arrow::RowEncoder.encode_sortable(columns, 150, pool: pool, selection: selection)
    order = sortable.sort_indices(pool).to_a
    Arrow::EagerGC.run do
      copy = Arrow::RowEncoder.encode(columns, 150, pool, Temporary.every_second(pool))
      150.times { |row| copy.row_bytes(row).should eq(plain.row_bytes(row)) }
      copy = Arrow::RowEncoder.encode_sortable(columns, 150, pool: pool, selection: Temporary.every_second(pool))
      150.times { |row| copy.row_bytes(row).should eq(sortable.row_bytes(row)) }
      Arrow::RowEncoder.sort_indices(columns, 150, pool: pool, selection: Temporary.every_second(pool)).to_a.should eq(order)
    end
    Arrow.keep_alive(selection, plain, sortable)
  end
end
