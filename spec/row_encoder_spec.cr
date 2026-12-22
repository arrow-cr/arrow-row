require "./spec_helper"

describe Arrow::RowEncoder do
  it "uses 64-bit arena offsets in EncodedRows and roundtrips all core types" do
    with_checked_pool do |pool|
      c_i64 = Arrow::Int64Array.from_nullable([10_i64, nil, -30_i64, 40_i64], pool: pool)
      c_f64 = Arrow::Float64Array.from_nullable([-0.0, 0.0, Float64::NAN, 3.25], pool: pool)
      c_bool = Arrow::BooleanArray.from_nullable([true, false, nil, true], pool: pool)
      c_str = Arrow::Utf8ViewArray.from_nullable(["short", nil, "very-long-out-of-line-key-payload", ""], pool: pool)

      cols = [c_i64, c_f64, c_bool, c_str] of Arrow::ColumnArray
      encoded = Arrow::RowEncoder.encode(cols, 4, pool)

      encoded.offsets_ptr.should be_a(Pointer(UInt64))
      encoded.offsets.byte_length.should eq((5 * sizeof(UInt64)).to_i64)
      encoded.offsets.size.should eq(5 * sizeof(UInt64))

      decoded = Arrow::RowEncoder.decode(
        encoded.data.data_ptr,
        encoded.offsets_ptr,
        4,
        cols.map(&.data_type),
        pool
      )
      decoded[0].as(Arrow::Int64Array).to_a.should eq([10_i64, nil, -30_i64, 40_i64])
      decoded[1].as(Arrow::Float64Array)[0].should eq(0.0)
      decoded[1].as(Arrow::Float64Array)[1].should eq(0.0)
      decoded[1].as(Arrow::Float64Array)[2].not_nil!.nan?.should be_true
      decoded[1].as(Arrow::Float64Array)[3].should eq(3.25)
      decoded[2].as(Arrow::BooleanArray).to_a.should eq([true, false, nil, true])
      decoded[3].as(Arrow::Utf8ViewArray).to_a.should eq(["short", nil, "very-long-out-of-line-key-payload", ""])

      off32_buf = Arrow::AlignedBuffer.allocate(5 * sizeof(UInt32), pool: pool, zero: false)
      5.times { |i| off32_buf.as_ptr(UInt32)[i] = encoded.offsets_ptr[i].to_u32 }
      decoded32 = Arrow::RowEncoder.decode(
        encoded.data.data_ptr,
        off32_buf.as_ptr(UInt32),
        4,
        cols.map(&.data_type),
        pool
      )
      decoded32[0].as(Arrow::Int64Array).to_a.should eq([10_i64, nil, -30_i64, 40_i64])
      decoded32[3].as(Arrow::Utf8ViewArray).to_a.should eq(["short", nil, "very-long-out-of-line-key-payload", ""])

      off32_buf.release
      decoded32.each(&.release)
      decoded.each(&.release)
      encoded.release
      cols.each(&.release)
    end
  end

  it "roundtrips fast-path (UInt64/Int64 + Utf8View) RowEncoder with 64-bit offsets" do
    with_checked_pool do |pool|
      u64 = Arrow::UInt64Array.from_values([1_u64, 2_u64, 3_u64], pool: pool)
      i64 = Arrow::Int64Array.from_values([-1_i64, 0_i64, 99_i64], pool: pool)
      strs = Arrow::Utf8ViewArray.from_values(["alpha", "long-string-exceeding-twelve-bytes", "z"], pool: pool)

      enc_u = Arrow::RowEncoder.encode([u64, strs] of Arrow::ColumnArray, 3, pool)
      dec_u = Arrow::RowEncoder.decode(enc_u.data.data_ptr, enc_u.offsets_ptr, 3, [u64.data_type, strs.data_type], pool)
      dec_u[0].as(Arrow::UInt64Array).to_a.should eq([1_u64, 2_u64, 3_u64])
      dec_u[1].as(Arrow::Utf8ViewArray).to_a.should eq(["alpha", "long-string-exceeding-twelve-bytes", "z"])

      enc_i = Arrow::RowEncoder.encode([i64, strs] of Arrow::ColumnArray, 3, pool)
      dec_i = Arrow::RowEncoder.decode(enc_i.data.data_ptr, enc_i.offsets_ptr, 3, [i64.data_type, strs.data_type], pool)
      dec_i[0].as(Arrow::Int64Array).to_a.should eq([-1_i64, 0_i64, 99_i64])
      dec_i[1].as(Arrow::Utf8ViewArray).to_a.should eq(["alpha", "long-string-exceeding-twelve-bytes", "z"])

      dec_u.each(&.release)
      enc_u.release
      dec_i.each(&.release)
      enc_i.release
      u64.release
      i64.release
      strs.release
    end
  end

  it "hashes unaligned byte pointers identically to aligned pointers and matches hash_utf8_key" do
    with_checked_pool do |pool|
      [0, 1, 3, 7, 8, 9, 15, 16, 17, 33].each do |len|
        payload = Bytes.new(len) { |i| ((i * 37 + 13) & 0xFF).to_u8 }
        aligned = Arrow::AlignedBuffer.from_bytes(payload, pool: pool)
        expected = Arrow::RowEncoder.hash_bytes(aligned.data_ptr, len)

        padded = Arrow::AlignedBuffer.allocate(len + 16, pool: pool, zero: true)
        (1..7).each do |misalign|
          if len > 0
            (padded.data_ptr + misalign).copy_from(payload.to_unsafe, len)
          end
          actual = Arrow::RowEncoder.hash_bytes(padded.data_ptr + misalign, len)
          actual.should eq(expected)
        end

        padded.release
        aligned.release
      end

      samples = (0..40).map { |len| "a" * len } + ["GET /api/v1/users", "POST /api/v1/orders"]
      col = Arrow::Utf8ViewArray.from_values(samples, pool: pool)
      enc = Arrow::RowEncoder.encode([col] of Arrow::ColumnArray, samples.size, pool)
      samples.each_with_index do |s, i|
        expected_h = Arrow::RowEncoder.hash_bytes(enc.row_ptr(i), enc.row_len(i))
        raw = s.to_slice
        Arrow::RowEncoder.hash_utf8_key(raw.to_unsafe, raw.size).should eq(expected_h)
      end
      enc.release
      col.release
    end
  end

  it "encodes and decodes Decimal128, BinaryView, Interval, ConstantArray, and NullColumnArray" do
    with_checked_pool do |pool|
      dec = Arrow::Decimal128Array.from_nullable([12345_i128, nil, -99_i128], 18, 2, pool: pool)
      bin = Arrow::BinaryViewArray.from_nullable([Bytes[0, 1], nil, Bytes[9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14]], pool: pool)
      iv = Arrow::IntervalArray.from_month_day_nano([
        Arrow::IntervalMonthDayNano.new(1, 2, 3_i64),
        nil,
        Arrow::IntervalMonthDayNano.new(-1, -2, -3_i64),
      ], pool: pool)
      ca = Arrow::ConstantArray.new(Arrow::Int64Array.from_values([77_i64], pool: pool), 3)
      na = Arrow::NullColumnArray.new(3)

      cols = [dec, bin, iv, ca, na] of Arrow::ColumnArray
      enc = Arrow::RowEncoder.encode(cols, 3, pool)
      decoded = Arrow::RowEncoder.decode(enc.data.data_ptr, enc.offsets_ptr, 3, cols.map(&.data_type), pool)

      decoded[0].as(Arrow::Decimal128Array).to_a.should eq([12345_i128, nil, -99_i128])
      decoded[1].as(Arrow::BinaryViewArray).to_a.should eq([Bytes[0, 1], nil, Bytes[9, 8, 7, 6, 5, 4, 3, 2, 1, 0, 11, 12, 13, 14]])
      decoded[2].as(Arrow::IntervalArray).to_a.should eq([
        Arrow::IntervalMonthDayNano.new(1, 2, 3_i64),
        nil,
        Arrow::IntervalMonthDayNano.new(-1, -2, -3_i64),
      ])
      decoded[3].as(Arrow::Int64Array).to_a.should eq([77_i64, 77_i64, 77_i64])
      decoded[4].as(Arrow::NullColumnArray).length.should eq(3)

      decoded.each(&.release)
      enc.release
      cols.each(&.release)
    end
  end

  it "produces strictly order-preserving memcmp keys via encode_sortable" do
    with_checked_pool do |pool|
      i64 = Arrow::Int64Array.from_nullable([10_i64, Int64::MIN, -1_i64, 0_i64, Int64::MAX, nil], pool: pool)
      enc_i = Arrow::RowEncoder.encode_sortable([i64] of Arrow::ColumnArray, 6, pool: pool)
      order_i = (0...6).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_i.row_bytes(a), enc_i.row_bytes(b)) }
      order_i.map { |r| i64[r] }.should eq([Int64::MIN, -1_i64, 0_i64, 10_i64, Int64::MAX, nil])
      enc_i.release

      enc_id = Arrow::RowEncoder.encode_sortable([i64] of Arrow::ColumnArray, 6, descending: [true], nulls_first: [true], pool: pool)
      order_id = (0...6).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_id.row_bytes(a), enc_id.row_bytes(b)) }
      order_id.map { |r| i64[r] }.should eq([nil, Int64::MAX, 10_i64, 0_i64, -1_i64, Int64::MIN])
      enc_id.release
      i64.release

      f64 = Arrow::Float64Array.from_nullable([Float64::NAN, 1.5, -Float64::INFINITY, -2.5, 0.0, Float64::INFINITY, nil], pool: pool)
      enc_f = Arrow::RowEncoder.encode_sortable([f64] of Arrow::ColumnArray, 7, pool: pool)
      order_f = (0...7).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_f.row_bytes(a), enc_f.row_bytes(b)) }
      sorted_f = order_f.map { |r| f64[r] }
      sorted_f[0].should eq(-Float64::INFINITY)
      sorted_f[1].should eq(-2.5)
      sorted_f[2].should eq(0.0)
      sorted_f[3].should eq(1.5)
      sorted_f[4].should eq(Float64::INFINITY)
      sorted_f[5].not_nil!.nan?.should be_true
      sorted_f[6].should be_nil
      enc_f.release
      f64.release

      bv = Arrow::BinaryViewArray.from_values([
        Bytes[0, 1],
        Bytes[0],
        Bytes.empty,
        Bytes[0, 0],
        Bytes[0],
        Bytes[1],
      ], pool: pool)
      tie = Arrow::Int32Array.from_values([1_i32, 20_i32, 1_i32, 1_i32, 10_i32, 1_i32], pool: pool)
      enc_b = Arrow::RowEncoder.encode_sortable([bv, tie] of Arrow::ColumnArray, 6, pool: pool)
      order_b = (0...6).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_b.row_bytes(a), enc_b.row_bytes(b)) }
      order_b.map { |r| {bv[r], tie[r]} }.should eq([
        {Bytes.empty, 1_i32},
        {Bytes[0], 10_i32},
        {Bytes[0], 20_i32},
        {Bytes[0, 0], 1_i32},
        {Bytes[0, 1], 1_i32},
        {Bytes[1], 1_i32},
      ])
      enc_b.release
      tie.release
      bv.release

      big_pos = 10_i128 ** 30
      big_neg = -(10_i128 ** 30)
      dec = Arrow::Decimal128Array.from_nullable([big_pos, 0_i128, big_neg, -1_i128, 1_i128, nil], 38, 2, pool: pool)
      enc_d = Arrow::RowEncoder.encode_sortable([dec] of Arrow::ColumnArray, 6, pool: pool)
      order_d = (0...6).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_d.row_bytes(a), enc_d.row_bytes(b)) }
      order_d.map { |r| dec[r] }.should eq([big_neg, -1_i128, 0_i128, 1_i128, big_pos, nil])
      enc_d.release
      dec.release
    end
  end

  it "releases partial allocations on MemoryLimitError during decode" do
    with_checked_pool do |enc_pool|
      c_i64 = Arrow::Int64Array.from_nullable([1_i64, nil, 3_i64, 4_i64, 5_i64, 6_i64, 7_i64, 8_i64], pool: enc_pool)
      c_f64 = Arrow::Float64Array.from_nullable([1.5, 2.5, nil, 4.5, 5.5, 6.5, 7.5, 8.5], pool: enc_pool)
      c_bool = Arrow::BooleanArray.from_nullable([true, false, true, nil, false, true, false, true], pool: enc_pool)
      c_str = Arrow::Utf8ViewArray.from_nullable(["a", "b", "c", nil, "long-out-of-line-string-payload", "f", "g", "h"], pool: enc_pool)
      cols = [c_i64, c_f64, c_bool, c_str] of Arrow::ColumnArray
      dts = cols.map(&.data_type)
      encoded = Arrow::RowEncoder.encode(cols, 8, enc_pool)

      [64_i64, 128_i64, 192_i64, 256_i64, 384_i64, 512_i64, 768_i64].each do |lim|
        with_checked_pool(limit_bytes: lim) do |dec_pool|
          begin
            decoded = Arrow::RowEncoder.decode(encoded.data.data_ptr, encoded.offsets_ptr, 8, dts, dec_pool)
            decoded.each(&.release)
          rescue Arrow::MemoryLimitError
            dec_pool.used_bytes.should eq(0_i64)
            dec_pool.live_allocations.should eq(0_i64)
          end
        end
      end

      encoded.release
      cols.each(&.release)
    end
  end
end
