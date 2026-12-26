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

      decoded = Arrow::RowEncoder.decode(encoded, cols.map(&.data_type), pool)
      decoded[0].as(Arrow::Int64Array).to_a.should eq([10_i64, nil, -30_i64, 40_i64])
      decoded[1].as(Arrow::Float64Array)[0].should eq(0.0)
      decoded[1].as(Arrow::Float64Array)[1].should eq(0.0)
      decoded[1].as(Arrow::Float64Array)[2].not_nil!.nan?.should be_true
      decoded[1].as(Arrow::Float64Array)[3].should eq(3.25)
      decoded[2].as(Arrow::BooleanArray).to_a.should eq([true, false, nil, true])
      decoded[3].as(Arrow::Utf8ViewArray).to_a.should eq(["short", nil, "very-long-out-of-line-key-payload", ""])

      off32_buf = Arrow::AlignedBuffer.allocate(5 * sizeof(UInt32), pool: pool, zero: false)
      5.times { |i| off32_buf.as_ptr(UInt32)[i] = encoded.offsets_ptr[i].to_u32 }
      decoded32 = Arrow::RowEncoder.unsafe_decode(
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
      dec_u = Arrow::RowEncoder.decode(enc_u, [u64.data_type, strs.data_type], pool)
      dec_u[0].as(Arrow::UInt64Array).to_a.should eq([1_u64, 2_u64, 3_u64])
      dec_u[1].as(Arrow::Utf8ViewArray).to_a.should eq(["alpha", "long-string-exceeding-twelve-bytes", "z"])

      enc_i = Arrow::RowEncoder.encode([i64, strs] of Arrow::ColumnArray, 3, pool)
      dec_i = Arrow::RowEncoder.decode(enc_i, [i64.data_type, strs.data_type], pool)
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
      decoded = Arrow::RowEncoder.decode(enc, cols.map(&.data_type), pool)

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
            decoded = Arrow::RowEncoder.decode(encoded, dts, dec_pool)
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

  it "validates row_count, column lengths, and selection bounds in encode, encode_sortable, and decode" do
    with_checked_pool do |pool|
      col = Arrow::Int64Array.from_values([1_i64, 2_i64, 3_i64], pool: pool)
      cols = [col] of Arrow::ColumnArray

      expect_raises(ArgumentError) { Arrow::RowEncoder.encode(cols, -1, pool) }
      expect_raises(ArgumentError) { Arrow::RowEncoder.encode(cols, 4, pool) }
      expect_raises(ArgumentError) { Arrow::RowEncoder.encode_sortable(cols, -1, pool: pool) }
      expect_raises(ArgumentError) { Arrow::RowEncoder.encode_sortable(cols, 4, pool: pool) }

      empty_enc = Arrow::RowEncoder.encode(cols, 0, pool)
      empty_enc.row_count.should eq(0)
      empty_enc.data.byte_length.should eq(0_i64)
      empty_enc.offsets_ptr[0].should eq(0_u64)

      expect_raises(ArgumentError) do
        Arrow::RowEncoder.unsafe_decode(empty_enc.data.data_ptr, empty_enc.offsets_ptr, -1, [Arrow::DataType.int64], pool)
      end

      off32 = Arrow::AlignedBuffer.allocate(sizeof(UInt32).to_i64, pool: pool, zero: true)
      expect_raises(ArgumentError) do
        Arrow::RowEncoder.unsafe_decode(empty_enc.data.data_ptr, off32.as_ptr(UInt32), -1, [Arrow::DataType.int64], pool)
      end
      off32.release

      empty_dec = Arrow::RowEncoder.decode(empty_enc, [Arrow::DataType.int64], pool)
      empty_dec.size.should eq(1)
      empty_dec[0].length.should eq(0)
      empty_dec.each(&.release)
      empty_enc.release

      empty_sort = Arrow::RowEncoder.encode_sortable(cols, 0, pool: pool)
      empty_sort.row_count.should eq(0)
      empty_sort.data.byte_length.should eq(0_i64)
      empty_sort.release

      sel_bad = Arrow::SelectionVector.from_indices([0_u32, 3_u32], pool: pool)
      expect_raises(ArgumentError) { Arrow::RowEncoder.encode(cols, 3, pool, selection: sel_bad) }
      expect_raises(Arrow::IndexOutOfBoundsError) { Arrow::RowEncoder.encode(cols, 2, pool, selection: sel_bad) }
      expect_raises(ArgumentError) { Arrow::RowEncoder.encode_sortable(cols, 3, pool: pool, selection: sel_bad) }
      expect_raises(Arrow::IndexOutOfBoundsError) { Arrow::RowEncoder.encode_sortable(cols, 2, pool: pool, selection: sel_bad) }
      sel_bad.release

      col.release
    end
  end

  it "roundtrips DictionaryArray (Utf8View, BinaryView, Int64) including value-level nulls" do
    with_checked_pool do |pool|
      # 1. Standard Utf8View dictionary with repeated inline & out-of-line strings + key-level nulls
      raw_u = Arrow::Utf8ViewArray.from_nullable(
        ["east", nil, "very-long-region-name-west", "east", "very-long-region-name-west", nil],
        pool: pool
      )
      dict_u = Arrow::DictionaryArray.encode(raw_u, pool: pool)
      raw_u.release

      # 2. Dictionary with value-level null inside dictionary values
      val_with_null = Arrow::Utf8ViewArray.from_nullable(["alpha", nil, "long-dictionary-entry"], pool: pool)
      k_with_null = Arrow::Int32Array.from_nullable([0_i32, 1_i32, 2_i32, nil, 0_i32, 2_i32], pool: pool)
      dict_val_null = Arrow::DictionaryArray.new(k_with_null, val_with_null)

      # 3. Dictionary with Int64 values
      int_dict_vals = Arrow::Int64Array.from_values([100_i64, 200_i64], pool: pool)
      int_dict_keys = Arrow::Int32Array.from_nullable([1_i32, 0_i32, nil, 1_i32, 0_i32, 1_i32], pool: pool)
      dict_i64 = Arrow::DictionaryArray.new(int_dict_keys, int_dict_vals)

      # 4. Dictionary with BinaryView values
      bin_dict_vals = Arrow::BinaryViewArray.from_values([Bytes[1, 2], Bytes[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13]], pool: pool)
      bin_dict_keys = Arrow::Int32Array.from_nullable([0_i32, 1_i32, 0_i32, nil, 1_i32, 0_i32], pool: pool)
      dict_bin = Arrow::DictionaryArray.new(bin_dict_keys, bin_dict_vals)

      cols = [dict_u, dict_val_null, dict_i64, dict_bin] of Arrow::ColumnArray
      enc = Arrow::RowEncoder.encode(cols, 6, pool)
      dec = Arrow::RowEncoder.decode(enc, cols.map(&.data_type), pool)

      du = dec[0].as(Arrow::DictionaryArray)
      du.data_type.should eq(dict_u.data_type)
      du.dictionary_size.should eq(2)
      (0...6).map { |i| du.value_string_at?(i) }.should eq(
        ["east", nil, "very-long-region-name-west", "east", "very-long-region-name-west", nil]
      )

      dvn = dec[1].as(Arrow::DictionaryArray)
      (0...6).map { |i| dvn.value_string_at?(i) }.should eq(
        ["alpha", nil, "long-dictionary-entry", nil, "alpha", "long-dictionary-entry"]
      )

      di = dec[2].as(Arrow::DictionaryArray)
      di_vals = di.values.as(Arrow::Int64Array)
      (0...6).map { |i| di.null?(i) ? nil : di_vals[di.key_at(i)] }.should eq(
        [200_i64, 100_i64, nil, 200_i64, 100_i64, 200_i64]
      )

      db = dec[3].as(Arrow::DictionaryArray)
      db.dictionary_size.should eq(2)
      db_vals = db.values.as(Arrow::BinaryViewArray)
      (0...6).map { |i| db.null?(i) ? nil : db_vals[db.key_at(i)] }.should eq([
        Bytes[1, 2],
        Bytes[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        Bytes[1, 2],
        nil,
        Bytes[0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13],
        Bytes[1, 2],
      ])

      # Sortable encoding on DictionaryArray with value-level null
      enc_sort = Arrow::RowEncoder.encode_sortable([dict_val_null] of Arrow::ColumnArray, 6, pool: pool)
      order = (0...6).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_sort.row_bytes(a), enc_sort.row_bytes(b)) }
      order.map { |r| dict_val_null.value_string_at?(r) }.should eq(
        ["alpha", "alpha", "long-dictionary-entry", "long-dictionary-entry", nil, nil]
      )
      enc_sort.release

      # Single-column decode preserves caller's offsets buffer untouched
      enc_single = Arrow::RowEncoder.encode([dict_u] of Arrow::ColumnArray, 6, pool)
      orig_offsets = (0..6).map { |i| enc_single.offsets_ptr[i] }
      dec_single = Arrow::RowEncoder.decode(enc_single, [dict_u.data_type], pool)
      (0..6).map { |i| enc_single.offsets_ptr[i] }.should eq(orig_offsets)
      ds = dec_single[0].as(Arrow::DictionaryArray)
      (0...6).map { |i| ds.value_string_at?(i) }.should eq(
        ["east", nil, "very-long-region-name-west", "east", "very-long-region-name-west", nil]
      )
      dec_single.each(&.release)
      enc_single.release

      dec.each(&.release)
      enc.release
      cols.each(&.release)
    end
  end

  it "supports SelectionVector in encode and encode_sortable" do
    with_checked_pool do |pool|
      i64 = Arrow::Int64Array.from_nullable([10_i64, nil, 30_i64, 40_i64, 50_i64], pool: pool)
      strs = Arrow::Utf8ViewArray.from_nullable(["zero", "one", "two-long-string-entry", nil, "four"], pool: pool)
      bools = Arrow::BooleanArray.from_nullable([true, false, true, false, nil], pool: pool)
      cols = [i64, strs, bools] of Arrow::ColumnArray

      sel = Arrow::SelectionVector.from_indices([4_u32, 2_u32, 1_u32, 0_u32], pool: pool)
      enc = Arrow::RowEncoder.encode(cols, sel.length, pool, selection: sel)
      dec = Arrow::RowEncoder.decode(enc, cols.map(&.data_type), pool)

      dec[0].as(Arrow::Int64Array).to_a.should eq([50_i64, 30_i64, nil, 10_i64])
      dec[1].as(Arrow::Utf8ViewArray).to_a.should eq(["four", "two-long-string-entry", "one", "zero"])
      dec[2].as(Arrow::BooleanArray).to_a.should eq([nil, true, false, true])

      enc_s = Arrow::RowEncoder.encode_sortable([i64, strs] of Arrow::ColumnArray, sel.length, descending: [false, true], nulls_first: [true, false], pool: pool, selection: sel)
      order = (0...sel.length).to_a.sort { |a, b| Arrow::RowEncoder.compare_sortable_bytes(enc_s.row_bytes(a), enc_s.row_bytes(b)) }
      order.map { |r| i64[sel[r].to_i32] }.should eq([nil, 10_i64, 30_i64, 50_i64])

      enc_s.release
      dec.each(&.release)
      enc.release
      sel.release
      cols.each(&.release)
    end
  end

  it "hashes unaligned short and long UTF-8 keys cleanly via hash_utf8_key" do
    with_checked_pool do |pool|
      [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 13, 25].each do |len|
        str = String.build(len) { |io| len.times { |i| io << ('a'.ord + (i % 26)).chr } }
        col = Arrow::Utf8ViewArray.from_values([str], pool: pool)
        enc = Arrow::RowEncoder.encode([col] of Arrow::ColumnArray, 1, pool)
        expected = Arrow::RowEncoder.hash_bytes(enc.row_ptr(0), enc.row_len(0))

        padded = Arrow::AlignedBuffer.allocate(len + 16, pool: pool, zero: true)
        (1..7).each do |misalign|
          if len > 0
            (padded.data_ptr + misalign).copy_from(str.to_unsafe, len)
          end
          Arrow::RowEncoder.hash_utf8_key(padded.data_ptr + misalign, len).should eq(expected)
        end

        padded.release
        enc.release
        col.release
      end
    end
  end

  it "releases partial allocations on MemoryLimitError during encode, encode_sortable, and dictionary decode" do
    with_checked_pool do |src_pool|
      c_i64 = Arrow::Int64Array.from_nullable([1_i64, nil, 3_i64, 4_i64, 5_i64, 6_i64, 7_i64, 8_i64], pool: src_pool)
      raw_s = Arrow::Utf8ViewArray.from_nullable(["a", "b", "c", nil, "long-out-of-line-string-payload", "a", "b", "h"], pool: src_pool)
      c_dict = Arrow::DictionaryArray.encode(raw_s, pool: src_pool)
      raw_s.release
      cols = [c_i64, c_dict] of Arrow::ColumnArray
      dts = cols.map(&.data_type)
      encoded = Arrow::RowEncoder.encode(cols, 8, src_pool)

      [64_i64, 128_i64, 192_i64, 256_i64, 384_i64].each do |lim|
        with_checked_pool(limit_bytes: lim) do |p|
          begin
            e = Arrow::RowEncoder.encode(cols, 8, p)
            e.release
          rescue Arrow::MemoryLimitError
            p.used_bytes.should eq(0_i64)
            p.live_allocations.should eq(0_i64)
          end

          begin
            es = Arrow::RowEncoder.encode_sortable(cols, 8, pool: p)
            es.release
          rescue Arrow::MemoryLimitError
            p.used_bytes.should eq(0_i64)
            p.live_allocations.should eq(0_i64)
          end

          begin
            d = Arrow::RowEncoder.decode(encoded, dts, p)
            d.each(&.release)
          rescue Arrow::MemoryLimitError
            p.used_bytes.should eq(0_i64)
            p.live_allocations.should eq(0_i64)
          end
        end
      end

      encoded.release
      cols.each(&.release)
    end
  end

  it "sorts multi-column EncodedRows via sort_indices (radix + full tie-break + nulls + zero leaks)" do
    with_checked_pool do |pool|
      n = 512
      i64 = Arrow::Int64Array.from_nullable(Array(Int64?).new(n) { |i| i % 17 == 0 ? nil : ((i * 97) % 40 - 20).to_i64 }, pool: pool)
      f64 = Arrow::Float64Array.from_nullable(Array(Float64?).new(n) { |i| i % 23 == 0 ? nil : (((i * 53) % 100).to_f64 * 0.25 - 12.5) }, pool: pool)
      strs = Arrow::Utf8ViewArray.from_nullable(
        Array(String?).new(n) { |i| i % 19 == 0 ? nil : (i.even? ? "s#{i % 30}" : "long-sort-key-payload-#{(i * 13) % 50}") },
        pool: pool
      )
      cols = [i64, f64, strs] of Arrow::ColumnArray
      enc = Arrow::RowEncoder.encode_sortable(cols, n, descending: [false, true, false], nulls_first: [true, false, false], pool: pool)

      sel = enc.sort_indices(pool)
      sel.length.should eq(n)
      # Verify sorted order is monotonically non-decreasing under compare_sortable_bytes
      (0...(n - 1)).each do |k|
        a = sel.indices_ptr[k].to_i32
        b = sel.indices_ptr[k + 1].to_i32
        Arrow::RowEncoder.compare_sortable_bytes(enc.row_bytes(a), enc.row_bytes(b)).should be <= 0
      end
      # Verify permutation contains every index 0...n exactly once
      sel.to_a.sort.should eq((0...n).map(&.to_u32).to_a)
      sel.release

      # MemoryLimitError zero-leak check during sort_indices
      [512_i64, 2048_i64, 4096_i64].each do |lim|
        with_checked_pool(limit_bytes: lim) do |p|
          begin
            s = enc.sort_indices(p)
            s.release
          rescue Arrow::MemoryLimitError
            p.used_bytes.should eq(0_i64)
            p.live_allocations.should eq(0_i64)
          end
        end
      end

      enc.release
      cols.each(&.release)
    end
  end

  it "keeps equal keys in input order in sort_indices (stable, ascending and descending, all size paths)" do
    with_checked_pool do |pool|
      # 100/200 rows take the small path; 256+ the radix path. The long shared
      # string prefix forces full-row tie-breaking.
      [100, 200, 256, 1000].each do |n|
        ints = Array(Int64).new(n) { |i| ((i * 7) % 5).to_i64 }
        strs = Array(String).new(n) { |i| "shared-prefix-#{(i * 11) % 4}" }
        nums = Arrow::Int64Array.from_values(ints, pool: pool)
        text = Arrow::Utf8ViewArray.from_values(strs, pool: pool)
        [{nums, false}, {nums, true}, {text, false}, {text, true}].each do |col, desc|
          enc = Arrow::RowEncoder.encode_sortable([col] of Arrow::ColumnArray, n, descending: [desc], nulls_first: [true], pool: pool)
          sel = enc.sort_indices(pool)
          keys = col.is_a?(Arrow::Int64Array) ? ints.map(&.to_s) : strs
          expected = (0...n).to_a.sort do |a, b|
            c = desc ? keys[b] <=> keys[a] : keys[a] <=> keys[b]
            c == 0 ? a <=> b : c
          end
          sel.to_a.should eq(expected.map(&.to_u32))
          sel.release
          enc.release
        end
        nums.release
        text.release
      end
    end
  end
end

describe "Arrow::RowEncoder.encode without enough memory" do
  it "gives everything back when the nulls of a run-end encoded column cannot be counted" do
    source = Arrow::MemoryPool.new(limit_bytes: 128_i64)
    ends = Arrow::Int32Array.from_values([600, 1200], pool: source)
    # One allocation for the ends, and none left for a bitmap of all rows.
    column = Arrow::RunEndEncodedArray.new(ends, Arrow::NullColumnArray.new(2), 1200)
    with_checked_pool do |pool|
      expect_raises(Arrow::MemoryLimitError) { Arrow::RowEncoder.encode([column] of Arrow::ColumnArray, 1200, pool) }
      pool.used_bytes.should eq(0)
    end
    column.release
    source.used_bytes.should eq(0)
  end
end
