#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""标准 ip2region xdb v3 (Structure30) 编解码与校验器（纯标准库，支持 IPv4 与 IPv6）。

二进制布局完全兼容 lionsoul2014/ip2region v3 官方 Go/Python/Java/C/Rust 查询库：
  - Header (256 bytes):
      [0..2)   version           uint16 LE = 3 (Structure30)
      [2..4)   index_policy      uint16 LE = 1 (VectorIndex)
      [4..8)   created_at        uint32 LE = Unix timestamp
      [8..12)  start_index_ptr   uint32 LE = 首个段索引偏移
      [12..16) end_index_ptr     uint32 LE = 最后一个段索引偏移
      [16..18) ip_version        uint16 LE = 4 (IPv4) 或 6 (IPv6)
      [18..20) runtime_ptr_bytes uint16 LE = 4
      [20..256) reserved zeros
  - VectorIndex (256 * 256 * 8 = 524,288 bytes, offset 256..524,544):
      按 IP 前两个字节 (il0, il1) 索引，每项 (start_ptr uint32 LE, end_ptr uint32 LE)
      其中 end_ptr 为开区间终点 (start_ptr + count * seg_size)
  - Data Region (offset 524,544..start_index_ptr):
      去重后的 UTF-8 归属字符串（例如 "上海|电信"、"上海|阿里云"、"江苏|BGP"）
  - Segment Index Region (offset start_index_ptr..EOF):
      IPv4 (14 bytes): start_ip(4B LE) + end_ip(4B LE) + data_len(2B LE) + data_ptr(4B LE)
      IPv6 (38 bytes): start_ip(16B BE) + end_ip(16B BE) + data_len(2B LE) + data_ptr(4B LE)
"""

import ipaddress
import struct
import time

STRUCTURE_30 = 3
VECTOR_INDEX_POLICY = 1
HEADER_LEN = 256
VECTOR_INDEX_ROWS = 256
VECTOR_INDEX_COLS = 256
VECTOR_INDEX_SIZE = 8
VECTOR_INDEX_TOTAL = VECTOR_INDEX_ROWS * VECTOR_INDEX_COLS * VECTOR_INDEX_SIZE
DATA_START_OFFSET = HEADER_LEN + VECTOR_INDEX_TOTAL  # 524544

SEG_SIZE_V4 = 14
SEG_SIZE_V6 = 38


def merge_adjacent_labeled(ranges):
    """合并相邻且归属完全相同的区间，输入需已按起点排序且无重叠。"""
    if not ranges:
        return []
    out = []
    cs, ce, ck = ranges[0]
    for s, e, k in ranges[1:]:
        if s == ce + 1 and k == ck:
            ce = e
        else:
            out.append((cs, ce, ck))
            cs, ce, ck = s, e, k
    out.append((cs, ce, ck))
    return out


def split_by_vector_bucket(ranges, ip_version):
    """按 IP 前两字节 (il0, il1) 边界切分区间，确保每条段索引只落在一个 VectorIndex 桶内。"""
    shift = 16 if ip_version == 4 else 112
    mask = (1 << shift) - 1
    out = []
    for s, e, k in ranges:
        sb = s >> shift
        eb = e >> shift
        if sb == eb:
            out.append((sb, s, e, k))
            continue
        cur = s
        for b in range(sb, eb + 1):
            b_end = (b << shift) | mask
            seg_end = e if b == eb else b_end
            out.append((b, cur, seg_end, k))
            cur = seg_end + 1
    return out


def write_xdb(path, ranges, ip_version, created_at=None):
    """将互不重叠的 [(start_int, end_int, value_str), ...] 写入标准 xdb v3 文件。

    返回统计信息 dict: {segments, unique_values, file_size, created_at}
    """
    if ip_version not in (4, 6):
        raise ValueError(f'unsupported ip_version: {ip_version}')
    if created_at is None:
        created_at = int(time.time())

    seg_size = SEG_SIZE_V4 if ip_version == 4 else SEG_SIZE_V6

    # 1. 排序 + 合并相邻同值区间 + 按 VectorIndex (il0, il1) 边界切分
    sorted_ranges = sorted(ranges, key=lambda r: r[0])
    merged = merge_adjacent_labeled(sorted_ranges)
    segments = split_by_vector_bucket(merged, ip_version)

    # 2. 构建去重的数据区
    data_buf = bytearray()
    data_map = {}  # value_str -> (data_len, data_ptr)
    for _, _, _, val in segments:
        if val not in data_map:
            encoded = val.encode('utf-8')
            if len(encoded) > 0xFFFF:
                raise ValueError(f'value too long (>65535 bytes): {val[:32]!r}')
            ptr = DATA_START_OFFSET + len(data_buf)
            data_buf.extend(encoded)
            data_map[val] = (len(encoded), ptr)

    # 3. 构建段索引区与 VectorIndex
    start_index_ptr = DATA_START_OFFSET + len(data_buf) if segments else 0
    vec_buf = bytearray(VECTOR_INDEX_TOTAL)
    seg_buf = bytearray(len(segments) * seg_size)

    bucket_first = {}
    bucket_last_end = {}

    pack_v4 = struct.Struct('<IIHI').pack_into
    pack_v6_tail = struct.Struct('<HI').pack_into

    for idx, (bucket, s, e, val) in enumerate(segments):
        dlen, dptr = data_map[val]
        off = idx * seg_size
        abs_ptr = start_index_ptr + off
        if ip_version == 4:
            pack_v4(seg_buf, off, s, e, dlen, dptr)
        else:
            seg_buf[off:off + 16] = s.to_bytes(16, 'big')
            seg_buf[off + 16:off + 32] = e.to_bytes(16, 'big')
            pack_v6_tail(seg_buf, off + 32, dlen, dptr)

        if bucket not in bucket_first:
            bucket_first[bucket] = abs_ptr
        bucket_last_end[bucket] = abs_ptr + seg_size

    pack_vec = struct.Struct('<II').pack_into
    for bucket, sp in bucket_first.items():
        pack_vec(vec_buf, bucket * VECTOR_INDEX_SIZE, sp, bucket_last_end[bucket])

    end_index_ptr = (start_index_ptr + (len(segments) - 1) * seg_size) if segments else 0
    total_size = DATA_START_OFFSET + len(data_buf) + len(seg_buf)
    if total_size > 0xFFFFFFFF:
        raise ValueError(f'xdb file exceeds 4GB uint32 pointer limit: {total_size}')

    # 4. 组装 256 字节 Header
    header = bytearray(HEADER_LEN)
    struct.pack_into(
        '<HHIIIHH',
        header,
        0,
        STRUCTURE_30,
        VECTOR_INDEX_POLICY,
        int(created_at) & 0xFFFFFFFF,
        start_index_ptr,
        end_index_ptr,
        ip_version,
        4,
    )

    with open(path, 'wb') as f:
        f.write(header)
        f.write(vec_buf)
        f.write(data_buf)
        f.write(seg_buf)

    return {
        'segments': len(segments),
        'unique_values': len(data_map),
        'file_size': total_size,
        'created_at': int(created_at),
    }


class XdbSearcher:
    """标准 ip2region xdb v3 查询器（零启动解析，支持 IPv4 与 IPv6）。"""

    def __init__(self, path):
        with open(path, 'rb') as f:
            self.data = f.read()
        if len(self.data) < DATA_START_OFFSET:
            raise ValueError(f'invalid xdb file (too small): {path}')

        (
            self.version,
            self.index_policy,
            self.created_at,
            self.start_index_ptr,
            self.end_index_ptr,
            ip_ver,
            self.ptr_bytes,
        ) = struct.unpack_from('<HHIIIHH', self.data, 0)

        # 兼容 xdb v2（ip_version 字段为 0，默认 IPv4）与 v3（ip_version 为 4 或 6）
        self.ip_version = ip_ver if ip_ver in (4, 6) else 4
        self.seg_size = SEG_SIZE_V4 if self.ip_version == 4 else SEG_SIZE_V6
        self.segment_count = (
            (self.end_index_ptr - self.start_index_ptr) // self.seg_size + 1
            if self.start_index_ptr > 0 and self.end_index_ptr >= self.start_index_ptr
            else 0
        )

    def lookup(self, ip_str):
        """查询单个 IP，命中返回 (value_str, start_ip_str, end_ip_str)，未命中返回 None。"""
        addr = ipaddress.ip_address(ip_str.strip())
        if addr.version != self.ip_version:
            raise ValueError(f'IP version mismatch: got IPv{addr.version}, db is IPv{self.ip_version}')

        ip_bytes = addr.packed
        vec_off = HEADER_LEN + (ip_bytes[0] * VECTOR_INDEX_COLS + ip_bytes[1]) * VECTOR_INDEX_SIZE
        s_ptr, e_ptr = struct.unpack_from('<II', self.data, vec_off)
        if s_ptr == 0 or e_ptr <= s_ptr:
            return None

        lo = 0
        hi = (e_ptr - s_ptr) // self.seg_size - 1

        if self.ip_version == 4:
            target = int.from_bytes(ip_bytes, 'big')
            while lo <= hi:
                mid = (lo + hi) >> 1
                pos = s_ptr + mid * SEG_SIZE_V4
                sip, eip, dlen, dptr = struct.unpack_from('<IIHI', self.data, pos)
                if target < sip:
                    hi = mid - 1
                elif target > eip:
                    lo = mid + 1
                else:
                    val = self.data[dptr:dptr + dlen].decode('utf-8', errors='replace')
                    return val, str(ipaddress.IPv4Address(sip)), str(ipaddress.IPv4Address(eip))
        else:
            while lo <= hi:
                mid = (lo + hi) >> 1
                pos = s_ptr + mid * SEG_SIZE_V6
                sip_b = self.data[pos:pos + 16]
                if ip_bytes < sip_b:
                    hi = mid - 1
                else:
                    eip_b = self.data[pos + 16:pos + 32]
                    if ip_bytes > eip_b:
                        lo = mid + 1
                    else:
                        dlen, dptr = struct.unpack_from('<HI', self.data, pos + 32)
                        val = self.data[dptr:dptr + dlen].decode('utf-8', errors='replace')
                        return (
                            val,
                            str(ipaddress.IPv6Address(sip_b)),
                            str(ipaddress.IPv6Address(eip_b)),
                        )
        return None


def verify_xdb(path, expected_ip_version=None):
    """校验 xdb 文件头部、VectorIndex、段有序性、零重叠及 `省份|运营商` UTF-8 内容。"""
    db = XdbSearcher(path)
    if db.version != STRUCTURE_30:
        raise AssertionError(f'unexpected xdb version: {db.version}')
    if expected_ip_version is not None and db.ip_version != expected_ip_version:
        raise AssertionError(f'expected IPv{expected_ip_version}, got IPv{db.ip_version}')

    if db.segment_count == 0:
        raise AssertionError(f'empty xdb file: {path}')

    prev_end = -1
    entries = set()
    for i in range(db.segment_count):
        pos = db.start_index_ptr + i * db.seg_size
        if db.ip_version == 4:
            sip, eip, dlen, dptr = struct.unpack_from('<IIHI', db.data, pos)
        else:
            sip = int.from_bytes(db.data[pos:pos + 16], 'big')
            eip = int.from_bytes(db.data[pos + 16:pos + 32], 'big')
            dlen, dptr = struct.unpack_from('<HI', db.data, pos + 32)

        if sip > eip:
            raise AssertionError(f'invalid segment #{i}: start > end')
        if sip <= prev_end:
            raise AssertionError(f'overlap or disorder at segment #{i}: {sip} <= {prev_end}')
        prev_end = eip

        val = db.data[dptr:dptr + dlen].decode('utf-8')
        if '|' not in val:
            raise AssertionError(f'unexpected value format (missing |): {val!r}')
        entries.add(val)

    return {
        'ip_version': db.ip_version,
        'segments': db.segment_count,
        'unique_entries': len(entries),
        'file_size': len(db.data),
    }
