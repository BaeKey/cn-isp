#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""cn-isp-v4.xdb / cn-isp-v6.xdb 命令行查询与测试工具（纯标准库，零启动解析）。

兼容本仓库生成的 cn-isp-v4.xdb / cn-isp-v6.xdb，也兼容官方 ip2region v2/v3 xdb 文件。

用法示例:
  1. 查询单个或多个 IP（自动根据 IPv4/IPv6 选择对应 xdb）:
     python3 query_cn_isp.py 114.114.114.114 223.5.5.5 2400:3200::1

  2. 指定自定义 xdb 路径:
     python3 query_cn_isp.py --v4 /path/to/cn-isp-v4.xdb 113.81.174.1

  3. 批量查询文件（兼容每行一个 IP 或 "label\\t1.2.3, 4.5.6" 名单格式）:
     python3 query_cn_isp.py --file ../ip-db-compare-demo/real_ips.txt

  4. 查看段数排名前 N 的 省份|运营商 统计:
     python3 query_cn_isp.py --stats 30

  5. 不传 IP 直接进入交互模式:
     python3 query_cn_isp.py
"""

import argparse
import collections
import ipaddress
import os
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from geoip_pipeline.xdb import XdbSearcher


def _parse_ip_file(path: str):
    items = []
    with open(path, "r", encoding="utf-8") as f:
        for raw_line in f:
            line = raw_line.strip()
            if not line or line.startswith("#") or line.startswith("(Count:"):
                continue
            if "\t" in line:
                label, rest = line.split("\t", 1)
                for token in rest.split(","):
                    t = token.strip()
                    if not t:
                        continue
                    if t.count(".") == 2:
                        t = t + ".1"
                    items.append((t, label.strip()))
            else:
                token = line.split()[0]
                if token.count(".") == 2:
                    token = token + ".1"
                items.append((token, None))
    return items


def _collect_stats(db: XdbSearcher):
    counts = collections.Counter()
    for i in range(db.segment_count):
        pos = db.start_index_ptr + i * db.seg_size
        if db.ip_version == 4:
            _, _, dlen, dptr = struct.unpack_from("<IIHI", db.data, pos)
        else:
            dlen, dptr = struct.unpack_from("<HI", db.data, pos + 32)
        val = db.data[dptr:dptr + dlen].decode("utf-8", errors="replace")
        counts[val] += 1
    return counts


def _lookup_dual(v4_db, v6_db, ip_str: str):
    addr = ipaddress.ip_address(ip_str.strip())
    db = v4_db if addr.version == 4 else v6_db
    if db is None:
        raise RuntimeError(f"未加载 IPv{addr.version} 数据库文件")
    return db.lookup(str(addr))


def _print_result(ip_str: str, res, elapsed_us: float, expected=None):
    prefix = f"[{expected}] " if expected else ""
    if res is None:
        print(f"{prefix}{ip_str:<18} -> 未命中 (海外 / 港澳台 / 缺省)   [{elapsed_us:.1f} µs]")
        return
    val, sip, eip = res
    if "|" in val:
        parts = val.split("|", 1)
        detail = f"省份={parts[0]}, 运营商={parts[1]}"
    else:
        detail = val
    print(f"{prefix}{ip_str:<18} -> {val:<16} ({detail}, 区间={sip}~{eip})   [{elapsed_us:.1f} µs]")


def main():
    base_dir = os.path.dirname(os.path.abspath(__file__))
    parser = argparse.ArgumentParser(description="查询 cn-isp-v4.xdb / cn-isp-v6.xdb")
    parser.add_argument("ips", nargs="*", help="要查询的 IPv4 或 IPv6 地址（不填则进入交互模式）")
    parser.add_argument("--v4", default=os.path.join(base_dir, "cn-isp-v4.xdb"), help="IPv4 xdb 路径")
    parser.add_argument("--v6", default=os.path.join(base_dir, "cn-isp-v6.xdb"), help="IPv6 xdb 路径")
    parser.add_argument("--file", help="批量查询文件")
    parser.add_argument("--stats", type=int, nargs="?", const=30, default=None, help="显示段数排名前 N 的分组")
    args = parser.parse_args()

    v4_db = v6_db = None
    if os.path.isfile(args.v4):
        t0 = time.perf_counter()
        v4_db = XdbSearcher(args.v4)
        print(
            f"已加载 IPv4: {args.v4} | xdb v{v4_db.version} | 段数: {v4_db.segment_count} | "
            f"大小: {len(v4_db.data) / 1024:.1f} KB | 加载耗时: {(time.perf_counter() - t0) * 1000:.2f} ms"
        )
    if os.path.isfile(args.v6):
        t0 = time.perf_counter()
        v6_db = XdbSearcher(args.v6)
        print(
            f"已加载 IPv6: {args.v6} | xdb v{v6_db.version} | 段数: {v6_db.segment_count} | "
            f"大小: {len(v6_db.data) / 1024:.1f} KB | 加载耗时: {(time.perf_counter() - t0) * 1000:.2f} ms"
        )

    if v4_db is None and v6_db is None:
        print(f"错误: 找不到 {args.v4} 或 {args.v6}", file=sys.stderr)
        print("请先生成/下载 xdb 文件，或通过 --v4 / --v6 指定路径。", file=sys.stderr)
        sys.exit(1)

    if args.stats is not None:
        counts = collections.Counter()
        if v4_db:
            counts.update(_collect_stats(v4_db))
        if v6_db:
            counts.update(_collect_stats(v6_db))
        print(f"\nTop {args.stats} 分组（按 xdb 段数排序）:")
        for key, cnt in counts.most_common(args.stats):
            print(f"  {key:<20} {cnt:>8} 段")
        if not args.ips and not args.file:
            return

    if args.file:
        items = _parse_ip_file(args.file)
        hit = 0
        total_us = 0.0
        for ip_str, expected in items:
            t0 = time.perf_counter()
            try:
                res = _lookup_dual(v4_db, v6_db, ip_str)
            except Exception as e:
                print(f"{ip_str:<18} -> 查询失败 ({e})")
                continue
            elapsed_us = (time.perf_counter() - t0) * 1e6
            total_us += elapsed_us
            if res is not None:
                hit += 1
            _print_result(ip_str, res, elapsed_us, expected=expected)
        if items:
            print(
                f"\n总计: {len(items)} 条 | 命中: {hit} ({hit / len(items) * 100:.1f}%) | "
                f"平均耗时: {total_us / len(items):.2f} µs/次"
            )
        return

    if args.ips:
        for ip_str in args.ips:
            t0 = time.perf_counter()
            try:
                res = _lookup_dual(v4_db, v6_db, ip_str)
            except Exception as e:
                print(f"{ip_str:<18} -> 查询失败 ({e})")
                continue
            elapsed_us = (time.perf_counter() - t0) * 1e6
            _print_result(ip_str, res, elapsed_us)
        return

    print("\n进入交互模式，请输入 IPv4 / IPv6 地址（输入 q 退出）:")
    while True:
        try:
            line = input("IP> ").strip()
        except (EOFError, KeyboardInterrupt):
            print()
            break
        if not line:
            continue
        if line.lower() in ("q", "quit", "exit"):
            break
        t0 = time.perf_counter()
        try:
            res = _lookup_dual(v4_db, v6_db, line)
        except Exception as e:
            print(f"  查询失败: {e}")
            continue
        elapsed_us = (time.perf_counter() - t0) * 1e6
        _print_result(line, res, elapsed_us)


if __name__ == "__main__":
    main()
