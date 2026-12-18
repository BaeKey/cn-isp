#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""地址区间运算：合并、去重、CIDR 化、等价断言。

合并（union）与去重（dedup）在这里被拆成独立、可单测的纯函数：
    merge_ranges      —— 排序后归并重叠/相邻区间
    range_to_cidrs    —— 把一个区间拆成最小对齐 CIDR 集
    dedup_tag         —— 单个 tag 的完整去重管线（这就是"去重"）
    union_datasets    —— 跨源按 tag 取并集
    assert_exact_union—— 硬保证：产物地址集合 == 全部源地址集合
"""
from .model import private_ranges


def merge_ranges(ranges):
    if not ranges:
        return []
    ranges.sort()
    out = []
    cs, ce = ranges[0]
    for s, e in ranges[1:]:
        if s <= ce + 1:
            ce = max(ce, e)
        else:
            out.append((cs, ce))
            cs, ce = s, e
    out.append((cs, ce))
    return out


def range_to_cidrs(start, end, bits):
    """Smallest set of aligned CIDRs covering [start, end]."""
    while start <= end:
        by_align = (start & -start) if start else 1 << (bits - 1)
        by_remain = 1 << ((end - start + 1).bit_length() - 1)
        size = min(by_align, by_remain)
        yield start, bits - size.bit_length() + 1
        start += size


def dedup_tag(ranges):
    """Merge overlapping/adjacent ranges, emit smallest aligned CIDR set."""
    out = []
    for bits in (32, 128):
        rs = [(s, e) for b, s, e in ranges if b == bits]
        if rs:
            for s, e in merge_ranges(rs):
                out.extend((n, p, bits) for n, p in range_to_cidrs(s, e, bits))
    return out


def union_datasets(sources, tags=None, *, private=True):
    """按 tag 取全部源并集并去重，返回 {tag: [(n,p,bits)]}。"""
    if tags is None:
        tags = set()
        for d in sources.values():
            tags |= set(d)
        tags = sorted(tags | ({'private'} if private else set()))
    out = {}
    for tag in tags:
        rs = []
        for d in sources.values():
            rs.extend(d.get(tag, []))
        if tag == 'private' and private:
            rs += private_ranges()
        out[tag] = dedup_tag(rs)
    return out


def sorted_ranges(cidrs, bits):
    return merge_ranges([(n, n + (1 << (bits - p)) - 1)
                         for n, p, b in cidrs if b == bits])


def overlap_count(a, b):
    """(overlapping range pairs, total addresses) of two sorted range lists."""
    i = j = pairs = n = 0
    while i < len(a) and j < len(b):
        s, e = max(a[i][0], b[j][0]), min(a[i][1], b[j][1])
        if s <= e:
            pairs += 1
            n += e - s + 1
        if a[i][1] < b[j][1]:
            i += 1
        else:
            j += 1
    return pairs, n


def assert_exact_union(merged, sources):
    """Hard guarantee: merged == union of ALL sources, address for address.

    sources: {name: Dataset}. For every tag and IP version, the sorted
    disjoint range sets must be identical -- no address dropped, and no gap
    accidentally swallowed. Checked on every build so a future refactor
    cannot silently shrink the dataset.
    """
    all_tags = set(merged) | {'private'}
    for d in sources.values():
        all_tags |= set(d)
    tags = sorted(all_tags)
    for tag in tags:
        for bits in (32, 128):
            src = []
            for d in sources.values():
                src += [(s, e) for b, s, e in d.get(tag, []) if b == bits]
            if tag == 'private':
                src += [(s, e) for b, s, e in private_ranges() if b == bits]
            u = merge_ranges(src)
            m = sorted_ranges(merged[tag], bits)
            if u != m:
                for i in range(max(len(u), len(m))):
                    a = u[i] if i < len(u) else None
                    b = m[i] if i < len(m) else None
                    if a != b:
                        raise AssertionError(
                            'address set changed: tag=%s v%d at range %d union=%s merged=%s'
                            % (tag, bits, i, a, b))
                raise AssertionError('address set changed: tag=%s v%d' % (tag, bits))
    return len(tags), len(sources)
