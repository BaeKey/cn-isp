#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""源 1：nmgliangwei/qqwry.ipdb（纯真 -> IPIP.net ipdb，IPv4 + IPv6）。

原始格式：4 字节 meta 长度 + JSON meta + 128 位二叉 trie。
拆包：遍历整棵树，只取 `country_code` 字段，输出统一格式 Dataset。
"""
import collections
import json
import os
import struct
import sys

from ..fetch import curl, download
from ..model import Dataset, SourceSpec

SPEC = SourceSpec(
    name='qqwry', family='cz88', role='core',
    license='原作者及纯真（CZ88.NET）', update='weekly',
    description='纯真数据库 IPIP.net 格式版，只取 country_code',
    lineage='纯真 / CZ88 中文库',
    repo='https://github.com/nmgliangwei/qqwry.ipdb',
)

RAW = 'https://raw.githubusercontent.com/nmgliangwei/qqwry.ipdb/main/qqwry.ipdb'
MIRROR = 'https://cdn.jsdelivr.net/gh/nmgliangwei/qqwry.ipdb@main/qqwry.ipdb'
FILENAME = 'qqwry.ipdb'


def probe(cache_dir):
    """4 KiB Range 读 ipdb 元数据里的 build 时间戳，避免下载 42 MB 全库。"""
    p = os.path.join(cache_dir, 'qqwry-head.bin')
    curl(RAW, p, byte_range='0-4095', timeout=120)
    d = open(p, 'rb').read()
    n = struct.unpack_from('>I', d, 0)[0]
    return {'build': json.loads(d[4:4 + n])['build'], 'head': p}


def fetch(cache_dir, probe=None):
    return [download([RAW, MIRROR], os.path.join(cache_dir, FILENAME))]


class IPDB:
    def __init__(self, path):
        with open(path, 'rb') as f:
            raw = f.read()
        meta_len = struct.unpack_from('>I', raw, 0)[0]
        self.meta = json.loads(raw[4:4 + meta_len].decode('utf-8'))
        self.data = raw[4 + meta_len:]
        self.node_count = self.meta['node_count']
        self.node_end = self.node_count * 8
        if len(self.data) != self.meta['total_size']:
            raise ValueError('ipdb size mismatch: truncated download?')
        if self.meta.get('ip_version', 1) & 2 == 0:
            raise ValueError('upstream ipdb has no IPv6 data')
        fields = self.meta['fields']
        lang_off = next(iter(self.meta['languages'].values()))
        self.ci = lang_off + fields.index('country_code')
        self.ni = (lang_off + fields.index('country_name')
                   if 'country_name' in fields else -1)
        self._cache = {}

    def resolve(self, ptr):
        v = self._cache.get(ptr)
        if v is None:
            r = ptr - self.node_count + self.node_end
            size = struct.unpack_from('>H', self.data, r)[0]
            parts = self.data[r + 2:r + 2 + size].decode('utf-8').split('\t')
            code = parts[self.ci] if len(parts) > self.ci else ''
            name = parts[self.ni] if self.ni >= 0 and len(parts) > self.ni else ''
            v = (code.strip().upper(), name)
            self._cache[ptr] = v
        return v

    def country_ranges(self):
        """Walk the whole trie. Yield (tag, bits, start, end) grouped by version."""
        data, nc = self.data, self.node_count
        v4 = collections.defaultdict(list)
        v6 = collections.defaultdict(list)
        stack = [(0, 0, 0)]
        while stack:
            node, pfx, depth = stack.pop()
            if depth >= 128:
                continue
            base = pfx << 1
            for bit in (0, 1):
                v = struct.unpack_from('>I', data, node * 8 + bit * 4)[0]
                np, nd = base | bit, depth + 1
                if v > nc:
                    code, _ = self.resolve(v)
                    if not (len(code) == 2 and code.isalpha()):
                        continue
                    tag = code.lower()
                    full = np << (128 - nd)
                    if nd >= 96 and (full >> 32) == 0xffff:
                        start, size, bits = full & 0xffffffff, 1 << (32 - (nd - 96)), 32
                    else:
                        start, size, bits = full, 1 << (128 - nd), 128
                    (v4 if bits == 32 else v6)[tag].append((start, start + size - 1))
                elif v < nc:
                    stack.append((v, np, nd))
        return v4, v6


def parse(cache_dir, valid_cc=None, verbose=True):
    db = IPDB(os.path.join(cache_dir, FILENAME))
    v4, v6 = db.country_ranges()
    out = Dataset(name=SPEC.name, family=SPEC.family, build=db.meta['build'],
                  files=[FILENAME])
    for tag, rs in v4.items():
        if valid_cc is None or tag in valid_cc:
            out.setdefault(tag, []).extend((32, s, e) for s, e in rs)
    for tag, rs in v6.items():
        if valid_cc is None or tag in valid_cc:
            out.setdefault(tag, []).extend((128, s, e) for s, e in rs)
    if verbose:
        print('[qqwry] build=%s %d tags / %d ranges'
              % (db.meta['build'], len(out), out.rows), file=sys.stderr)
    return out
