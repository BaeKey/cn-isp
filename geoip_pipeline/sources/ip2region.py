#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""源 8：lionsoul2014/ip2region 原始数据（隔离源，不进核心 cn 并集）。

原始格式：7 段竖线分隔
    start|end|Country|Province|City|ISP|iso-alpha2-code
只取最后一段 ISO 国家码，省/市/ISP 全部丢弃。
"""
import ipaddress
import os
import sys

from ..fetch import download, git_blob_shas
from ..model import Dataset, SourceSpec

SPEC = SourceSpec(
    name='ip2region', family='ip2region', role='optional',
    license='Apache-2.0 OR MIT', update='irregular (repo actively maintained)',
    description='社区数据 + [Data_Updates] Issues + GPS/WIFI 定位等自定义数据',
    lineage='社区 + Issues + GPS/WIFI 设备定位',
    repo='https://github.com/lionsoul2014/ip2region',
    in_core_union=False,
)

BASE = 'https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data'
MIRROR = 'https://cdn.jsdelivr.net/gh/lionsoul2014/ip2region@master/data'
FILES = {'ipv4_source.txt': 32, 'ipv6_source.txt': 128}
REPO = 'lionsoul2014/ip2region'


def probe(cache_dir, token=None):
    """git blob sha 作缓存 key：上游未更新时 113 MB 零下载。"""
    shas = git_blob_shas(REPO, 'master', token)
    return {'v4': shas['data/ipv4_source.txt'],
            'v6': shas['data/ipv6_source.txt'],
            'cache_key': shas['data/ipv4_source.txt'][:16] +
                         shas['data/ipv6_source.txt'][:16]}


def fetch(cache_dir, probe=None):
    os.makedirs(cache_dir, exist_ok=True)
    out = []
    for f in FILES:
        out.append(download([BASE + '/' + f, MIRROR + '/' + f],
                            os.path.join(cache_dir, f), timeout=900))
    return out


def parse_file(path, bits, valid_cc=None):
    skipped = 0
    with open(path, 'r', encoding='utf-8', errors='replace') as f:
        for line in f:
            if '|' not in line:
                continue
            p = line.rstrip('\r\n').split('|')
            if len(p) < 7:
                skipped += 1
                continue
            cc = p[6].strip().lower()
            if len(cc) != 2 or not cc.isalpha():
                skipped += 1
                continue
            if valid_cc is not None and cc not in valid_cc:
                skipped += 1
                continue
            try:
                s = int(ipaddress.ip_address(p[0].strip()))
                e = int(ipaddress.ip_address(p[1].strip()))
            except ValueError:
                skipped += 1
                continue
            if s > e or e >= (1 << bits) or (':' in p[0]) != (bits == 128):
                skipped += 1
                continue
            yield cc, bits, s, e
    if skipped:
        print('[ip2region] %s: skipped %d reserved/non-ISO/invalid rows'
              % (os.path.basename(path), skipped), file=sys.stderr)


def parse(cache_dir, valid_cc=None, verbose=True):
    out = Dataset(name=SPEC.name, family=SPEC.family, files=[])
    for name, bits in FILES.items():
        path = os.path.join(cache_dir, name)
        if not os.path.exists(path):
            if verbose:
                print('[ip2region] %s MISSING (skipped)' % name, file=sys.stderr)
            continue
        n = 0
        for cc, b, s, e in parse_file(path, bits, valid_cc=valid_cc):
            out.setdefault(cc, []).append((bits, s, e))
            n += 1
        out.meta['files'].append(name)
        if verbose:
            print('[ip2region] %-20s %8d rows' % (name, n), file=sys.stderr)
    return out
