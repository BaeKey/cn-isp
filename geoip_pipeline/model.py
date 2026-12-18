#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""统一数据格式与源规格（整个流水线的唯一契约）。

统一格式 Dataset
----------------
所有上游无论原来是什么格式（ipdb 二进制 trie / v2ray protobuf dat /
CSV / 竖线分隔 TXT / RIR delegated 统计），在进入合并与裁决前一律拆成：

    {tag: [(bits, start, end), ...]}

    tag   : 小写 ISO 3166-1 alpha-2 国家码，或服务/特殊类别名
    bits  : 32 (IPv4) 或 128 (IPv6)
    start / end : 整数表示的闭区间地址

这是"地址集合"语义，不携带省市 / ASN / 运营商等字段，也不承诺唯一归属。
`Dataset.meta` 只放审计信息，不参与任何计算。

统一格式的磁盘形式见 sources.base.write_normalized / read_normalized：
    TSV (gzip 可选)：tag \\t bits \\t start \\t end
"""
import collections
import hashlib
import ipaddress

IP_VERSIONS = (32, 128)

# RFC special-use / private networks. 上游"保留地址/未分配地址"在 IPv6 里
# 极度碎片化，用紧凑的标准列表让 `private` tag 保持小而确定。
PRIVATE = [
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8',
    '169.254.0.0/16', '172.16.0.0/12', '192.0.0.0/24', '192.0.2.0/24',
    '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4',
    '::/128', '::1/128', '64:ff9b::/96', '100::/64', '2001::/23',
    '2001:db8::/32', 'fc00::/7', 'fe80::/10', 'ff00::/8',
]


class Dataset(dict):
    """{tag: [(bits,start,end)]} + 审计元数据。"""

    def __init__(self, *args, **meta):
        super().__init__(*args)
        self.meta = dict(meta)

    @property
    def rows(self):
        return sum(len(v) for v in self.values())


class SourceSpec:
    """一个数据库源的静态描述；决定它如何参与合并与投票。

    role:
        core      —— 进核心并集版 geoip.dat / 极简版
        optional  —— 只参与投票裁决，或进显式可选的全并集
        benchmark —— RIR 权威基准，只做审计与最后兜底
    """

    def __init__(self, name, family, role, *, license, update, description,
                 lineage, repo, in_core_union=True, abstain=False,
                 provider=None):
        self.name = name
        self.family = family
        self.role = role
        self.license = license
        self.update = update
        self.description = description
        self.lineage = lineage
        self.repo = repo
        self.in_core_union = in_core_union
        self.abstain = abstain
        self.provider = provider or name      # 由哪个适配器模块负责拉取/拆包

    def as_dict(self):
        return {k: v for k, v in self.__dict__.items() if not k.startswith('_')}


def private_ranges():
    out = []
    for s in PRIVATE:
        n = ipaddress.ip_network(s)
        bits = n.max_prefixlen
        start = int(n.network_address)
        out.append((bits, start, start + (1 << (bits - n.prefixlen)) - 1))
    return out


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def fingerprint(paths):
    """按路径排序后逐文件 update，保证跨机器/跨语言可复现。"""
    h = hashlib.sha256()
    for p in sorted(paths):
        with open(p, 'rb') as f:
            for chunk in iter(lambda: f.read(1 << 20), b''):
                h.update(chunk)
    return h.hexdigest()


def valid_country_codes(*datasets):
    """从已解析的数据集里收集合法 ISO 国家码白名单。"""
    cc = set()
    for d in datasets:
        cc |= {t for t in d if len(t) == 2 and t.isalpha()}
    return cc
