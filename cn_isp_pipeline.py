#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""中国省级 + 运营商/机房 XDB 流水线。

数据源：
  1. 主源（绝对优先）：nmgliangwei/qqwry.ipdb（纯真周更源，IPv4 + IPv6 双栈）
  2. 补源（仅填空白）：lionsoul2014/ip2region（仅补充主源未覆盖的国内段，绝不覆盖主源）

输出规则：
  - 使用标准格式：`省份|运营商`（例如 `上海|电信`、`广东|移动`、`上海|阿里云`、`北京|BGP`）
  - 保留中国大陆 31 省的基础运营商以及机房、云厂商、BGP 等有效归属
  - 海外 IP、港澳台及缺少省份或运营商的缺省记录一律不写入文件

产物（标准 ip2region xdb v3 格式，自带 VectorIndex，零启动解析）：
  - cn-isp-v4.xdb / cn-isp-v4.xdb.sha256
  - cn-isp-v6.xdb / cn-isp-v6.xdb.sha256
  - cn-isp-version.json

用法：
  python3 cn_isp_pipeline.py check --cache cache --version cn-isp-version.json
  python3 cn_isp_pipeline.py fetch --cache cache
  python3 cn_isp_pipeline.py build --cache cache --out .
  python3 cn_isp_pipeline.py verify --out .
"""
import argparse
import collections
import datetime
import hashlib
import ipaddress
import json
import os
import re
import struct
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from geoip_pipeline import interval, xdb
from geoip_pipeline.sources import ip2region as ip2_src
from geoip_pipeline.sources import qqwry as qqwry_src

PRODUCT_V4 = 'cn-isp-v4.xdb'
PRODUCT_V4_SHA = 'cn-isp-v4.xdb.sha256'
PRODUCT_V6 = 'cn-isp-v6.xdb'
PRODUCT_V6_SHA = 'cn-isp-v6.xdb.sha256'
PRODUCT_VER = 'cn-isp-version.json'

# 中国大陆 31 省标准简称（统一去掉 省/市/自治区 后缀，避免多源写法分裂）
PROVINCE_MAP = {
    '北京': '北京', 'beijing': '北京',
    '天津': '天津', 'tianjin': '天津',
    '河北': '河北', 'hebei': '河北',
    '山西': '山西', 'shanxi': '山西',
    '内蒙古': '内蒙古', 'neimenggu': '内蒙古',
    '辽宁': '辽宁', 'liaoning': '辽宁',
    '吉林': '吉林', 'jilin': '吉林',
    '黑龙江': '黑龙江', 'heilongjiang': '黑龙江',
    '上海': '上海', 'shanghai': '上海',
    '江苏': '江苏', 'jiangsu': '江苏',
    '浙江': '浙江', 'zhejiang': '浙江',
    '安徽': '安徽', 'anhui': '安徽',
    '福建': '福建', 'fujian': '福建',
    '江西': '江西', 'jiangxi': '江西',
    '山东': '山东', 'shandong': '山东',
    '河南': '河南', 'henan': '河南',
    '湖北': '湖北', 'hubei': '湖北',
    '湖南': '湖南', 'hunan': '湖南',
    '广东': '广东', 'guangdong': '广东',
    '广西': '广西', 'guangxi': '广西',
    '海南': '海南', 'hainan': '海南',
    '重庆': '重庆', 'chongqing': '重庆',
    '四川': '四川', 'sichuan': '四川',
    '贵州': '贵州', 'guizhou': '贵州',
    '云南': '云南', 'yunnan': '云南',
    '西藏': '西藏', 'xizang': '西藏',
    '陕西': '陕西', 'shaanxi': '陕西',
    '甘肃': '甘肃', 'gansu': '甘肃',
    '青海': '青海', 'qinghai': '青海',
    '宁夏': '宁夏', 'ningxia': '宁夏',
    '新疆': '新疆', 'xinjiang': '新疆',
}

_PROVINCE_KEYS = sorted(PROVINCE_MAP.items(), key=lambda x: len(x[0]), reverse=True)

# 常见运营商 / 云厂商 / 机房 BGP 归一化规则
ISP_NORM_RULES = [
    # 云厂商 / 机房 BGP（优先于基础运营商匹配，避免“天翼云/移动云”被误归为普通家宽）
    ('天翼云', ('天翼云',)),
    ('移动云', ('移动云',)),
    ('联通云', ('联通云',)),
    ('阿里云', ('阿里云', 'ALIBABA', 'ALIYUN')),
    ('腾讯云', ('腾讯云', 'TENCENT')),
    ('华为云', ('华为云', 'HUAWEI')),
    ('百度云', ('百度云', '百度智能云', 'BAIDU')),
    ('火山引擎', ('火山引擎', '字节跳动', 'BYTEDANCE')),
    ('京东云', ('京东云', 'JDCLOUD')),
    ('金山云', ('金山云', 'KINGSOFT')),
    ('UCloud', ('UCLOUD', '优刻得')),
    ('青云', ('青云', 'QINGCLOUD')),
    ('BGP', ('BGP', '多线')),
    # 六大基础运营商
    ('电信', ('电信', 'TELECOM', 'CHINANET')),
    ('联通', ('联通', 'UNICOM')),
    ('移动', ('移动', 'MOBILE', 'TIETONG', '铁通')),
    ('教育网', ('教育', 'EDU', 'CERNET')),
    ('长城宽带', ('长城', 'GWBN')),
    ('广电', ('广电', 'CABLE', 'CBN')),
]

_CZ88_NOISE = re.compile(r'CZ88\.NET', re.IGNORECASE)
_INVALID_ISP_TOKENS = {
    '', '0', '-', 'null', 'none', 'unknown', '未知', '保留', '保留地址',
    '内网', '内网ip', '局域网', '本地链路', '共享地址', '本机地址', '中国',
}


def _log(msg):
    print(msg, file=sys.stderr, flush=True)


def _clean_text(raw):
    s = _CZ88_NOISE.sub('', raw or '').strip()
    return '' if s == '0' else s


def detect_province(raw):
    """提取中国大陆 31 省标准简称，非大陆或缺失返回空字符串。"""
    s = _clean_text(raw).lower()
    if not s:
        return ''
    if s.startswith(('中国–', '中国-', '中国—')):
        parts = re.split(r'[–—\-]+', s, maxsplit=2)
        if len(parts) >= 2 and parts[1].strip():
            s = parts[1].strip()
    for k, std_name in _PROVINCE_KEYS:
        if s.startswith(k):
            return std_name
    return ''


def normalize_isp(*candidates):
    """标准化运营商 / 机房 / BGP 名称；缺省或无效值返回空字符串。"""
    cleaned = []
    for raw in candidates:
        s = _clean_text(raw)
        if not s:
            continue
        main_part = s.split('/', 1)[0].strip()
        if main_part:
            cleaned.append(main_part)
        if s != main_part:
            cleaned.append(s)

    if not cleaned:
        return ''

    for text in cleaned:
        upper = text.upper()
        for std_isp, keywords in ISP_NORM_RULES:
            for kw in keywords:
                if kw in upper:
                    return std_isp

    fallback_name = cleaned[0].replace('|', ' ').strip()
    if fallback_name.lower() in _INVALID_ISP_TOKENS:
        return ''
    return fallback_name


def make_record_key(province, isp):
    """生成标准格式 `省份|运营商`；缺少任意一项则丢弃（返回空字符串）。"""
    if not province or not isp:
        return ''
    return '%s|%s' % (province, isp)


def _sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


# ==========================================================================
# 数据源解析：提取 (start, end, "省份|运营商")
# ==========================================================================

def parse_qqwry_cn_isp(ipdb_path):
    """遍历 qqwry.ipdb 整棵 trie，提取中国大陆 省份|运营商/机房 区间。"""
    with open(ipdb_path, 'rb') as f:
        raw = f.read()
    meta_len = struct.unpack_from('>I', raw, 0)[0]
    meta = json.loads(raw[4:4 + meta_len].decode('utf-8'))
    data = raw[4 + meta_len:]
    nc = meta['node_count']
    node_end = nc * 8
    if len(data) != meta['total_size']:
        raise ValueError('qqwry.ipdb size mismatch: truncated download?')

    fields = meta['fields']
    lang_off = next(iter(meta['languages'].values()))

    def _idx(name):
        return lang_off + fields.index(name) if name in fields else -1

    i_cc = _idx('country_code')
    i_cn = _idx('country_name')
    i_reg = _idx('region_name')
    i_isp = _idx('isp_domain')
    i_own = _idx('owner_domain')

    _log('[qqwry] build=%s fields=%s' % (meta.get('build'), fields))

    ptr_cache = {}

    def resolve_key(ptr):
        key = ptr_cache.get(ptr)
        if key is not None:
            return key
        r = ptr - nc + node_end
        size = struct.unpack_from('>H', data, r)[0]
        parts = data[r + 2:r + 2 + size].decode('utf-8', errors='replace').split('\t')

        def _get(idx):
            return parts[idx].strip() if 0 <= idx < len(parts) else ''

        cc = _get(i_cc).upper()
        cn = _get(i_cn)
        reg = _get(i_reg)
        isp = _get(i_isp)
        own = _get(i_own)

        key = ''
        if cc == 'CN' or cn.startswith('中国'):
            prov = detect_province(reg) or detect_province(cn)
            isp_name = normalize_isp(isp, own)
            key = make_record_key(prov, isp_name)

        ptr_cache[ptr] = key
        return key

    out = {32: [], 128: []}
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
                key = resolve_key(v)
                if not key:
                    continue
                full = np << (128 - nd)
                if nd >= 96 and (full >> 32) == 0xffff:
                    start, size, bits = full & 0xffffffff, 1 << (32 - (nd - 96)), 32
                else:
                    start, size, bits = full, 1 << (128 - nd), 128
                out[bits].append((start, start + size - 1, key))
            elif v < nc:
                stack.append((v, np, nd))

    _log('[qqwry] extracted v4=%d v6=%d ranges' % (len(out[32]), len(out[128])))
    return out, meta.get('build', 0)


def parse_ip2region_cn_isp(ip2_dir):
    """解析 ip2region 原始文本，提取中国大陆 省份|运营商/机房 区间作为补源。"""
    out = {32: [], 128: []}
    for fname, bits in ip2_src.FILES.items():
        path = os.path.join(ip2_dir, fname)
        if not os.path.exists(path):
            _log('[ip2region] %s missing, skipped' % fname)
            continue
        count = 0
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            for line in f:
                if '|' not in line:
                    continue
                p = line.rstrip('\r\n').split('|')
                if len(p) < 7:
                    continue
                cc = p[6].strip().upper()
                country = p[2].strip()
                prov_raw = p[3].strip()
                isp_raw = p[5].strip()

                if cc == 'CN' or country == '中国':
                    prov = detect_province(prov_raw) or detect_province(country)
                    isp_name = normalize_isp(isp_raw)
                    key = make_record_key(prov, isp_name)
                else:
                    continue

                if not key:
                    continue

                try:
                    s = int(ipaddress.ip_address(p[0].strip()))
                    e = int(ipaddress.ip_address(p[1].strip()))
                except ValueError:
                    continue
                if s > e or e >= (1 << bits) or (':' in p[0]) != (bits == 128):
                    continue
                out[bits].append((s, e, key))
                count += 1
        _log('[ip2region] %s extracted %d ranges' % (fname, count))
    return out


# ==========================================================================
# 区间互斥合并（主源优先，补源只填空白）
# ==========================================================================

def dedup_labeled_ranges(labeled):
    """保证单个源内部的带归属区间按起点排序且互不重叠。"""
    if not labeled:
        return []
    labeled.sort(key=lambda x: (x[0], x[1] - x[0]))
    out = []
    cur_end = -1
    for s, e, key in labeled:
        if e <= cur_end:
            continue
        if s <= cur_end:
            s = cur_end + 1
        out.append((s, e, key))
        cur_end = e
    return out


def subtract_covered(secondary, primary):
    """从补源区间中扣掉主源已覆盖的所有地址，确保主源严格优先且零重叠。"""
    if not secondary:
        return []
    if not primary:
        return secondary
    covered = interval.merge_ranges([(s, e) for s, e, _ in primary])
    out = []
    j = 0
    n = len(covered)
    for s, e, key in secondary:
        while j < n and covered[j][1] < s:
            j += 1
        cur = s
        k = j
        while k < n and covered[k][0] <= e:
            cs, ce = covered[k]
            if cur < cs:
                out.append((cur, cs - 1, key))
            if ce >= e:
                cur = e + 1
                break
            cur = max(cur, ce + 1)
            k += 1
        if cur <= e:
            out.append((cur, e, key))
    return out


def merge_sources(primary, secondary):
    """合并主源与补源，返回 {32: [(s, e, key), ...], 128: [(s, e, key), ...]} 及统计。"""
    merged = {}
    stats = {'primary_ranges': 0, 'secondary_filled': 0}

    for bits in (32, 128):
        p_clean = dedup_labeled_ranges(primary.get(bits, []))
        s_clean = dedup_labeled_ranges(secondary.get(bits, []))
        s_fill = subtract_covered(s_clean, p_clean)

        stats['primary_ranges'] += len(p_clean)
        stats['secondary_filled'] += len(s_fill)

        combined = sorted(p_clean + s_fill, key=lambda r: r[0])
        merged[bits] = xdb.merge_adjacent_labeled(combined)
    return merged, stats


# ==========================================================================
# CLI 子命令
# ==========================================================================

def _load_probes(cache_dir):
    p = os.path.join(cache_dir, 'cn_isp_probes.json')
    return json.load(open(p, encoding='utf-8')) if os.path.exists(p) else {}


def _save_probes(cache_dir, probes):
    os.makedirs(cache_dir, exist_ok=True)
    with open(os.path.join(cache_dir, 'cn_isp_probes.json'), 'w', encoding='utf-8') as f:
        json.dump(probes, f, indent=2, ensure_ascii=False)
        f.write('\n')


def cmd_check(args):
    q_dir = os.path.join(args.cache, 'qqwry')
    i_dir = os.path.join(args.cache, 'ip2region')
    os.makedirs(q_dir, exist_ok=True)
    os.makedirs(i_dir, exist_ok=True)

    q_probe = qqwry_src.probe(q_dir)
    ip2_probe = {}
    if not args.qqwry_only:
        try:
            ip2_probe = ip2_src.probe(i_dir, token=os.environ.get('GH_TOKEN'))
        except Exception as e:  # noqa: BLE001
            _log('[warn] ip2region probe failed: %s' % e)

    probes = {'qqwry': q_probe, 'ip2region': ip2_probe}
    _save_probes(args.cache, probes)

    qbuild = q_probe.get('build', 0)
    ip2key = ip2_probe.get('cache_key', '')

    old = json.load(open(args.version, encoding='utf-8')) if os.path.exists(args.version) else {}
    old_q = old.get('sources', {}).get('qqwry.ipdb', {}).get('build', 0)
    old_ip2 = old.get('sources', {}).get('ip2region', {}).get('cache_key', '')

    force = args.force or os.environ.get('FORCE', 'false') == 'true'
    missing_out = not (os.path.exists(PRODUCT_V4) and os.path.exists(PRODUCT_V6))
    changed = bool(qbuild != old_q or (not args.qqwry_only and ip2key and ip2key != old_ip2) or
                   force or args.event == 'push' or missing_out)

    if os.environ.get('GITHUB_OUTPUT'):
        with open(os.environ['GITHUB_OUTPUT'], 'a', encoding='utf-8') as f:
            f.write('changed=%s\n' % str(changed).lower())
            f.write('qbuild=%s\n' % qbuild)
            f.write('ip2key=%s\n' % ip2key)

    _log('[check] qqwry=%s (was %s) | ip2key=%s (was %s) | changed=%s' %
         (qbuild, old_q, ip2key[:12] or 'n/a', old_ip2[:12] or 'n/a', changed))
    return 0


def cmd_fetch(args):
    probes = _load_probes(args.cache)
    q_dir = os.path.join(args.cache, 'qqwry')
    os.makedirs(q_dir, exist_ok=True)
    qqwry_src.fetch(q_dir, probes.get('qqwry'))

    if not args.qqwry_only:
        i_dir = os.path.join(args.cache, 'ip2region')
        os.makedirs(i_dir, exist_ok=True)
        key_file = os.path.join(i_dir, '.cache_key')
        key = probes.get('ip2region', {}).get('cache_key', '')
        have = all(os.path.exists(os.path.join(i_dir, f)) for f in ip2_src.FILES)
        cached = open(key_file, encoding='utf-8').read().strip() if os.path.exists(key_file) else ''
        if have and (not key or cached == key):
            _log('[fetch] ip2region cache hit, skipping download')
        else:
            ip2_src.fetch(i_dir, probes.get('ip2region'))
            if key:
                with open(key_file, 'w', encoding='utf-8') as f:
                    f.write(key)
    return 0


def cmd_build(args):
    os.makedirs(args.out, exist_ok=True)
    probes = _load_probes(args.cache)

    q_path = os.path.join(args.cache, 'qqwry', qqwry_src.FILENAME)
    if not os.path.exists(q_path):
        raise RuntimeError('missing %s, run fetch first' % q_path)

    primary, qbuild = parse_qqwry_cn_isp(q_path)
    if args.qqwry_only:
        secondary = {32: [], 128: []}
    else:
        secondary = parse_ip2region_cn_isp(os.path.join(args.cache, 'ip2region'))

    merged, stats = merge_sources(primary, secondary)

    v4_path = os.path.join(args.out, PRODUCT_V4)
    v6_path = os.path.join(args.out, PRODUCT_V6)

    v4_meta = xdb.write_xdb(v4_path, merged[32], ip_version=4)
    v6_meta = xdb.write_xdb(v6_path, merged[128], ip_version=6)

    v4_sha = _sha256_file(v4_path)
    v6_sha = _sha256_file(v6_path)

    with open(os.path.join(args.out, PRODUCT_V4_SHA), 'w', encoding='utf-8') as f:
        f.write('%s  %s\n' % (v4_sha, PRODUCT_V4))
    with open(os.path.join(args.out, PRODUCT_V6_SHA), 'w', encoding='utf-8') as f:
        f.write('%s  %s\n' % (v6_sha, PRODUCT_V6))

    entry_counts = collections.defaultdict(lambda: {'v4': 0, 'v6': 0})
    for _, _, key in merged[32]:
        entry_counts[key]['v4'] += 1
    for _, _, key in merged[128]:
        entry_counts[key]['v6'] += 1

    ver = {
        'generated_utc': datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
        'format': 'ip2region xdb v3 (Structure30, UTF-8 province|isp)',
        'files': {
            'ipv4': {
                'file': PRODUCT_V4,
                'size': v4_meta['file_size'],
                'sha256': v4_sha,
                'segments': v4_meta['segments'],
                'unique_entries': v4_meta['unique_values'],
            },
            'ipv6': {
                'file': PRODUCT_V6,
                'size': v6_meta['file_size'],
                'sha256': v6_sha,
                'segments': v6_meta['segments'],
                'unique_entries': v6_meta['unique_values'],
            },
        },
        'strategy': 'qqwry_only' if args.qqwry_only else 'qqwry_primary_ip2region_fallback',
        'sources': {
            'qqwry.ipdb': {
                'repo': qqwry_src.SPEC.repo,
                'build': qbuild,
                'build_utc': datetime.datetime.fromtimestamp(
                    qbuild, datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ') if qbuild else '',
            },
            'ip2region': {
                'repo': ip2_src.SPEC.repo,
                'enabled': not args.qqwry_only,
                'cache_key': probes.get('ip2region', {}).get('cache_key', ''),
            },
        },
        'summary': {
            'entries': len(entry_counts),
            'v4_ranges': len(merged[32]),
            'v6_ranges': len(merged[128]),
            'primary_ranges': stats['primary_ranges'],
            'secondary_filled_ranges': stats['secondary_filled'],
        },
        'entry_counts': dict(sorted(entry_counts.items())),
    }
    ver_path = os.path.join(args.out, PRODUCT_VER)
    with open(ver_path, 'w', encoding='utf-8') as f:
        json.dump(ver, f, indent=2, ensure_ascii=False)
        f.write('\n')

    _log(
        '[build] wrote %s (%d bytes, %d segs) & %s (%d bytes, %d segs) | entries=%d ip2_filled=%d'
        % (
            v4_path, v4_meta['file_size'], v4_meta['segments'],
            v6_path, v6_meta['file_size'], v6_meta['segments'],
            len(entry_counts), stats['secondary_filled'],
        )
    )
    return 0


def cmd_verify(args):
    for fname, sha_name, ip_ver in (
        (PRODUCT_V4, PRODUCT_V4_SHA, 4),
        (PRODUCT_V6, PRODUCT_V6_SHA, 6),
    ):
        fpath = os.path.join(args.out, fname)
        spath = os.path.join(args.out, sha_name)
        if not os.path.exists(fpath):
            raise RuntimeError('missing %s' % fpath)
        actual_sha = _sha256_file(fpath)
        expected_sha = open(spath, encoding='utf-8').read().split()[0]
        if actual_sha != expected_sha:
            raise AssertionError('sha256 mismatch for %s: %s != %s' % (fname, actual_sha, expected_sha))
        info = xdb.verify_xdb(fpath, expected_ip_version=ip_ver)
        _log('[verify] %s OK (IPv%d, %d segs, %d entries, %d bytes, zero overlap)' %
             (fname, info['ip_version'], info['segments'], info['unique_entries'], info['file_size']))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    sub = ap.add_subparsers(dest='cmd', required=True)

    p = sub.add_parser('check')
    p.add_argument('--cache', default='cache')
    p.add_argument('--version', default=PRODUCT_VER)
    p.add_argument('--force', action='store_true')
    p.add_argument('--event', default='')
    p.add_argument('--qqwry-only', action='store_true')
    p.set_defaults(func=cmd_check)

    p = sub.add_parser('fetch')
    p.add_argument('--cache', default='cache')
    p.add_argument('--qqwry-only', action='store_true')
    p.set_defaults(func=cmd_fetch)

    p = sub.add_parser('build')
    p.add_argument('--cache', default='cache')
    p.add_argument('--out', default='.')
    p.add_argument('--qqwry-only', action='store_true')
    p.set_defaults(func=cmd_build)

    p = sub.add_parser('verify')
    p.add_argument('--out', default='.')
    p.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    return args.func(args) or 0


if __name__ == '__main__':
    sys.exit(main())
