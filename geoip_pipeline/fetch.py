#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""拉取层通用工具：curl 封装、镜像回退、校验、轻量探针、git blob sha。

每个源模块只描述"拉哪些 URL、放哪、怎么校验"，实际 HTTP 细节集中在这里。
"""
import json
import os
import subprocess
import sys
import urllib.request

from .model import sha256


def curl(url, path=None, *, byte_range=None, timeout=900, retry=3, check=True):
    """返回 bytes（path 为空时），否则写文件并返回路径。"""
    cmd = ['curl', '-fsSL', '--retry', str(retry), '--retry-delay', '10',
           '-m', str(timeout), '-A', 'Mozilla/5.0']
    if byte_range:
        cmd += ['-r', byte_range]
    if path:
        cmd += ['-o', path]
    cmd.append(url)
    r = subprocess.run(cmd, capture_output=True)
    if r.returncode != 0:
        if check:
            raise RuntimeError('download failed: %s (%s)' %
                               (url, r.stderr.decode('utf-8', 'replace')[-300:]))
        return None
    if path:
        if not os.path.exists(path) or os.path.getsize(path) == 0:
            raise RuntimeError('empty download: %s' % url)
        return path
    return r.stdout


def download(urls, path, *, timeout=900, retry=3, expected_sha=None):
    """依次尝试主地址与镜像；可选 sha256 校验。"""
    urls = [urls] if isinstance(urls, str) else list(urls)
    err = None
    for u in urls:
        try:
            curl(u, path, timeout=timeout, retry=retry)
            if expected_sha:
                actual = sha256(path)
                if actual != expected_sha:
                    raise RuntimeError('sha256 mismatch for %s: %s != %s'
                                       % (u, actual, expected_sha))
            print('[fetch] %s (%d bytes)' % (os.path.basename(path),
                                             os.path.getsize(path)), file=sys.stderr)
            return path
        except Exception as e:                       # noqa: BLE001
            err = e
            print('[fetch] %s failed: %s, trying next' % (u, e), file=sys.stderr)
    raise RuntimeError('all mirrors failed for %s: %s' % (path, err))


def verify_file(path, expected_sha):
    actual = sha256(path)
    if actual != expected_sha:
        raise RuntimeError('sha256 mismatch: %s got %s want %s'
                           % (path, actual, expected_sha))
    return actual


def git_blob_shas(repo, ref='master', token=None):
    """取 git tree 里 data/ 下文件的 blob sha（用于缓存 key）。"""
    url = 'https://api.github.com/repos/%s/git/trees/%s?recursive=1' % (repo, ref)
    headers = {'Accept': 'application/vnd.github+json', 'User-Agent': 'yuanbao'}
    if token:
        headers['Authorization'] = 'Bearer ' + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=60) as r:
        d = json.load(r)
    return {x['path']: x['sha'] for x in d['tree']}
