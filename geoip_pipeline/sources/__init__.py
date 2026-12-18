#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""中国省级 + 运营商数据源模块（qqwry.ipdb 主源 + ip2region 补源）。"""

from . import ip2region, qqwry

__all__ = ['qqwry', 'ip2region']
