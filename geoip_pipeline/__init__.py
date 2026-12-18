#!/usr/bin/env python3
"""cn-isp xdb 构建流水线包。

    model.py          通用数据结构与校验工具
    xdb.py            标准 ip2region xdb v3 (Structure30) 编解码与校验
    interval.py       区间合并与去重
    fetch.py          下载/镜像/校验/轻量探针
    sources/          数据源适配器（qqwry.ipdb、ip2region）

入口：python3 cn_isp_pipeline.py <command> --help
"""
__version__ = '3.0'
