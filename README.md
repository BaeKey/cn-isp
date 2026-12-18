# China Province & ISP XDB (`cn-isp-v4.xdb` / `cn-isp-v6.xdb`)

自动构建并持续更新的**中国大陆省级 + 运营商/机房**离线 IP 数据库，采用标准 **ip2region xdb v3 (`Structure30`)** 格式，自带 VectorIndex 索引，零启动解析，直接兼容官方 `lionsoul2014/ip2region` Go / Python / Java / Rust / C 查询库。

## 数据源与合并策略

- **主源（绝对优先）**：[nmgliangwei/qqwry.ipdb](https://github.com/nmgliangwei/qqwry.ipdb)（纯真周更源，IPv4 + IPv6）
- **补源（仅填空白）**：[lionsoul2014/ip2region](https://github.com/lionsoul2014/ip2region)（仅补充主源未覆盖的国内段，冲突时严格以纯真为准）
- **输出规则**：
  - 使用标准格式 **`省份|运营商`**（例如 `上海|电信`、`广东|移动`、`上海|阿里云`、`北京|腾讯云`、`江苏|BGP`）。
  - 保留中国大陆 31 省的基础运营商（电信/联通/移动/教育网/长城宽带/广电）以及云厂商、机房、BGP 等有效归属。
  - **海外、港澳台及缺少省份或运营商的缺省记录不写入文件**。

## 产物文件

由 GitHub Actions（`.github/workflows/build-cn-isp.yml`）每日探针检测并在上游更新时自动构建，同步提交至仓库并发布到 `cn-isp-latest` Release：

- `cn-isp-v4.xdb` / `cn-isp-v4.xdb.sha256`：IPv4 标准 xdb v3 文件及校验
- `cn-isp-v6.xdb` / `cn-isp-v6.xdb.sha256`：IPv6 标准 xdb v3 文件及校验
- `cn-isp-version.json`：上游构建时间、指纹、文件大小及各条目段数统计

## 本地构建与测试

```bash
python3 cn_isp_pipeline.py check --cache cache --version cn-isp-version.json
python3 cn_isp_pipeline.py fetch --cache cache
python3 cn_isp_pipeline.py build --cache cache --out .
python3 cn_isp_pipeline.py verify --out .
```

如需仅使用纯真单源，在 `check` / `fetch` / `build` 命令后追加 `--qqwry-only` 即可。

查询测试（纯标准库，零启动解析）：

```bash
python3 query_cn_isp.py 114.114.114.114 223.5.5.5 2400:3200::1
python3 query_cn_isp.py --file ../ip-db-compare-demo/real_ips.txt
python3 query_cn_isp.py --stats 30
```
