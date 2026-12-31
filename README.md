# NTFS 原生日志与零拷贝搜盘引擎（USNRadar）

> 纯标准库、`ctypes` 原生 NTFS USN 日志解析、零轮询变更雷达与零拷贝 `mmap` 亚毫秒文件检索工具。

[![CI](https://github.com/3090568928-hub/USNRadar/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/USNRadar/actions/workflows/ci.yml)
[![Release](https://img.shields.io/badge/release-v1.0.0-38bdf8)](CHANGELOG.md)
[![Deps](https://img.shields.io/badge/deps-Python%203.12%2B%20stdlib-475569)](#安装与依赖)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 项目定位与核心价值

传统桌面文件搜索与监控工具通常存在两类瓶颈：持续轮询目录树消耗 CPU 与磁盘 I/O，以及在数十万文件规模下反序列化 JSON/数据库索引带来显著冷启动延迟。

`USNRadar` 完全基于 Python 3.12+ 标准库与 `ctypes` 原生 ABI 绑定构建（零第三方依赖），在同一套轻量工具中集成三项能力：

1. **只读 NTFS USN 内核日志探测与离线流解析**：无需提权即可探测权限边界并离线解码 `USN_RECORD_V2` / `USN_RECORD_V3` 二进制流。
2. **零轮询 `ReadDirectoryChangesW` 实时雷达**：基于重叠 I/O（`OVERLAPPED`）实时捕获文件变动、统计写入热点并告警敏感后缀写入。
3. **零拷贝 `mmap` 亚毫秒搜盘引擎**：将 MFT 风格父指针树、63-bit Unicode Trigram 倒排表与前缀表落盘为紧凑 `USNRIDX1` 二进制快照，检索直接映射内存执行，跨 Windows 与 Linux 通用。

## 目录导航

- [架构与数据流图](#架构与数据流图)
- [核心功能与关键机制](#核心功能与关键机制)
- [安装与依赖](#安装与依赖)
- [完整 CLI 参考与实战示例](#完整-cli-参考与实战示例)
- [核心类与二进制结构](#核心类与二进制结构)
- [设计原则与安全边界](#设计原则与安全边界)
- [目录结构与离线单测](#目录结构与离线单测)
- [常见问题排障](#常见问题排障)
- [English Documentation](#english-documentation)

## 架构与数据流图

```mermaid
flowchart LR
    V["NTFS 卷只读探针 (FSCTL_QUERY_USN_JOURNAL)"] -->|"权限检测 / 零 UAC"| W["ReadDirectoryChangesW (零轮询重叠 I/O)"]
    SRC["目录树 / USN V2 或 V3 二进制流"] --> IDX["FastIndex 构建 (父指针树 + 63-bit Trigram)"]
    IDX --> BIN["USNRIDX1 快照 (.bin / .json)"]
    BIN --> Q["MmapFastIndex (零拷贝 O(log T) 检索)"]
    W --> SUM["热点目录聚合 & 敏感后缀告警"]
    Q --> REP["深蓝灰离线 SVG HTML 报告"]
    SUM --> REP
```

## 核心功能与关键机制

| 子命令 | 底层机制 | 跨平台支持 | 核心产出 |
| :--- | :--- | :---: | :--- |
| **`usn-probe`** | `ctypes` 调用只读 `FSCTL_QUERY_USN_JOURNAL (0x000900F4)` 解析 `USN_JOURNAL_DATA_V0`（56B） | Windows | 卷日志状态、边界与权限结论（遇 `ERROR_ACCESS_DENIED (5)` 优雅回报） |
| **`parse-usn`** | 按字节对齐解析 `USN_RECORD_V2`（60B）与 `USN_RECORD_V3`（76B，含 128-bit `FILE_ID_128`）及 24 个 `USN_REASON_*` 位标志 | Windows / Linux | 结构化变更记录列表 |
| **`watch`** | 异步重叠 I/O `ReadDirectoryChangesW` + `CancelIoEx` 超时收尾，零轮询捕获创建/修改/重命名配对/删除 | Windows | 热点目录排名、敏感后缀写入告警、可选 JSON 与 HTML |
| **`fast-index`** | MFT 父指针压缩树 + 无碰撞 63-bit Unicode Trigram 倒排表 + 排序 Token `PrefixTrie` | Windows / Linux | `USNRIDX1` 紧凑 `.bin` 快照或 `.json` 快照 |
| **`query`** | `MmapFastIndex` 直接在 `mmap` 映射上二分检索，避免全量反序列化 | Windows / Linux | 毫秒级多词组合查询结果与耗时基准 |
| **`report`** | 汇总探针、事件、索引与查询基准，渲染内联热点柱图的深蓝灰单页 HTML | Windows / Linux | 零外链、路径脱敏、XSS 转义的离线报告 |

### 关键技术细节

- **严格字节对齐 ABI 结构**：源码定义 `USN_JOURNAL_DATA_V0`（56B）、`USN_RECORD_V2`（60B）、`USN_RECORD_V3`（76B）、`FILE_ID_128`、`READ_USN_JOURNAL_DATA_V0`、`FILE_NOTIFY_INFORMATION_HEADER` 与 `OVERLAPPED`。
- **敏感后缀写入告警**：内置 `is_sensitive_filename()`，针对 `.exe`、`.dll`、`.ps1`、`.vbs`、`.bat`、`.reg`、`.lnk` 等高风险扩展名写入发出 `HIGH` 级告警。
- **双模式构建索引**：`fast-index` 既可直接扫描本地目录（`--root`），也可从离线二进制 USN 流构建（`--usn-stream`），支持重复 `--exclude-dir` 排除噪声目录。
- **实测检索速度**：15 万文件规模索引下，零拷贝 `mmap` 冷查询耗时约 `0.23–1.77 ms`（依查询词复杂度与硬件波动）。

## 安装与依赖

零第三方依赖，仅需 Python 3.12+ 标准库：

```bash
git clone https://github.com/3090568928-hub/USNRadar.git
cd USNRadar
python -B usn_radar.py --version
```

## 完整 CLI 参考与实战示例

### 子命令与参数速查表

| 子命令 | 必填参数 | 可选参数与默认值 | 说明 |
| :--- | :--- | :--- | :--- |
| 全局 | — | `--version`、`-h/--help` | 查看版本（`1.0.0`）与帮助 |
| **`usn-probe`** | 无 | `--drive`（默认 `C`）、`--out <path>`、`--json` | 只读探测 NTFS 卷 USN 日志与权限边界 |
| **`watch`** | `--path <dir>` | `--duration`（默认 `3.0` 秒）、`--mode {auto,rdcw,usn}`（默认 `auto`）、`--no-subtree`、`--hotspot-threshold`（默认 `3`）、`--out <path>`、`--html <path>`、`--json` | 零轮询实时文件变更雷达 |
| **`fast-index`** | `--out <path>` | `--root <dir>`、`--usn-stream <file>`、`--has-leading-usn`、`--format {auto,bin,json}`（默认 `auto`）、`--exclude-dir <name>`（可重复）、`--json` | 构建 Trigram + PrefixTrie 紧凑快照 |
| **`query`** | `--index <path>`、`--q <query>`（可重复） | `--limit`（默认 `30`）、`--scope {auto,name,path}`（默认 `auto`）、`--out <path>`、`--json` | 针对 `.bin` / `.json` 快照执行亚毫秒检索 |
| **`parse-usn`** | `--input <file>` | `--has-leading-usn`、`--json` | 离线解码二进制 `USN_RECORD_V2 / V3` 流 |
| **`report`** | `--html <path>` | `--events`、`--probe`、`--index`、`--benchmarks`、`--drive`、`--title`、`--json` | 汇总生成深蓝灰离线 SVG 报告 |

### 实战命令示例

```bash
# 1. 只读探测 C 盘 USN 日志能力与权限边界（绝不弹 UAC）
python -B usn_radar.py usn-probe --drive C --out ./state/probe.json --json

# 2. 启动 5 秒零轮询文件变更雷达并输出脱敏 HTML 报告
python -B usn_radar.py watch --path ./demo --duration 5 --mode auto \
  --hotspot-threshold 3 --out ./state/events.json --html ./state/radar.html --json

# 3. 扫描目录并构建 USNRIDX1 二进制快照（排除 .git 与 node_modules）
python -B usn_radar.py fast-index --root ./demo --out ./state/index.bin \
  --exclude-dir .git --exclude-dir node_modules --json

# 4. 批量多词零拷贝检索并导出基准 JSON
python -B usn_radar.py query --index ./state/index.bin \
  --q usn_radar --q "tools py" --limit 20 --scope auto --out ./state/bench.json --json

# 5. 解析离线二进制 USN 流（含 8 字节前置 NextUsn）
python -B usn_radar.py parse-usn --input ./sample.usn --has-leading-usn --json

# 6. 汇总多个输入文件独立生成离线 HTML 报告
python -B usn_radar.py report --html ./state/full-report.html \
  --probe ./state/probe.json --events ./state/events.json \
  --index ./state/index.bin --benchmarks ./state/bench.json --json
```

## 核心类与二进制结构

- **核心类**：`PrefixTrie`、`FastIndex`、`MmapFastIndex`、`UsnRecord`。
- **核心函数**：`probe_usn_journal`、`parse_usn_record`、`parse_usn_stream`、`decode_usn_reasons`、`decode_file_attributes`、`watch_directory`、`summarize_watch_events`、`pack_trigram`、`extract_trigram_keys`、`generate_html_report`。
- **时间换算**：内置 Windows `FILETIME`（100ns ticks，偏移 `116444736000000000`）与 `filetime_to_iso_utc8()` / `datetime_to_filetime()`。

## 设计原则与安全边界

- **绝对只读、绝不提权**：仅包含只读查询控制码（`FSCTL_QUERY_USN_JOURNAL` / `FSCTL_READ_USN_JOURNAL` 常量），零创建/修改/删除 IOCTL；非管理员遇 `ERROR_ACCESS_DENIED (5)` 不弹 UAC，结构化回报边界并自动切换至用户态 `ReadDirectoryChangesW`。
- **句柄与内存安全**：异常路径采用嵌套 `CloseHandle` 确保零句柄泄漏；严格校验 `mmap` 文件头/段偏移/父指针/切片范围及 `FILE_NOTIFY_INFORMATION` 边界，防止截断流越界读取。
- **字符串与写入加固**：清洗孤立 UTF-16 代理项及 BiDi/RLO 双向控制字符（防伪装后缀）；原子写入拒绝符号链接、NTFS 重解析点与受保护后缀文件。
- **离线报告卫生**：深蓝灰主题（`#0f172a` / `#162033`），零 `#000000`、零外网 CDN、零 `setInterval`，自动脱敏用户目录路径并转义 XSS。

## 目录结构与离线单测

```text
USNRadar/
├── .github/workflows/ci.yml  # Windows + Linux Python 3.12 离线 CI
├── tests/
│   └── test_usn_radar.py     # USN ABI、mmap 边界、安全加固与检索单测
├── CHANGELOG.md
├── LICENSE                   # MIT
├── pyproject.toml
├── README.md
└── usn_radar.py              # 单文件纯标准库引擎与 CLI（3,327 行）
```

运行离线测试：

```bash
python -B -m compileall -q usn_radar.py tests
python -B -m unittest discover -s tests -v
```

> 依赖实时 Windows 内核 `ReadDirectoryChangesW` 的用例通过 `@unittest.skipUnless(os.name == "nt", ...)` 在 Linux 自动跳过；其余二进制解析、`FastIndex` / `MmapFastIndex` 与报告单测双平台全量运行。

## 常见问题排障

| 现象 | 常见原因 | 处理方式 |
| :--- | :--- | :--- |
| `usn-probe` 返回 `ERROR_ACCESS_DENIED (5)` | 当前进程未以管理员权限运行 | 属预期权限边界；实时监控请使用用户态 `--mode rdcw` 或 `--mode auto` |
| `usn-probe` 提示 `ERROR_INVALID_FUNCTION (1)` | 目标盘为 FAT32/exFAT 等非 NTFS 文件系统 | 更换 NTFS 卷盘符重试 |
| `parse-usn` 解码错位 | 二进制流头部包含或缺少 8 字节 `NextUsn` | 根据来源切换 `--has-leading-usn` 开关 |
| `watch` 未捕获子目录事件 | 误传 `--no-subtree` | 移除 `--no-subtree` 以递归监控子目录 |
| `query` 对 `.bin` 提示校验失败 | 快照文件截断或损坏 | 使用 `fast-index` 重新生成 `USNRIDX1` 快照 |

## 开源协议

基于 [MIT License](LICENSE) 开源。

---

<details>
<summary>English Documentation</summary>

# USNRadar (v1.0.0)

**Repository:** <https://github.com/3090568928-hub/USNRadar>

Zero-dependency Python 3.12+ standard-library toolkit combining read-only NTFS USN Journal parsing, zero-polling `ReadDirectoryChangesW` monitoring, and a zero-copy `mmap` sub-millisecond search engine.

## Capabilities

- **`usn-probe` / `parse-usn`**: Byte-exact `ctypes` definitions for `USN_JOURNAL_DATA_V0` (56B), `USN_RECORD_V2` (60B), `USN_RECORD_V3` (76B with `FILE_ID_128`), and 24 `USN_REASON_*` flags. Strictly read-only with zero UAC prompts; gracefully reports `ERROR_ACCESS_DENIED (5)`.
- **`watch`**: Overlapped `ReadDirectoryChangesW` radar with deterministic `CancelIoEx` timeout teardown, hotspot directory aggregation, and sensitive extension write alerts (`.exe/.dll/.ps1/.vbs/.bat/.reg/.lnk`).
- **`fast-index` / `query`**: MFT parent-pointer tree + 63-bit Unicode Trigram & sorted token `PrefixTrie` persisted as `USNRIDX1` binary snapshots (`.bin`) or `.json`, queried via `MmapFastIndex` with `O(log T)` binary search (`0.23–1.77 ms` cold lookup on 150K-entry scale).
- **`report`**: Self-contained deep blue-gray offline HTML report with inline SVG hotspot charts, path redaction, and XSS escaping.

## Quick Start & Tests

```bash
python -B usn_radar.py --version
python -B usn_radar.py usn-probe --drive C --json
python -B usn_radar.py fast-index --root ./demo --out ./state/index.bin --json
python -B usn_radar.py query --index ./state/index.bin --q usn_radar --json
python -B -m unittest discover -s tests -v
```

## License

[MIT](LICENSE)

</details>
