# NTFS 原生日志与零拷贝搜盘引擎（USNRadar）

> 纯标准库、`ctypes` 原生 NTFS USN 日志解析、零轮询变更雷达与 `mmap` 亚毫秒索引。

[![CI](https://github.com/3090568928-hub/USNRadar/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/USNRadar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-475569)](LICENSE)

## 核心能力

- **原生 `ctypes` USN 日志只读解析（`usn-probe` / `parse-usn`）**：字节对齐实现 `USN_JOURNAL_DATA_V0`（56B）、`USN_RECORD_V2`（60B）、`USN_RECORD_V3`（76B，128-bit `FILE_ID_128`）与全部 24 个 `USN_REASON_*` 标志；仅使用只读 `FSCTL_QUERY_USN_JOURNAL`。
- **零轮询 `ReadDirectoryChangesW` 雷达（`watch`）**：基于重叠 I/O 与 `CancelIoEx` 超时收尾，实时捕获创建、修改、重命名配对与删除事件，聚合热点目录并对 `.exe` / `.dll` / `.ps1` / `.vbs` / `.bat` / `.reg` / `.lnk` 等敏感后缀写入触发 `HIGH` 告警。
- **零拷贝 `mmap` 亚毫秒搜盘（`fast-index` / `query`）**：构建 MFT 父指针压缩树、63-bit Unicode Trigram 倒排表与排序前缀表，落盘为 `USNRIDX1` 二进制快照，15 万文件规模冷查询仅 `0.23–1.77 ms`。
- **离线深蓝灰报告（`report`）**：导出内联热点柱图的单文件 SVG HTML 报告，自动脱敏用户目录路径并转义 XSS。

## 快速开始

纯 Python 3.12+ 标准库，零外部依赖：

```bash
# 查看版本与帮助
python -B usn_radar.py --version
python -B usn_radar.py --help

# 1. 只读探测 NTFS 卷 USN 日志与权限边界（Windows，不弹 UAC）
python -B usn_radar.py usn-probe --drive C --json

# 2. 启动零轮询文件变更监控并输出脱敏 HTML 报告（Windows）
python -B usn_radar.py watch --path ./demo --duration 5 --html ./state/radar-report.html --json

# 3. 构建与查询零拷贝 mmap 索引快照（Windows / Linux 通用）
python -B usn_radar.py fast-index --root ./demo --out ./state/workspace-index.bin --json
python -B usn_radar.py query --index ./state/workspace-index.bin --q usn_radar --q "tools py" --json

# 4. 解析离线 USN_RECORD_V2 / V3 二进制流
python -B usn_radar.py parse-usn --input ./sample.usn --has-leading-usn --json
```

## 设计原则与安全边界

- **绝不提权、零修改 IOCTL**：非管理员遇 `ERROR_ACCESS_DENIED (5)` 不弹 UAC，结构化回报边界并切换至用户态事件雷达。
- **内存与句柄加固**：异常路径嵌套 `CloseHandle` 杜绝句柄泄漏，严格校验 `mmap` 头/段/父指针/切片与 `FILE_NOTIFY_INFORMATION` 边界，清洗孤立 UTF-16 代理项及 BiDi/RLO 伪装字符。
- **原子安全输出**：拒绝覆写敏感后缀文件及符号链接/NTFS 重解析点；离线单测兼容 Windows 与 Linux 双平台（`python -B -m unittest discover -s tests -v`）。

---

<details>
<summary>English Documentation</summary>

# USNRadar

**Native NTFS USN Journal Parser & Zero-Copy Mmap Sub-Millisecond Search Engine**

Repository: <https://github.com/3090568928-hub/USNRadar>

## Architecture

```mermaid
flowchart LR
    A["NTFS Volume Read-Only Probe\nFSCTL_QUERY_USN_JOURNAL"] -->|Permission Boundary| B["ReadDirectoryChangesW\nZero-Polling Overlapped I/O"]
    C["Directory Tree / USN V2/V3"] --> D["FastIndex Builder\nMFT Parent Tree + 63-bit Trigram"]
    D --> E["USNRIDX1 Binary Snapshot\nZero-Copy mmap 0.23-1.77ms"]
    B --> F["Sensitive Ext Alerts & Hotspots"]
    E --> G["Offline Slate-Blue SVG HTML"]
    F --> G
```

## Key Features

- **Zero Dependencies**: Pure Python 3.12+ standard library (`dependencies = []`, `sys.dont_write_bytecode = True`), with cross-platform binary USN parsing, `FastIndex`, `MmapFastIndex`, and HTML report generation on Linux and Windows.
- **Strictly Read-Only NTFS USN ABI (`usn-probe` / `parse-usn`)**:
  - Byte-exact `ctypes` definitions for `USN_JOURNAL_DATA_V0` (56B), `USN_RECORD_V2` (60B), `USN_RECORD_V3` (76B with 128-bit `FILE_ID_128`), and all 24 official `USN_REASON_*` flags.
  - Zero create/modify/delete IOCTLs and zero UAC elevation prompts; non-admin `ERROR_ACCESS_DENIED (5)` gracefully falls back to user-mode `ReadDirectoryChangesW`.
- **Zero-Polling Real-Time Radar (`watch`)**: Overlapped `ReadDirectoryChangesW` with deterministic `CancelIoEx` timeout teardown, rename old/new pairing, hotspot directory ranking, and sensitive extension write alerts (`.exe/.dll/.ps1/.vbs/.bat/.reg/.lnk`).
- **Zero-Copy `mmap` Sub-Millisecond Index (`fast-index` / `query`)**: Compact MFT parent-pointer tree + collision-free 63-bit Unicode Trigram & sorted token tables persisted as `USNRIDX1` `.bin` snapshots (`0.23–1.77 ms` cold lookup across 150,000+ entries).
- **Red-Team Hardening**: Exception-safe nested `CloseHandle` guards, strict `mmap` section/parent/slice bounds checks, `FILE_NOTIFY_INFORMATION` offset validation, `bytes_returned` clamping, unpaired UTF-16 surrogate & BiDi/RLO neutralization, atomic output writes rejecting symlinks/NTFS junctions and protected extensions, and XSS-safe deep slate-blue (`#0f172a` / `#162033`) offline inline-SVG HTML reports.

## Testing

```bash
python -B -m unittest discover -s tests -v
```

Real-time `ReadDirectoryChangesW` tests are guarded with `@unittest.skipUnless(os.name == "nt", ...)`.

## License

[MIT](LICENSE)

</details>
