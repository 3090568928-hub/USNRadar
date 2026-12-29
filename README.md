# NTFS 原生日志与零拷贝毫秒搜盘引擎（USNRadar）

**纯 Python 3.12 标准库 · 零外部依赖 · 原生 `ctypes` NTFS USN 日志解析 · `ReadDirectoryChangesW` 零轮询雷达 · 零拷贝 `mmap` 63-bit Unicode Trigram 亚毫秒搜盘**

[![CI](https://github.com/3090568928-hub/USNRadar/actions/workflows/ci.yml/badge.svg)](https://github.com/3090568928-hub/USNRadar/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.12+](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](https://www.python.org/)

仓库地址：<https://github.com/3090568928-hub/USNRadar>

---

## 核心能力

- **原生 `ctypes` NTFS USN 内核日志只读解析（`usn-probe` / `parse-usn`）**：
  - 完整实现严格按字节对齐的 Windows C ABI 结构：`USN_JOURNAL_DATA_V0`（56B）、`USN_RECORD_V2`（60B）、`USN_RECORD_V3`（76B，128-bit `FILE_ID_128`）以及全部 24 个官方 `USN_REASON_*` 位标志。
  - **绝对只读、绝不提权**：仅包含 `FSCTL_QUERY_USN_JOURNAL (0x000900F4)` 与只读能力探针，零修改/零删除 IOCTL；非管理员遇 `WinError 5 (ERROR_ACCESS_DENIED)` 不弹 UAC，结构化回报权限边界并无感切换至用户态事件雷达。
- **零轮询 `ReadDirectoryChangesW` 实时文件变更雷达（`watch`）**：
  - 基于异步重叠 I/O（`OVERLAPPED` + `CancelIoEx` + 确定性超时排空），零 CPU 轮询实时捕获新增/修改/重命名配对/删除事件。
  - 自动统计高频写入热点目录，并对 `.exe / .dll / .ps1 / .vbs / .bat / .reg / .lnk` 等敏感后缀写入触发 `HIGH` 级告警。
- **零拷贝 `mmap` 63-bit Unicode Trigram + PrefixTrie 亚毫秒搜盘（`fast-index` / `query`）**：
  - 采用类 MFT 父指针压缩树 + 无碰撞 63-bit Unicode Trigram 倒排表 + 排序 Token 前缀表，持久化为紧凑 `USNRIDX1` 二进制快照（`.bin`）或 JSON 快照（`.json`）。
  - `MmapFastIndex` 直接在 `mmap` 内存映射上做 `O(log T)` 二分检索，无需反序列化全量对象，**15 万文件规模冷查询仅需 `0.23–1.77 ms`**，原生支持中英文混合路径/子串多词组合查询。
- **深蓝灰离线 SVG 报告（`report`）**：生成纯离线深蓝灰（`#0f172a` / `#162033`）HTML 报告，内联热点目录 SVG 柱图，零纯黑、零外链 CDN、零 `setInterval`，自动脱敏用户目录路径并严密防 XSS。
- **红队加固防线**：异常路径嵌套 `CloseHandle` 句柄零泄漏门禁、`mmap` 头/段/父指针/切片全边界校验、`FILE_NOTIFY_INFORMATION` 防重叠越界、`bytes_returned` 流截断防护、孤立 UTF-16 代理项与 BiDi 双向控制字符（防 RLO 伪装后缀）清洗、原子写入防覆写受保护后缀与符号链接/NTFS 重解析点，`sys.dont_write_bytecode = True` 不留 `.pyc`。

## 架构与数据流图

```mermaid
flowchart LR
    A["NTFS 卷只读探针<br/>FSCTL_QUERY_USN_JOURNAL"] -->|权限边界检测| B["ReadDirectoryChangesW<br/>零轮询重叠 I/O 雷达"]
    C["目录树 / USN V2/V3 流"] --> D["FastIndex 倒排构建<br/>MFT 父指针 + 63-bit Trigram"]
    D --> E["USNRIDX1 紧凑二进制快照<br/>Zero-Copy mmap 0.23-1.77ms"]
    B --> F["敏感后缀告警 & 热点目录聚合"]
    E --> G["深蓝灰离线 SVG HTML 报告"]
    F --> G
```

## 快速上手

```bash
# 查看版本与帮助（零外部依赖，直接运行）
python -B usn_radar.py --version
python -B usn_radar.py --help

# 1. 只读探测 NTFS 卷 USN 日志与权限边界（Windows，绝不弹 UAC）
python -B usn_radar.py usn-probe --drive C --json

# 2. 零轮询实时文件变更监控（Windows，自动超时退出，输出脱敏 HTML 报告）
python -B usn_radar.py watch --path ./demo --duration 5 --html ./state/radar-report.html --json

# 3. 构建零拷贝 mmap 紧凑二进制索引快照（Windows / Linux 通用）
python -B usn_radar.py fast-index --root ./demo --out ./state/workspace-index.bin --json

# 4. 亚毫秒级多关键词零拷贝检索（支持中文与路径多词组合）
python -B usn_radar.py query --index ./state/workspace-index.bin --q usn_radar --q "tools py" --json

# 5. 解析离线二进制 USN_RECORD_V2 / USN_RECORD_V3 日志流
python -B usn_radar.py parse-usn --input ./sample.usn --has-leading-usn --json
```

## 离线测试

```bash
python -B -m unittest discover -s tests -v
```

> 注：离线单测全套兼容 Linux 与 Windows 双平台；依赖实时 Windows 内核 `ReadDirectoryChangesW` 的实机用例已通过 `@unittest.skipUnless(os.name == "nt", ...)` 自动标注。

<details>
<summary>English Documentation</summary>

### USNRadar — Native NTFS USN Journal Parser & Zero-Copy Mmap Sub-Millisecond Search Engine

- **Zero Dependencies**: Pure Python 3.12+ standard library (`dependencies = []`, `sys.dont_write_bytecode = True`), with cross-platform binary USN parsing, `FastIndex`, `MmapFastIndex`, and HTML report generation on Linux and Windows.
- **Strictly Read-Only NTFS USN ABI (`usn-probe` / `parse-usn`)**:
  - Byte-exact `ctypes` definitions for `USN_JOURNAL_DATA_V0` (56B), `USN_RECORD_V2` (60B), `USN_RECORD_V3` (76B with 128-bit `FILE_ID_128`), and all 24 official `USN_REASON_*` flags.
  - Zero create/modify/delete IOCTLs and zero UAC elevation prompts; non-admin `ERROR_ACCESS_DENIED (5)` gracefully falls back to user-mode `ReadDirectoryChangesW`.
- **Zero-Polling Real-Time Radar (`watch`)**: Overlapped `ReadDirectoryChangesW` with deterministic `CancelIoEx` timeout teardown, rename old/new pairing, hotspot directory ranking, and sensitive extension write alerts (`.exe/.dll/.ps1/.vbs/.bat/.reg/.lnk`).
- **Zero-Copy `mmap` Sub-Millisecond Index (`fast-index` / `query`)**: Compact MFT parent-pointer tree + collision-free 63-bit Unicode Trigram & sorted token tables persisted as `USNRIDX1` `.bin` snapshots (`0.23–1.77 ms` cold lookup across 150,000+ entries).
- **Red-Team Hardening**: Exception-safe nested `CloseHandle` guards, strict `mmap` section/parent/slice bounds checks, `FILE_NOTIFY_INFORMATION` offset validation, `bytes_returned` clamping, unpaired UTF-16 surrogate & BiDi/RLO neutralization, atomic output writes rejecting symlinks/NTFS junctions and protected extensions, and XSS-safe deep slate-blue (`#0f172a` / `#162033`) offline inline-SVG HTML reports.
- **Tests**: `python -B -m unittest discover -s tests -v`
- **License**: MIT.

</details>

## License

[MIT](LICENSE)
