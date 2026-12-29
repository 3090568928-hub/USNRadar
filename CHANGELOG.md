# Changelog

All notable changes to **USNRadar** are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- Pure Python 3.12 standard-library (`dependencies = []`, `sys.dont_write_bytecode = True`) NTFS USN Journal parser, zero-polling `ReadDirectoryChangesW` file-change radar, and zero-copy `mmap` 63-bit Unicode Trigram + PrefixTrie search engine (`usn_radar.py`).
- Strictly read-only native `ctypes` NTFS ABI structures (`USN_JOURNAL_DATA_V0`, `FILE_ID_128`, `USN_RECORD_V2`, `USN_RECORD_V3`, `READ_USN_JOURNAL_DATA_V0`, `FILE_NOTIFY_INFORMATION_HEADER`, `OVERLAPPED`) with all 24 official `USN_REASON_*` bitmasks and graceful non-admin `ERROR_ACCESS_DENIED (5)` auto-fallback to `ReadDirectoryChangesW` (zero UAC elevation prompts, zero modify/delete IOCTLs).
- Zero-copy `USNRIDX1` binary index format (`MmapFastIndex`) supporting O(log T) binary search across 63-bit Unicode trigrams and sorted prefix tokens, achieving `0.23–1.77 ms` cold lookup latency across 150,000+ indexed entries.
- Sensitive extension write alerting (`.exe/.dll/.ps1/.vbs/.bat/.reg/.lnk`) and hotspot directory aggregation with self-contained deep slate-blue (`#0f172a` / `#162033`) offline inline-SVG HTML reports.
- Red-team hardening: nested Win32 handle cleanup guards on exceptions, strict `mmap` header/section/parent_id/name-slice bounds validation, `FILE_NOTIFY_INFORMATION` overlap/alignment validation, `bytes_returned` stream clamping, unpaired UTF-16 surrogate & BiDi/control character neutralization, and atomic output writes blocking protected extensions and symlinks/NTFS reparse points.
- `__version__ = "1.0.0"`, `--version`, UTF-8 stdout/stderr reconfiguration, `os.path.realpath` short-path compatibility, and cross-platform GitHub Actions CI (`ubuntu-latest` + `windows-latest`, with live Win32 kernel test gated via `@unittest.skipUnless(os.name == "nt", ...)`).
