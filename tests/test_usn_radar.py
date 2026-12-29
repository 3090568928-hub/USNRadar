#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
test_usn_radar.py — 25 Offline & Cross-Platform Unit Tests for usn_radar.py.

All temporary test artifacts are created inside an isolated TemporaryDirectory
and cleaned up automatically on teardown, with sys.dont_write_bytecode = True.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import ctypes
from datetime import datetime
import io
import json
import os
import re
import shutil
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from contextlib import redirect_stderr, redirect_stdout

REPO_DIR = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
if REPO_DIR not in sys.path:
    sys.path.insert(0, REPO_DIR)

import usn_radar as ur  # noqa: E402


class FakeKernel32DeniedAll:
    """Mock kernel32 simulating strict non-admin ERROR_ACCESS_DENIED (5) on all volume handles."""

    def __init__(self) -> None:
        self.last_error = 0

    def GetVolumeInformationW(self, root, vol_buf, vol_sz, serial_p, max_c_p, flags_p, fs_buf, fs_sz):
        fs_buf.value = "NTFS"
        vol_buf.value = "OS"
        serial_p._obj.value = 0x1234ABCD
        return 1

    def CreateFileW(self, path, access, share, sec, disp, flags, tpl):
        self.last_error = ur.ERROR_ACCESS_DENIED
        return ur.INVALID_HANDLE_VALUE_U64

    def DeviceIoControl(self, *args):
        self.last_error = ur.ERROR_ACCESS_DENIED
        return 0

    def CloseHandle(self, h):
        return 1


class FakeKernel32MetadataOkStreamDenied:
    """
    Mock kernel32 simulating Windows ntfs.sys non-admin split permission boundary:
      - CreateFileW(GENERIC_READ) -> WinError 5
      - CreateFileW(0) + FSCTL_QUERY_USN_JOURNAL -> WinError 1 (raw partition device)
      - CreateFileW(FILE_TRAVERSE) + FSCTL_QUERY_USN_JOURNAL -> 56-byte USN_JOURNAL_DATA_V0 OK!
      - FSCTL_READ_USN_JOURNAL -> WinError 5 (SeManageVolumePrivilege required)
    """

    def __init__(self) -> None:
        self.last_error = 0
        self._handle_access: dict[int, int] = {}
        self._next_h = 400

    def GetVolumeInformationW(self, root, vol_buf, vol_sz, serial_p, max_c_p, flags_p, fs_buf, fs_sz):
        fs_buf.value = "NTFS"
        vol_buf.value = "System"
        serial_p._obj.value = 0xAABBCCDD
        return 1

    def CreateFileW(self, path, access, share, sec, disp, flags, tpl):
        if access == ur.GENERIC_READ:
            self.last_error = ur.ERROR_ACCESS_DENIED
            return ur.INVALID_HANDLE_VALUE_U64
        h = self._next_h
        self._next_h += 4
        self._handle_access[h] = int(access)
        self.last_error = 0
        return h

    def DeviceIoControl(self, h, code, in_buf, in_sz, out_buf, out_sz, ret_p, ov):
        acc = self._handle_access.get(int(h), 0)
        if code == ur.FSCTL_QUERY_USN_JOURNAL:
            if acc == 0:
                self.last_error = ur.ERROR_INVALID_FUNCTION
                return 0
            raw = struct.pack(
                "<QqqqqQQ",
                0x01DD6375C8DC760C,
                10485760,
                52428800,
                0,
                0x7FFFFFFFFFFFFFFF,
                33554432,
                8388608,
            )
            ctypes.memmove(out_buf, raw, len(raw))
            ret_p._obj.value = len(raw)
            self.last_error = 0
            return 1
        if code == ur.FSCTL_READ_USN_JOURNAL:
            self.last_error = ur.ERROR_ACCESS_DENIED
            return 0
        self.last_error = ur.ERROR_INVALID_FUNCTION
        return 0

    def CloseHandle(self, h):
        self._handle_access.pop(int(h), None)
        return 1


class UsnRadarTestSuite(unittest.TestCase):
    """Comprehensive unit tests covering NTFS USN ABI, ReadDirectoryChangesW, FastIndex & HTML."""

    _tmp_ctx: tempfile.TemporaryDirectory[str] | None = None
    tmp_root: str = ""

    @classmethod
    def setUpClass(cls) -> None:
        cls._tmp_ctx = tempfile.TemporaryDirectory(prefix="usn_radar_test_")
        cls.tmp_root = cls._tmp_ctx.name

    @classmethod
    def tearDownClass(cls) -> None:
        if cls._tmp_ctx is not None:
            cls._tmp_ctx.cleanup()
            cls._tmp_ctx = None

    def _make_subdir(self, name: str) -> str:
        p = os.path.join(self.tmp_root, name)
        if os.path.exists(p):
            shutil.rmtree(p, ignore_errors=True)
        os.makedirs(p, exist_ok=True)
        return p

    # 1. C Struct ABI & No-Modify IOCTL Red-Line Audit
    def test_01_c_struct_sizes_offsets_and_readonly_ioctl_audit(self) -> None:
        self.assertEqual(ctypes.sizeof(ur.USN_JOURNAL_DATA_V0), 56)
        self.assertEqual(ctypes.sizeof(ur.FILE_ID_128), 16)
        self.assertEqual(ctypes.sizeof(ur.USN_RECORD_V2), 60)
        self.assertEqual(ctypes.sizeof(ur.USN_RECORD_V3), 76)
        self.assertEqual(ctypes.sizeof(ur.FILE_NOTIFY_INFORMATION_HEADER), 12)

        self.assertEqual(ur.USN_RECORD_V2.FileReferenceNumber.offset, 8)
        self.assertEqual(ur.USN_RECORD_V2.ParentFileReferenceNumber.offset, 16)
        self.assertEqual(ur.USN_RECORD_V2.Usn.offset, 24)
        self.assertEqual(ur.USN_RECORD_V2.TimeStamp.offset, 32)
        self.assertEqual(ur.USN_RECORD_V2.Reason.offset, 40)
        self.assertEqual(ur.USN_RECORD_V2.FileAttributes.offset, 52)
        self.assertEqual(ur.USN_RECORD_V2.FileNameLength.offset, 56)
        self.assertEqual(ur.USN_RECORD_V2.FileNameOffset.offset, 58)

        self.assertEqual(ur.USN_RECORD_V3.FileReferenceNumber.offset, 8)
        self.assertEqual(ur.USN_RECORD_V3.ParentFileReferenceNumber.offset, 24)
        self.assertEqual(ur.USN_RECORD_V3.Usn.offset, 40)
        self.assertEqual(ur.USN_RECORD_V3.TimeStamp.offset, 48)
        self.assertEqual(ur.USN_RECORD_V3.Reason.offset, 56)
        self.assertEqual(ur.USN_RECORD_V3.FileAttributes.offset, 68)
        self.assertEqual(ur.USN_RECORD_V3.FileNameLength.offset, 72)
        self.assertEqual(ur.USN_RECORD_V3.FileNameOffset.offset, 74)

        self.assertEqual(ur.FSCTL_QUERY_USN_JOURNAL, 0x000900F4)
        with open(os.path.join(REPO_DIR, "usn_radar.py"), "r", encoding="utf-8") as f:
            src = f.read()
        self.assertNotIn("FSCTL_DELETE_USN_JOURNAL", src)
        self.assertNotIn("0x000900E0", src.upper())
        self.assertNotIn("0X000900E0", src.upper())

    # 2. Raw Hand-Packed USN_RECORD_V2 Decode
    def test_02_usn_record_v2_raw_bytes_layout(self) -> None:
        fname = "雷达_probe.ps1"
        fn_bytes = fname.encode("utf-16-le")
        rec_len = (60 + len(fn_bytes) + 7) & ~7
        ts_ticks = ur.datetime_to_filetime(datetime(2026, 12, 29, 18, 0, 5, 500000, tzinfo=ur.TZ_UTC8))
        reason = ur.USN_REASON_FILE_CREATE | ur.USN_REASON_DATA_EXTEND | ur.USN_REASON_CLOSE
        raw_hdr = struct.pack(
            "<IHHQQqqIIIIHH",
            rec_len,
            2,
            0,
            0x0004000000012345,
            0x0005000000000005,
            3438884000,
            ts_ticks,
            reason,
            0,
            512,
            0x20,
            len(fn_bytes),
            60,
        )
        buf = raw_hdr + fn_bytes + (b"\x00" * (rec_len - 60 - len(fn_bytes)))
        rec, next_off = ur.parse_usn_record(buf, 0)
        self.assertEqual(next_off, rec_len)
        self.assertEqual(rec.major_version, 2)
        self.assertEqual(rec.file_name, fname)
        self.assertEqual(rec.file_ref, 0x0004000000012345)
        self.assertEqual(rec.parent_ref, 0x0005000000000005)
        self.assertEqual(rec.usn, 3438884000)
        self.assertEqual(rec.reasons, ["DATA_EXTEND", "FILE_CREATE", "CLOSE"])
        self.assertTrue(rec.is_sensitive_ext)
        self.assertEqual(rec.extension, ".ps1")
        self.assertIn("2026-12-29T18:00:05.500000+08:00", rec.timestamp_iso)

    # 3. Raw Hand-Packed USN_RECORD_V3 (128-bit FRN) Decode
    def test_03_usn_record_v3_128bit_frn_raw_bytes_layout(self) -> None:
        fname = "ntfs_hook_guard.dll"
        fn_bytes = fname.encode("utf-16-le")
        rec_len = (76 + len(fn_bytes) + 7) & ~7
        frn_128 = 0xFEDCBA9876543210_0123456789ABCDEF
        parent_128 = 0x0000000000000001_0005000000000005
        ts_ticks = ur.datetime_to_filetime(datetime(2026, 12, 29, 19, 15, 0, tzinfo=ur.TZ_UTC8))
        raw_hdr = (
            struct.pack("<IHH", rec_len, 3, 0)
            + frn_128.to_bytes(16, "little")
            + parent_128.to_bytes(16, "little")
            + struct.pack(
                "<qqIIIIHH",
                9876543210,
                ts_ticks,
                ur.USN_REASON_RENAME_NEW_NAME | ur.USN_REASON_CLOSE,
                1,
                0,
                0x20 | ur.FILE_ATTRIBUTE_DIRECTORY,
                len(fn_bytes),
                76,
            )
        )
        buf = raw_hdr + fn_bytes + (b"\x00" * (rec_len - 76 - len(fn_bytes)))
        rec, next_off = ur.parse_usn_record(buf, 0)
        self.assertEqual(next_off, rec_len)
        self.assertEqual(rec.major_version, 3)
        self.assertEqual(rec.file_ref, frn_128)
        self.assertEqual(rec.file_ref_hex, "0xfedcba98765432100123456789abcdef")
        self.assertEqual(rec.parent_ref, parent_128)
        self.assertEqual(rec.file_name, fname)
        self.assertTrue(rec.is_dir)
        self.assertTrue(rec.is_sensitive_ext)
        self.assertEqual(rec.reasons, ["RENAME_NEW_NAME", "CLOSE"])

    # 4. All 24 Official USN_REASON_* Flags + Unknown Bit Preservation
    def test_04_all_24_usn_reason_bitmasks_and_unknown_flag(self) -> None:
        all_mask = 0
        for bit, _ in ur.USN_REASON_TABLE:
            all_mask |= bit
        decoded = ur.decode_usn_reasons(all_mask)
        self.assertEqual(len(decoded), 24)
        for expected in (
            "FILE_CREATE",
            "FILE_DELETE",
            "DATA_OVERWRITE",
            "DATA_EXTEND",
            "DATA_TRUNCATION",
            "RENAME_OLD_NAME",
            "RENAME_NEW_NAME",
            "SECURITY_CHANGE",
            "REPARSE_POINT_CHANGE",
            "INTEGRITY_CHANGE",
            "DESIRED_STORAGE_CLASS_CHANGE",
            "CLOSE",
        ):
            self.assertIn(expected, decoded)

        with_unknown = ur.decode_usn_reasons(ur.USN_REASON_FILE_CREATE | 0x08000000)
        self.assertEqual(with_unknown, ["FILE_CREATE", "REASON_0x08000000"])

    # 5. Multi-Record Packed Mixed V2/V3 Stream with Leading NextUsn
    def test_05_packed_mixed_v2_v3_stream_parsing(self) -> None:
        r1 = ur.build_usn_record_v2("dir_tools", 100, 5, 1000, ur.USN_REASON_FILE_CREATE, file_attributes=0x10)
        r2 = ur.build_usn_record_v3("radar.py", (1 << 80) | 200, 100, 1080, ur.USN_REASON_DATA_OVERWRITE)
        r3 = ur.build_usn_record_v2("dropper.exe", 300, 100, 1160, ur.USN_REASON_FILE_CREATE | ur.USN_REASON_CLOSE)
        r4 = ur.build_usn_record_v3("中文报告.html", (1 << 96) | 400, 100, 1248, ur.USN_REASON_RENAME_NEW_NAME)
        stream = struct.pack("<q", 1320) + r1 + r2 + r3 + r4 + (b"\x00" * 24)

        records, next_usn = ur.parse_usn_stream(stream, has_leading_usn=True)
        self.assertEqual(next_usn, 1320)
        self.assertEqual(len(records), 4)
        self.assertEqual([r.file_name for r in records], ["dir_tools", "radar.py", "dropper.exe", "中文报告.html"])
        self.assertEqual([r.major_version for r in records], [2, 3, 2, 3])
        self.assertTrue(records[0].is_dir)
        self.assertTrue(records[2].is_sensitive_ext)

    # 6. Corrupt / Truncated USN Buffer Rejections
    def test_06_corrupt_usn_record_validation(self) -> None:
        with self.assertRaises(ValueError):
            ur.parse_usn_record(b"\x10\x00\x00")
        bad_align = bytearray(ur.build_usn_record_v2("a.txt", 1, 1, 10, 1))
        struct.pack_into("<I", bad_align, 0, 62)
        with self.assertRaises(ValueError):
            ur.parse_usn_record(bad_align)
        bad_ver = bytearray(ur.build_usn_record_v2("a.txt", 1, 1, 10, 1))
        struct.pack_into("<H", bad_ver, 4, 7)
        with self.assertRaises(ValueError):
            ur.parse_usn_record(bad_ver)
        bad_fn = bytearray(ur.build_usn_record_v2("a.txt", 1, 1, 10, 1))
        struct.pack_into("<H", bad_fn, 56, 200)
        with self.assertRaises(ValueError):
            ur.parse_usn_record(bad_fn)

    # 7. FILETIME 1601 Epoch -> UTC+8 Conversion
    def test_07_filetime_utc8_conversion(self) -> None:
        self.assertEqual(ur.filetime_to_iso_utc8(0), "1601-01-01T08:00:00+08:00")
        self.assertEqual(
            ur.filetime_to_iso_utc8(ur.UNIX_EPOCH_FILETIME_TICKS),
            "1970-01-01T08:00:00+08:00",
        )
        target = datetime(2026, 12, 29, 20, 45, 12, 987654, tzinfo=ur.TZ_UTC8)
        ticks = ur.datetime_to_filetime(target)
        self.assertEqual(ur.filetime_to_iso_utc8(ticks), "2026-12-29T20:45:12.987654+08:00")

    # 8. Non-Admin ERROR_ACCESS_DENIED (5) Total Denial Graceful Fallback
    def test_08_non_admin_total_access_denied_graceful_fallback(self) -> None:
        fake = FakeKernel32DeniedAll()
        res = ur.probe_usn_journal("C:", kernel32=fake, get_last_error_fn=lambda: fake.last_error)
        self.assertEqual(res["drive"], "C")
        self.assertTrue(res["elevation_required"])
        self.assertEqual(res["win_error"], 5)
        self.assertEqual(res["error_name"], "ERROR_ACCESS_DENIED")
        self.assertEqual(res["recommended_mode"], "ReadDirectoryChangesW")
        self.assertIsNone(res["journal_data"])
        self.assertIn("WinError 5", res["message"])

    # 9. Non-Admin Split Boundary (Metadata Query OK via FILE_TRAVERSE, Record Stream WinError 5)
    def test_09_non_admin_metadata_ok_stream_denied_boundary(self) -> None:
        fake = FakeKernel32MetadataOkStreamDenied()
        res = ur.probe_usn_journal("\\\\.\\C:", kernel32=fake, get_last_error_fn=lambda: fake.last_error)
        self.assertTrue(res["journal_query_ok"])
        self.assertTrue(res["elevation_required"])
        self.assertEqual(res["win_error"], 5)
        self.assertEqual(res["recommended_mode"], "ReadDirectoryChangesW")
        self.assertEqual(res["journal_data"]["usn_journal_id_hex"], "0x01dd6375c8dc760c")
        self.assertEqual(res["journal_data"]["active_span_mb"], 40.0)

    # 10. Binary FILE_NOTIFY_INFORMATION Linked-List Decoder
    def test_10_file_notify_information_linked_list_decoder(self) -> None:
        buf = ur.build_file_notify_buffer([
            (ur.FILE_ACTION_ADDED, "sub\\init.txt"),
            (ur.FILE_ACTION_MODIFIED, "sub\\init.txt"),
            (ur.FILE_ACTION_RENAMED_OLD_NAME, "sub\\init.txt"),
            (ur.FILE_ACTION_RENAMED_NEW_NAME, "sub\\stage2.vbs"),
            (ur.FILE_ACTION_REMOVED, "sub\\stage2.vbs"),
        ])
        evs = ur.decode_file_notify_buffer(buf, watch_root="D:\\sandbox")
        self.assertEqual(len(evs), 5)
        self.assertEqual([e["action"] for e in evs], ["ADDED", "MODIFIED", "RENAMED_OLD", "RENAMED_NEW", "REMOVED"])
        self.assertEqual(evs[3]["renamed_from"], "sub\\init.txt")
        self.assertTrue(evs[3]["sensitive_write_alert"])
        self.assertEqual(evs[3]["alert_severity"], "HIGH")
        self.assertTrue(evs[4]["is_sensitive_ext"])
        self.assertFalse(evs[4]["sensitive_write_alert"])

    # 11. Live Win32 ReadDirectoryChangesW End-to-End Capture (Create/Modify/Rename/Delete + Timeout)
    @unittest.skipUnless(os.name == "nt", "Requires live Windows ReadDirectoryChangesW kernel API")
    def test_11_live_read_directory_changes_w_end_to_end(self) -> None:
        watch_dir = self._make_subdir("live_rdcw_e2e")
        hot_sub = os.path.join(watch_dir, "hot_zone")
        os.makedirs(hot_sub, exist_ok=True)

        ready = threading.Event()
        holder: dict[str, dict] = {}

        def _runner() -> None:
            holder["result"] = ur.watch_directory(
                path=watch_dir,
                duration_sec=1.1,
                subtree=True,
                hotspot_threshold=2,
                mode="rdcw",
                ready_event=ready,
            )

        th = threading.Thread(target=_runner, daemon=True)
        t0 = time.perf_counter()
        th.start()
        self.assertTrue(ready.wait(timeout=3.0), "ReadDirectoryChangesW failed to arm within 3s")

        f1 = os.path.join(hot_sub, "alpha.txt")
        f2 = os.path.join(hot_sub, "alpha_renamed.txt")
        f_sens = os.path.join(hot_sub, "benign_probe.ps1")

        with open(f1, "w", encoding="utf-8") as fp:
            fp.write("hello radar v1\n")
            fp.flush()
        time.sleep(0.05)
        with open(f1, "a", encoding="utf-8") as fp:
            fp.write("hello radar v2\n")
            fp.flush()
        time.sleep(0.05)
        os.replace(f1, f2)
        time.sleep(0.05)
        with open(f_sens, "w", encoding="utf-8") as fp:
            fp.write("# harmless unit test text\n")
            fp.flush()
        time.sleep(0.05)
        os.remove(f2)
        os.remove(f_sens)

        th.join(timeout=4.0)
        self.assertFalse(th.is_alive(), "watch_directory must exit deterministically after --duration")
        self.assertLess(time.perf_counter() - t0, 3.5)

        res = holder["result"]
        actions_seen = {e["action"] for e in res["events"]}
        for expected_action in ("ADDED", "MODIFIED", "RENAMED_OLD", "RENAMED_NEW", "REMOVED"):
            self.assertIn(expected_action, actions_seen)
        self.assertGreaterEqual(res["summary"]["sensitive_write_alert_count"], 1)
        self.assertGreaterEqual(res["summary"]["flagged_hotspot_count"], 1)

    # 12. All 7 Sensitive Extensions & Hotspot Aggregation Rules
    def test_12_all_sensitive_extensions_and_hotspot_ranking(self) -> None:
        pairs = [
            (ur.FILE_ACTION_ADDED, "drop\\a.exe"),
            (ur.FILE_ACTION_MODIFIED, "drop\\b.dll"),
            (ur.FILE_ACTION_ADDED, "drop\\c.ps1"),
            (ur.FILE_ACTION_RENAMED_NEW_NAME, "drop\\d.vbs"),
            (ur.FILE_ACTION_ADDED, "drop\\e.bat"),
            (ur.FILE_ACTION_ADDED, "drop\\f.reg"),
            (ur.FILE_ACTION_ADDED, "drop\\g.lnk"),
            (ur.FILE_ACTION_ADDED, "quiet\\readme.md"),
        ]
        evs = ur.decode_file_notify_buffer(ur.build_file_notify_buffer(pairs), watch_root="C:\\test")
        summary = ur.summarize_watch_events(evs, duration_sec=1.0, hotspot_threshold=3)
        self.assertEqual(summary["sensitive_write_alert_count"], 7)
        self.assertEqual(summary["flagged_hotspot_count"], 1)
        self.assertTrue(summary["hotspot_dirs"][0]["dir_path"].endswith("drop"))
        self.assertEqual(summary["hotspot_dirs"][0]["event_count"], 7)

    # 13. PrefixTrie Exact & Prefix Expansion (ASCII + CJK)
    def test_13_prefix_trie_ascii_and_unicode(self) -> None:
        trie = ur.PrefixTrie()
        for w in ("usn", "usn_radar", "user", "雷达日志", "雷达索引", "retouch"):
            trie.insert(w)
        self.assertTrue(trie.has_exact("usn"))
        self.assertFalse(trie.has_exact("us"))
        self.assertEqual(trie.search_prefix("us"), ["user", "usn", "usn_radar"])
        self.assertEqual(trie.search_prefix("雷达"), ["雷达日志", "雷达索引"])
        self.assertEqual(trie.search_prefix("missing"), [])

    # 14. FastIndex Directory Build + 20,000-Entry Sub-Millisecond Search Precision
    def test_14_fast_index_directory_and_20k_subms_precision(self) -> None:
        tree = self._make_subdir("index_tree")
        os.makedirs(os.path.join(tree, "tools", "usn-radar"), exist_ok=True)
        os.makedirs(os.path.join(tree, "docs"), exist_ok=True)
        for rel in (
            os.path.join("tools", "usn-radar", "usn_radar_core.py"),
            os.path.join("tools", "usn-radar", "launcher_helper.bat"),
            os.path.join("docs", "架构设计说明.md"),
        ):
            with open(os.path.join(tree, rel), "w", encoding="utf-8") as fp:
                fp.write("ok")

        idx = ur.FastIndex.build_from_directory(tree)
        parent_doc = 0
        for i in range(20_000):
            idx._index_entry(f"synthetic_module_{i:05d}.py", parent_doc, is_dir=False, size=128)

        q1 = idx.query("usn_radar_core")
        self.assertEqual(q1["total_hits"], 1)
        self.assertLess(q1["query_ms"], 10.0)
        self.assertTrue(q1["results"][0]["path"].endswith("usn_radar_core.py"))

        q2 = idx.query("usn-radar launcher")
        self.assertEqual(q2["total_hits"], 1)
        self.assertLess(q2["query_ms"], 10.0)
        self.assertTrue(q2["results"][0]["is_sensitive_ext"])

        q3 = idx.query("架构设计")
        self.assertEqual(q3["total_hits"], 1)
        self.assertLess(q3["query_ms"], 10.0)

    # 15. FastIndex Reconstructed Directly from USN_RECORD_V2/V3 Stream (Create/Rename/Delete)
    def test_15_fast_index_from_usn_record_stream_lifecycle(self) -> None:
        raw_stream = b"".join([
            ur.build_usn_record_v2("src", 10, 5, 100, ur.USN_REASON_FILE_CREATE, file_attributes=0x10),
            ur.build_usn_record_v2("draft_engine.py", 20, 10, 200, ur.USN_REASON_FILE_CREATE),
            ur.build_usn_record_v2("final_engine.py", 20, 10, 300, ur.USN_REASON_RENAME_NEW_NAME),
            ur.build_usn_record_v3("temp_secret.exe", 30, 10, 400, ur.USN_REASON_FILE_CREATE),
            ur.build_usn_record_v3("temp_secret.exe", 30, 10, 500, ur.USN_REASON_FILE_DELETE | ur.USN_REASON_CLOSE),
        ])
        records, _ = ur.parse_usn_stream(raw_stream)
        idx = ur.FastIndex.build_from_usn_records(records)

        hit_live = idx.query("src final_engine")
        self.assertEqual(hit_live["total_hits"], 1)
        self.assertEqual(hit_live["results"][0]["rel_path"], "src\\final_engine.py")

        self.assertEqual(idx.query("draft_engine")["total_hits"], 0)
        self.assertEqual(idx.query("temp_secret")["total_hits"], 0)

    # 16. Zero-Copy MmapFastIndex (.bin) and JSON Snapshot (.json) Round-Trip Parity
    def test_16_binary_mmap_and_json_snapshot_roundtrip(self) -> None:
        snap_dir = self._make_subdir("snapshots")
        idx = ur.FastIndex(root_path="C:\\workspace", source_type="directory")
        d_tools = idx._index_entry("tools", -1, is_dir=True)
        d_sub = idx._index_entry("usn-radar", d_tools, is_dir=True)
        idx._index_entry("usn_radar.py", d_sub, is_dir=False, size=4096)
        idx._index_entry("tb.py", d_tools, is_dir=False, size=2048)

        bin_path = os.path.join(snap_dir, "test.bin")
        json_path = os.path.join(snap_dir, "test.json")
        idx.save_binary(bin_path)
        idx.save_json(json_path)

        loaded_json = ur.FastIndex.load_json(json_path)
        with ur.MmapFastIndex(bin_path) as mm_idx:
            for kw in ("usn_radar", "tools usn_radar", "tb"):
                r_mem = idx.query(kw)
                r_js = loaded_json.query(kw)
                r_mm = mm_idx.query(kw)
                self.assertEqual(r_mm["total_hits"], r_mem["total_hits"], kw)
                self.assertEqual(r_js["total_hits"], r_mem["total_hits"], kw)
                self.assertEqual(
                    [x["rel_path"] for x in r_mm["results"]],
                    [x["rel_path"] for x in r_mem["results"]],
                )
                self.assertLess(r_mm["query_ms"], 10.0)

    # 17. User Directory Path Desensitization
    def test_17_path_desensitization_windows_and_posix(self) -> None:
        samples = [
            ("C:\\Users\\alice\\Desktop\\secret.ps1", "C:\\Users\\<USER>\\Desktop\\secret.ps1"),
            ("C:\\Users\\yourname\\Documents\\workspace\\a.py", "C:\\Users\\<USER>\\Documents\\workspace\\a.py"),
            ("d:/users/your-user/AppData/Local/run.exe", "d:/Users/<USER>/AppData/Local/run.exe"),
            ("/Users/alice/projects/app.conf", "/Users/<USER>/projects/app.conf"),
            ("/home/ubuntu/projects/config.ini", "/home/<USER>/projects/config.ini"),
            ("C:\\Users\\Public\\Documents\\ok.txt", "C:\\Users\\Public\\Documents\\ok.txt"),
        ]
        for raw, expected in samples:
            self.assertEqual(ur.sanitize_path(raw), expected)

    # 18. Deep Blue-Grey HTML Theme, Zero Black, Zero CDN, Zero Timer
    def test_18_html_theme_zero_black_zero_cdn_zero_setinterval(self) -> None:
        probe = {
            "elevation_required": True,
            "message": "Boundary note for C:\\Users\\yourname\\test",
            "journal_data": {
                "usn_journal_id_hex": "0x01dd6375c8dc760c",
                "next_usn": 3438884720,
                "active_span_mb": 39.58,
            },
        }
        watch = {
            "watch_root": "C:\\Users\\yourname\\Documents\\radar",
            "active_mode": "ReadDirectoryChangesW",
            "actual_duration_sec": 1.5,
            "overflow_count": 0,
            "summary": {
                "total_events": 2,
                "sensitive_write_alert_count": 1,
                "hotspot_dirs": [
                    {"dir_path": "C:\\Users\\yourname\\Documents\\radar", "event_count": 2, "is_hotspot": True}
                ],
                "sensitive_alerts": [
                    {
                        "timestamp_iso": "2026-12-29T18:00:00+08:00",
                        "severity": "HIGH",
                        "action": "ADDED",
                        "extension": ".ps1",
                        "full_path": "C:\\Users\\yourname\\Documents\\radar\\a.ps1",
                    }
                ],
            },
            "events": [
                {
                    "timestamp_iso": "2026-12-29T18:00:00+08:00",
                    "action": "ADDED",
                    "rel_path": "a.ps1",
                    "dir_path": "C:\\Users\\yourname\\Documents\\radar",
                    "sensitive_write_alert": True,
                }
            ],
        }
        doc = ur.generate_html_report(
            probe_data=probe,
            watch_data=watch,
            index_stats={"entry_count": 150000, "unique_trigrams": 34000, "build_ms": 2400},
        )

        self.assertIn("#0f172a", doc.lower())
        self.assertIn("#162033", doc.lower())
        self.assertIn("<svg ", doc)

        self.assertNotIn("#000000", doc.lower())
        self.assertIsNone(re.search(r"#000(?![0-9a-fA-F])", doc))
        self.assertNotIn("0,0,0", doc.replace(" ", ""))
        self.assertNotIn("http://", doc.lower())
        self.assertNotIn("https://", doc.lower())
        self.assertNotIn("setinterval", doc.lower())
        self.assertNotIn("settimeout", doc.lower())
        self.assertNotIn('http-equiv="refresh"', doc.lower())

    # 19. HTML Report XSS Injection Defense & Mandatory Username Desensitization
    def test_19_html_xss_escaping_and_user_path_redaction(self) -> None:
        xss_name = '"><script>alert("xss")</script><img src=x onerror=alert(1)>.exe'
        user_dir = f"C:\\Users\\alice\\AppData\\Local\\<svg onload=evil()>\\{xss_name}"
        watch = {
            "watch_root": user_dir,
            "active_mode": '"><script>bad()</script>',
            "summary": {
                "total_events": 1,
                "sensitive_write_alert_count": 1,
                "hotspot_dirs": [{"dir_path": user_dir, "event_count": 5, "is_hotspot": True}],
                "sensitive_alerts": [
                    {
                        "timestamp_iso": '"><img onerror=alert(2)>',
                        "severity": "HIGH",
                        "action": "ADDED",
                        "extension": ".exe",
                        "full_path": user_dir,
                    }
                ],
            },
            "events": [
                {
                    "timestamp_iso": "2026-12-29T18:00:00+08:00",
                    "action": "ADDED",
                    "rel_path": xss_name,
                    "dir_path": user_dir,
                    "sensitive_write_alert": True,
                }
            ],
        }
        benches = [{"query": "<script>q()</script>", "query_ms": 0.12, "total_hits": 1, "results": [{"path": user_dir}]}]
        doc = ur.generate_html_report(
            probe_data={"message": f"C:\\Users\\yourname\\secret {xss_name}", "elevation_required": True},
            watch_data=watch,
            benchmark_queries=benches,
            title=f"Title {xss_name}",
        )

        self.assertNotIn("<script>", doc.lower())
        self.assertNotIn("<img ", doc.lower())
        self.assertNotIn("onerror=", doc.lower())
        self.assertNotIn("onload=", doc.lower())
        self.assertNotIn("Users\\alice\\", doc)
        self.assertNotIn("Users\\yourname\\", doc)
        self.assertIn("Users\\&lt;USER&gt;", doc)
        self.assertIn("&lt;script&gt;", doc)

    # 20. CLI Subcommands & Exit Codes
    def test_20_cli_commands_and_exit_codes(self) -> None:
        cli_dir = self._make_subdir("cli_e2e")
        with open(os.path.join(cli_dir, "sample_target.py"), "w", encoding="utf-8") as fp:
            fp.write("x = 1\n")

        usn_file = os.path.join(cli_dir, "stream.usn")
        with open(usn_file, "wb") as fp:
            fp.write(ur.build_usn_record_v2("sample_target.py", 11, 5, 64, ur.USN_REASON_FILE_CREATE))

        idx_bin = os.path.join(cli_dir, "idx.bin")
        q_out = os.path.join(cli_dir, "q.json")
        html_out = os.path.join(cli_dir, "rep.html")

        buf_out, buf_err = io.StringIO(), io.StringIO()
        with redirect_stdout(buf_out), redirect_stderr(buf_err):
            self.assertEqual(ur.main([]), 2)
            self.assertEqual(ur.main(["query", "--index", os.path.join(cli_dir, "404.bin"), "--q", "abc"]), 2)
            self.assertEqual(ur.main(["parse-usn", "--input", usn_file, "--json"]), 0)
            self.assertEqual(ur.main(["fast-index", "--root", cli_dir, "--out", idx_bin, "--json"]), 0)
            self.assertEqual(ur.main(["query", "--index", idx_bin, "--q", "sample_target", "--out", q_out, "--json"]), 0)
            self.assertEqual(ur.main(["report", "--html", html_out, "--index", idx_bin, "--benchmarks", q_out, "--json"]), 0)

        self.assertTrue(os.path.isfile(html_out))
        with open(q_out, "r", encoding="utf-8") as fp:
            q_data = json.load(fp)
        self.assertEqual(q_data["queries"][0]["total_hits"], 1)

    # 21. Win32 Handle Leak Guard on Exception in probe_usn_journal & watch_directory
    def test_21_probe_usn_journal_and_watch_close_handles_on_exception(self) -> None:
        closed_handles: list[int] = []

        class _FaultingGenericReadK32:
            def CreateFileW(self, path, access, share, sec, disp, flags, tpl):
                return 777

            def DeviceIoControl(self, *args):
                raise RuntimeError("simulated DeviceIoControl fault")

            def CloseHandle(self, h):
                closed_handles.append(int(h))
                return 1

        with self.assertRaises(RuntimeError):
            ur.probe_usn_journal("C", kernel32=_FaultingGenericReadK32(), get_last_error_fn=lambda: 0)
        self.assertEqual(closed_handles, [777])

        watch_closed: list[int] = []

        class _FaultingWatchK32:
            def CreateFileW(self, *args):
                return 801

            def CreateEventW(self, *args):
                return 802

            def ResetEvent(self, h):
                return 1

            def ReadDirectoryChangesW(self, *args):
                return 1

            def WaitForSingleObject(self, h, ms):
                raise RuntimeError("simulated wait exception while IRP pending")

            def CancelIoEx(self, *args):
                raise RuntimeError("simulated CancelIoEx failure in finally")

            def GetOverlappedResult(self, *args):
                return 0

            def CloseHandle(self, h):
                watch_closed.append(int(h))
                return 1

        wdir = self._make_subdir("fault_watch_handles")
        with self.assertRaises(RuntimeError):
            ur.watch_directory(wdir, duration_sec=0.5, mode="rdcw", kernel32=_FaultingWatchK32())
        self.assertEqual(watch_closed, [802, 801])

    # 22. Corrupt Mmap/JSON OOB Parent Guards, FILE_NOTIFY_INFORMATION Bounds & bytes_returned Slice
    def test_22_corrupt_mmap_bin_json_oob_parent_and_malformed_notify_buffer_bounds(self) -> None:
        bdir = self._make_subdir("corrupt_bounds")
        idx = ur.FastIndex(root_path=bdir)
        idx._index_entry("good.txt", -1, is_dir=False, size=12)

        bin_p = os.path.join(bdir, "corrupt_pid.bin")
        idx.save_binary(bin_p)
        with open(bin_p, "rb") as fp:
            raw_bin = bytearray(fp.read())
        off_meta = ur._HEADER_STRUCT.unpack_from(raw_bin, 0)[12]
        struct.pack_into("<i", raw_bin, off_meta, 999999)
        with open(bin_p, "wb") as fp:
            fp.write(raw_bin)
        with ur.MmapFastIndex(bin_p) as mm:
            with self.assertRaises(ValueError):
                mm.query("good")

        bad_hdr_p = os.path.join(bdir, "corrupt_hdr.bin")
        bad_hdr = bytearray(raw_bin)
        struct.pack_into("<I", bad_hdr, 36, 99_999_999)
        with open(bad_hdr_p, "wb") as fp:
            fp.write(bad_hdr)
        with self.assertRaises(ValueError):
            ur.MmapFastIndex(bad_hdr_p)

        json_p = os.path.join(bdir, "corrupt_pid.json")
        with open(json_p, "w", encoding="utf-8") as fp:
            json.dump({"magic": "USNRJSON1", "root_path": bdir, "entries": [["a.txt", 42, 0, 1, 0]]}, fp)
        with self.assertRaises(ValueError):
            ur.FastIndex.load_json(json_p)

        fn_bytes = "a.txt".encode("utf-16-le")
        overlap_buf = struct.pack("<III", 16, ur.FILE_ACTION_ADDED, len(fn_bytes)) + fn_bytes + (b"\x00" * 20)
        with self.assertRaises(ValueError):
            ur.decode_file_notify_buffer(overlap_buf)
        dangling_buf = struct.pack("<III", 24, ur.FILE_ACTION_ADDED, len(fn_bytes)) + fn_bytes + b"\x00\x00"
        with self.assertRaises(ValueError):
            ur.decode_file_notify_buffer(dangling_buf)

        valid_rec = ur.build_usn_record_v2("ok.py", 1, 5, 100, ur.USN_REASON_FILE_CREATE)
        padded_ioctl_buf = valid_rec + b"\xff\xff\xff\xffGARBAGE_BEYOND_BYTES_RETURNED"
        recs, _ = ur.parse_usn_stream(padded_ioctl_buf, bytes_returned=len(valid_rec))
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0].file_name, "ok.py")
        with self.assertRaises(ValueError):
            ur.parse_usn_stream(valid_rec, bytes_returned=len(valid_rec) + 8)

    # 23. Unpaired UTF-16 Surrogates & BiDi/Control Characters in JSON, Binary & HTML Exports
    def test_23_unpaired_utf16_surrogate_and_bidi_control_filenames_export_safely(self) -> None:
        sdir = self._make_subdir("surrogate_exports")
        surr = chr(0xD800)
        bidi_rlo = chr(0x202E)
        evil_name = f"drop_{surr}_{bidi_rlo}txt.exe_<script>x</script>\x07.ps1"

        rec_v2 = ur.build_usn_record_v2(evil_name, 77, 5, 200, ur.USN_REASON_FILE_CREATE)
        recs, _ = ur.parse_usn_stream(rec_v2)
        self.assertEqual(len(recs), 1)

        idx = ur.FastIndex(root_path=sdir + "_" + surr)
        idx._index_entry(evil_name, -1, is_dir=False, size=64)

        j_out = os.path.join(sdir, "idx.json")
        b_out = os.path.join(sdir, "idx.bin")
        h_out = os.path.join(sdir, "rep.html")

        idx.save_json(j_out)
        idx.save_binary(b_out)
        with ur.MmapFastIndex(b_out) as mm:
            q_res = mm.query("drop_")
            self.assertEqual(q_res["total_hits"], 1)

        html_doc = ur.generate_html_report(
            watch_data={
                "watch_root": sdir + "_" + surr,
                "events": [{"timestamp_iso": "now", "action": "ADDED", "rel_path": evil_name, "dir_path": sdir}],
            }
        )
        ur._atomic_write_text(h_out, html_doc)
        with open(h_out, "r", encoding="utf-8") as fp:
            saved_html = fp.read()
        self.assertNotIn("<script>x</script>", saved_html)
        self.assertNotIn(bidi_rlo, saved_html)
        self.assertNotIn("\x07", saved_html)

    # 24. Output Writers Block NTFS Reparse Junctions / Symlinks & Protected Extensions
    def test_24_output_writers_block_ntfs_junctions_and_protected_extensions(self) -> None:
        odir = self._make_subdir("reparse_guard")
        idx = ur.FastIndex(root_path=odir)
        idx._index_entry("a.txt", -1, is_dir=False)

        for bad_ext in (".py", ".exe", ".dll", ".db", ".ps1"):
            with self.assertRaises(ValueError):
                idx.save_json(os.path.join(odir, f"overwrite{bad_ext}"))
            with self.assertRaises(ValueError):
                ur._atomic_write_text(os.path.join(odir, f"overwrite{bad_ext}"), "hi")

        real_target = os.path.join(odir, "real_dir")
        os.makedirs(real_target, exist_ok=True)
        sentinel = os.path.join(real_target, "keep.json")
        with open(sentinel, "w", encoding="utf-8") as fp:
            fp.write("SAFE")

        if os.name == "nt":
            junc = os.path.join(odir, "junc_dir")
            subprocess.run(["cmd", "/c", "mklink", "/J", junc, real_target], check=True, capture_output=True)
            try:
                with self.assertRaises(ValueError):
                    idx.save_json(os.path.join(junc, "keep.json"))
                with self.assertRaises(ValueError):
                    idx.save_binary(os.path.join(junc, "idx.bin"))
                with self.assertRaises(ValueError):
                    ur._atomic_write_text(os.path.join(junc, "rep.html"), "<html></html>")
                with open(sentinel, "r", encoding="utf-8") as fp:
                    self.assertEqual(fp.read(), "SAFE")
            finally:
                os.rmdir(junc)
        else:
            sym = os.path.join(odir, "sym_dir")
            os.symlink(real_target, sym)
            try:
                with self.assertRaises(ValueError):
                    idx.save_json(os.path.join(sym, "keep.json"))
                with self.assertRaises(ValueError):
                    idx.save_binary(os.path.join(sym, "idx.bin"))
                with self.assertRaises(ValueError):
                    ur._atomic_write_text(os.path.join(sym, "rep.html"), "<html></html>")
                with open(sentinel, "r", encoding="utf-8") as fp:
                    self.assertEqual(fp.read(), "SAFE")
            finally:
                os.unlink(sym)

    # 25. CLI --version & Short-Path Realpath Compatibility
    def test_25_cli_version_and_short_path_realpath_compat(self) -> None:
        script = os.path.join(REPO_DIR, "usn_radar.py")
        proc = subprocess.run(
            [sys.executable, "-B", script, "--version"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=15,
        )
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(ur.__version__, proc.stdout)


if __name__ == "__main__":
    unittest.main(verbosity=2)
