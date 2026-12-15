"""Synthetic ABI 8/9 fixtures only: these are tests, not benchmark evidence."""
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
TOOL = ROOT / "tools" / "analyze_tick_log.py"


def entry(tick=10, duration=100, interval=200, calls5=1, calls6=0,
          flags=7, start=None, end=None):
    """Construct the source ABI independently, using explicit byte offsets."""
    data = bytearray(944)
    struct.pack_into("<8I", data, 0, tick, duration, interval, 11, 12, 13, 14, flags)
    # A measured call may round down to zero. Slots 110/111 are census data.
    struct.pack_into("<II", data, 32 + 5 * 4, 5 if calls5 else 0, 6 if calls6 else 0)
    struct.pack_into("<III", data, 480 + 4 * 4, 1, calls5, calls6)
    struct.pack_into("<I", data, 480 + 111 * 4, 0xffff0000)
    start = (1 << 40) + tick * 10000 if start is None else start
    end = start + 1000 if end is None else end
    struct.pack_into("<QQ", data, 928, start, end)
    return bytes(data)


def receipt(entries):
    summaries = []
    for data in entries:
        tick, duration, interval = struct.unpack_from("<III", data)
        start, end = struct.unpack_from("<QQ", data, 928)
        summaries.append({"tick": tick, "qpc_start": start, "qpc_end": end,
                          "duration_us": duration, "interval_us": interval,
                          **{f"site{i}_us": struct.unpack_from("<I", data, 32 + 4 * i)[0]
                             for i in (5, 6, 13, 18, 33, 34)}})
    return {
        "tool": "KNTWR.exe", "abi": 2, "receipt_complete": True, "exit_code": 0,
        "outcome": "all requested features were active; game exited",
        "armed": True, "reached_full_activation": True,
        "remote_thread_outstanding": False,
        "game_exited": True, "game_exit_code": 0,
        "observe_seconds": 30, "observation": {"complete": True},
        "game_shutdown": {"requested": True, "forced": False, "error": 0},
        "tick_log": {"file": "ticks.bin", "count": len(entries), "lost": 0},
        "tick_log_summary": summaries,
        "tick_trace": {"written": len(entries), "trace_abi": 8, "qpc_frequency": 1_000_000},
        "timer_stream": {"available": False, "complete": False, "reason": "not requested"},
        "last_status": {"phase": "ACTIVE", "error": 0, "requested_mask": 32,
                        "active_mask": 32, "active": ["profile"]},
        "requested_mask": 32, "requested": ["profile"],
        "runtime_sha256": "a" * 64, "replay": "synthetic-test-only.replay",
    }


class AnalyzeTickLogTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="tick-analysis-tests-")
        self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        self.ticks = self.dir / "ticks.bin"
        self.receipt = self.dir / "receipt.json"

    def run_tool(self, entries=None, metadata=None, raw=None, extra=()):
        entries = [entry()] if entries is None else entries
        raw = struct.pack("<8sIII", b"NTW2TLOG", 8, 944, len(entries)) + b"".join(entries) if raw is None else raw
        self.ticks.write_bytes(raw)
        self.receipt.write_text(json.dumps(receipt(entries) if metadata is None else metadata), encoding="utf-8")
        return self.invoke(extra)

    def invoke(self, extra=()):
        return subprocess.run([sys.executable, str(TOOL), "--ticks", str(self.ticks),
                               "--receipt", str(self.receipt), *extra],
                              capture_output=True, text=True, cwd=ROOT)

    def test_multiple_entries_nearest_rank_and_call_based_subset(self):
        result = self.run_tool([
            entry(10, duration=1, calls5=0, calls6=0),
            entry(11, duration=10, calls5=1),
            entry(12, duration=20, calls5=0, calls6=1),
            entry(13, duration=40, calls5=1, calls6=1),
            entry(14, duration=80, calls5=0, calls6=1),
        ])
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report.get("entries_count"), 5)
        self.assertEqual(report["full_updates"]["duration_us"], {
            "count": 4, "mean": 37.5, "median": 30, "p95": 80,
            "p99": 80, "min": 10, "max": 80})
        self.assertEqual(report["full_updates"]["interval_us"]["count"], 4)
        self.assertEqual(report["full_updates"]["site_us"]["6"]["mean"], 4.5)
        self.assertEqual(len(report["full_updates"]["site_us"]), 110)
        self.assertIn("inclusive", report["semantics"]["site_us"])
        self.assertNotIn("fps", result.stdout.lower())

    def test_soldier_work_is_per_tick_and_windowed(self):
        rows = [entry(10, calls6=1) + struct.pack("<7I", 2, 5, 3, 400, 23, 1, 42),
                entry(11, calls6=1) + struct.pack("<7I", 3, 2, 2, 77, 5, 0, 20)]
        meta = receipt(rows)
        meta["tick_log"]["abi"] = 9
        raw = struct.pack("<8sIII", b"NTW2TLOG", 9, 972, 2) + b"".join(rows)
        result = self.run_tool(rows, meta, raw, ("--window", "10", "10"))
        self.assertEqual(result.returncode, 0, result.stderr)
        work = json.loads(result.stdout)["full_updates"]["soldier_work"]
        self.assertEqual({key: value["mean"] for key, value in work.items()}, {
            "searches": 2, "eligible_entries": 5, "distinct_ranges": 3, "cached_visits": 400,
            "predicates": 23, "cache_overflows": 1, "search_us": 42})
        for bad in (raw[:-4] + struct.pack("<I", 101), raw[:12] + struct.pack("<I", 944) + raw[16:]):
            self.assertEqual(self.run_tool(rows, meta, bad, ("--window", "10", "10")).returncode, 2)
        meta["tick_log"]["abi"] = 8
        self.assertEqual(self.run_tool(rows, meta, raw).returncode, 2)

    def test_binary_envelope_is_exact_and_versioned(self):
        good = struct.pack("<8sIII", b"NTW2TLOG", 8, 944, 1) + entry()
        bad = {
            "magic": b"BADMAGIC" + good[8:],
            "abi": good[:8] + struct.pack("<I", 7) + good[12:],
            "entry size": good[:12] + struct.pack("<I", 940) + good[16:],
            "truncated header": good[:19],
            "truncated entries": good[:-1],
            "trailing bytes": good + b"x",
            "count mismatch": good[:16] + struct.pack("<I", 2) + good[20:],
        }
        for label, raw in bad.items():
            with self.subTest(label=label):
                result = self.run_tool(raw=raw)
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("invalid", result.stderr.lower())
                self.assertNotIn("Traceback", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_impossible_records_are_rejected_even_outside_window(self):
        missing_call = bytearray(entry())
        struct.pack_into("<I", missing_call, 480 + 5 * 4, 0)
        bad = {"unrouted timings": entry(flags=4), "missing timed flag": entry(flags=3),
               "reversed QPC": entry(start=99, end=98), "duration beyond gate": entry(start=10, end=20),
               "site without calls": missing_call, "duplicate gate": entry(start=(1 << 40) + 110000)}
        for label, record in bad.items():
            with self.subTest(label=label):
                result = self.run_tool([record, entry(11)], extra=("--window", "11", "11"))
                self.assertEqual(result.returncode, 2, result.stdout)
                self.assertIn("invalid", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_missing_malformed_or_unbound_receipt(self):
        self.ticks.write_bytes(struct.pack("<8sIII", b"NTW2TLOG", 8, 944, 1) + entry())
        for text in (None, "{", "[]", '{"receipt_complete":true,"receipt_complete":false}'):
            with self.subTest(text=text):
                if text is not None:
                    self.receipt.write_text(text, encoding="utf-8")
                result = self.invoke()
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("Traceback", result.stderr)
        for key, value in (("file", "elsewhere/ticks.bin"), ("count", True), ("count", 2),
                           ("lost", -1), ("lost", 0.0), ("lost", float("nan"))):
            with self.subTest(key=key, value=value):
                meta = receipt([entry()])
                meta["tick_log"][key] = value
                self.assertEqual(self.run_tool(metadata=meta).returncode, 2)
        meta = receipt([entry()])
        meta["tick_log_summary"][0]["qpc_start"] += 1
        self.assertEqual(self.run_tool(metadata=meta).returncode, 2)
        del meta["tick_log_summary"]
        self.assertEqual(self.run_tool(metadata=meta).returncode, 2)

    def test_incomplete_or_failed_capture_keeps_uncertified_measurements(self):
        for field, changes in (
            (None, {"receipt_complete": False, "exit_code": None}),
            (None, {"terminal": True, "binding_state": "bound", "tick_trace": None}),
            (None, {"exit_code": 7}), (None, {"game_exit_code": 0xc0000005}),
            ("observation", {"complete": False}), ("last_status", {"error": 1}),
            ("last_status", {"active_mask": 0}), ("game_shutdown", {"forced": True}),
            ("tick_log", {"lost": 1}), ("timer_stream", {"available": True, "complete": False}),
        ):
            with self.subTest(field=field, changes=changes):
                meta = receipt([entry()])
                (meta if field is None else meta[field]).update(changes)
                if field == "tick_log":
                    meta["tick_trace"]["written"] += 1
                result = self.run_tool(metadata=meta)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["valid"])
                self.assertTrue(report["issues"])
                self.assertEqual(report["full_updates"]["duration_us"]["mean"], 100)

    def test_empty_or_no_full_updates_are_not_evidence(self):
        for rows in ([], [entry(calls5=0)]):
            with self.subTest(count=len(rows)):
                result = self.run_tool(rows)
                self.assertEqual(result.returncode, 1, result.stderr)
                report = json.loads(result.stdout)
                self.assertFalse(report["valid"])
                self.assertIsNone(report["full_updates"])
                self.assertIn("no full updates", report["issues"])

    def test_inclusive_model_window_quantiles_and_complete_coverage(self):
        rows = [entry(i, duration=i) for i in range(1, 103)]
        result = self.run_tool(rows, extra=("--window", "2", "101"))
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["entries_count"], 102)
        self.assertEqual(report["window"], [2, 101])
        self.assertEqual(report["full_updates"]["duration_us"], {
            "count": 100, "mean": 51.5, "median": 51.5, "p95": 96,
            "p99": 100, "min": 2, "max": 101})
        for middle in (entry(11, calls5=0), entry(10, start=(1 << 40) + 110000)):
            result = self.run_tool([entry(10), middle, entry(12)], extra=("--window", "10", "12"))
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertFalse(json.loads(result.stdout)["valid"])

    def test_observation_can_end_before_game_shutdown(self):
        meta = receipt([entry()])
        meta.update(game_exited=False, exit_game_after_observe=False, pool_census_requested=True,
                    outcome="all requested features active")
        meta["game_shutdown"]["requested"] = False
        result = self.run_tool(metadata=meta)
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["valid"])
        self.assertFalse(report["game_exited"])
        self.assertIsNone(report["game_exit_code"])
        self.assertEqual(report["census"], ["pool_census_requested"])

    def test_natural_exit_without_observation_bound(self):
        meta = receipt([entry()])
        meta.update(observe_seconds=0, observation={"complete": False})
        meta["game_shutdown"]["requested"] = False
        meta["tick_log"]["file"] = str(self.ticks)
        result = self.run_tool(metadata=meta)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_single_full_update_metrics(self):
        result = self.run_tool()
        self.assertEqual(result.returncode, 0, result.stderr)
        report = json.loads(result.stdout)
        self.assertTrue(report["valid"])
        self.assertEqual(report["full_updates"]["duration_us"], {
            "count": 1, "mean": 100, "median": 100, "p95": 100,
            "p99": 100, "min": 100, "max": 100})


if __name__ == "__main__":
    unittest.main()
