#!/usr/bin/env python3
"""Analyze launcher/main.c NTW2TLOG captures (not receipt.json.ticks.bin rings)."""
import argparse
import json
from pathlib import Path
import struct


HEADER = struct.Struct("<8sIII")
ENTRIES = {8: struct.Struct("<232IQQ"), 9: struct.Struct("<232IQQ7I")}
SOLDIER_WORK = ("searches", "eligible_entries", "distinct_ranges", "cached_visits",
                "predicates", "cache_overflows", "search_us")
MAX_ENTRIES = 200_000
TIMED_SITES = 110  # ABI 8 slots 110 and 111 are census words.
METRICS = ("duration_us", "interval_us", "manager_us", "ballistics_us", "path_us")
SUMMARY_FIELDS = {"tick": 0, "qpc_start": 232, "qpc_end": 233, "duration_us": 1,
                  "interval_us": 2, **{f"site{i}_us": 8 + i for i in (5, 6, 13, 18, 33, 34)}}


def metrics(values):
    values = sorted(values)
    n = len(values)
    return {"count": n, "mean": sum(values) / n,
            "median": (values[(n - 1) // 2] + values[n // 2]) / 2,
            "p95": values[(95 * n + 99) // 100 - 1],
            "p99": values[(99 * n + 99) // 100 - 1],
            "min": values[0], "max": values[-1]}


def read_entries(ticks, expected_abi=None):
    with ticks.open("rb") as stream:
        header = stream.read(HEADER.size)
        if len(header) != HEADER.size:
            raise ValueError("truncated tick log header")
        magic, abi, size, count = HEADER.unpack(header)
        entry = ENTRIES.get(abi)
        if magic != b"NTW2TLOG" or entry is None or size != entry.size:
            raise ValueError("expected NTW2TLOG ABI 8 (944 bytes) or ABI 9 (972 bytes)")
        if expected_abi is not None and abi != expected_abi:
            raise ValueError("tick_log.abi does not match binary header")
        if count > MAX_ENTRIES or stream.seek(0, 2) != HEADER.size + count * size:
            raise ValueError(f"tick log count {count} out of bounds or inconsistent with length")
        stream.seek(HEADER.size)
        for i in range(count):
            row = entry.unpack(stream.read(size))
            flags, start, end = row[7], row[232], row[233]
            if not row[6] or not 0 < start <= end < 1 << 63 or (start == end and row[1]):
                raise ValueError(f"entry {i}: invalid thread or QPC interval")
            calls = row[120:120 + TIMED_SITES]
            if ((flags & 3) not in (0, 3) or bool(flags & 4) != any(calls)
                    or (not (flags & 1) and (flags or any(row[3:6]) or any(row[8:232])))
                    or (flags > 15 and not (flags & 8)) or (flags & 0xc0) == 0xc0):
                raise ValueError(f"entry {i}: inconsistent trace flags or counters")
            if any(row[8 + j] and not calls[j] for j in range(TIMED_SITES)):
                raise ValueError(f"entry {i}: timed site without a call")
            if abi == 9:
                searches, eligible, distinct, visits, predicates, overflows, elapsed = row[234:]
                if ((not calls[6] and any(row[234:])) or (not searches and any(row[235:]))
                        or distinct > min(eligible, 5 * searches) or overflows > min(searches, eligible)
                        or (not eligible and (visits or predicates)) or elapsed > row[1]):
                    raise ValueError(f"entry {i}: inconsistent soldier work")
            yield row


def _unique_fields(pairs):
    obj = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"duplicate receipt field: {key}")
        obj[key] = value
    return obj


def _invalid_number(value):
    raise ValueError(f"nonfinite receipt number: {value}")


def _uint(obj, key, bits=32):
    value = obj.get(key)
    if type(value) is not int or not 0 <= value < 1 << bits:
        raise ValueError(f"expected unsigned {bits}-bit receipt field {key}")
    return value


def _capture_issues(meta, count, lost, frequency):
    issues = []
    if meta.get("receipt_complete") is not True:
        issues.append("receipt incomplete")
    if "terminal" in meta or "sample_stream" in meta or "binding_state" in meta:
        if meta.get("terminal") is not True or meta.get("binding_state") != "bound":
            issues.append("session not terminal and bound")
    for name in ("timer_stream", "sample_stream"):
        if name not in meta:
            continue
        stream = meta[name]
        if not isinstance(stream, dict):
            raise ValueError(f"expected {name} object")
        if name == "timer_stream" and stream.get("available") is False and stream.get("reason") == "not requested":
            continue
        if (stream.get("available") is not True or stream.get("complete") is not True
                or stream.get("incomplete") or stream.get("loss_count_unknown") or stream.get("loss_count_known")):
            issues.append(f"{name} incomplete or lost data")
    if lost:
        issues.append(f"tick_log.lost={lost}")
    if meta.get("exit_code") is None or _uint(meta, "exit_code") != 0:
        issues.append("launcher not finished successfully")
    if meta.get("remote_thread_outstanding") is not False:
        issues.append("remote thread not cleared")
    status = meta.get("last_status")
    requested = _uint(meta, "requested_mask")
    if (meta.get("armed") is not True or meta.get("reached_full_activation") is not True
            or not requested or not isinstance(status, dict) or status.get("phase") != "ACTIVE"
            or _uint(status, "error") or _uint(status, "requested_mask") != requested
            or _uint(status, "active_mask") & requested != requested):
        issues.append("runtime not fully active or reported an error")
    shutdown = meta.get("game_shutdown")
    exited = meta.get("game_exited")
    if (type(exited) is not bool or _uint(meta, "game_exit_code") or not isinstance(shutdown, dict)
            or shutdown.get("forced") is not False or _uint(shutdown, "error")
            or type(shutdown.get("requested")) is not bool or (shutdown["requested"] and not exited)):
        issues.append("game exit or shutdown unsuccessful")
    observation = meta.get("observation")
    # Unbounded monitoring ends on game exit, without reaching an observation bound.
    bounded = bool(_uint(meta, "observe_seconds"))
    if (not isinstance(observation, dict) or observation.get("complete") is not bounded
            or (not bounded and not exited)):
        issues.append("observation incomplete")
    trace = meta.get("tick_trace")
    if count and (not frequency or _uint(trace, "trace_abi") != 8
                  or _uint(trace, "written") != count + lost):
        issues.append("final tick trace missing or inconsistent")
    return issues


def analyze(ticks, receipt, window=None):
    if window is not None and not 0 <= window[0] <= window[1] < 1 << 32:
        raise ValueError("expected an inclusive window FIRST <= LAST of uint32 model ticks")
    with receipt.open(encoding="utf-8") as stream:
        meta = json.load(stream, object_pairs_hook=_unique_fields, parse_constant=_invalid_number)
    # ABI 3 only resized status rows; the tick-log fields read here are unchanged.
    if not isinstance(meta, dict) or meta.get("tool") != "KNTWR.exe" or _uint(meta, "abi") not in (2, 3):
        raise ValueError("expected KNTWR.exe ABI 2 or 3 receipt")
    log = meta.get("tick_log")
    if not isinstance(log, dict) or not isinstance(log.get("file"), str) or not log["file"]:
        raise ValueError("missing tick_log.file")
    declared = Path(log["file"])
    actual = ticks.resolve()
    if declared.resolve() != actual and (receipt.parent / declared).resolve() != actual:
        raise ValueError("tick_log.file does not match --ticks")
    count, lost = _uint(log, "count"), _uint(log, "lost", 64)
    summaries = meta.get("tick_log_summary")
    if not isinstance(summaries, list) or len(summaries) != count:
        raise ValueError("tick_log_summary does not match tick_log.count")
    trace = meta.get("tick_trace")
    frequency = _uint(trace, "qpc_frequency", 63) if isinstance(trace, dict) else 0
    issues = _capture_issues(meta, count, lost, frequency)
    full = []
    last_start = last_end = 0
    rows = read_entries(ticks, _uint(log, "abi") if "abi" in log else None)
    for i, (row, summary) in enumerate(zip(rows, summaries, strict=True)):
        if not isinstance(summary, dict) or any(type(summary.get(k)) is not int or summary[k] != row[j]
                                                for k, j in SUMMARY_FIELDS.items()):
            raise ValueError(f"entry {i}: tick_log_summary mismatch")
        start, end = row[232:234]
        if start <= last_start or start < last_end:
            raise ValueError(f"entry {i}: overlapping or out-of-order tick gates")
        last_start, last_end = start, end
        if frequency and row[1] * frequency > (end - start) * 1_000_000:
            raise ValueError(f"entry {i}: duration exceeds the QPC gate")
        if not (row[125] or row[126]) or (window and not window[0] <= row[0] <= window[1]):
            continue
        full.append(row[:6] + row[8:8 + TIMED_SITES] + row[234:])
    if window and (len(full) != window[1] - window[0] + 1
                   or any(row[0] != window[0] + i for i, row in enumerate(full))):
        issues.append("window requires exactly one full update per model tick in order")
    summary = None
    if not full:
        issues.append("no full updates")
    else:
        summary = {key: metrics(row[j] for row in full) for j, key in enumerate(METRICS, 1)}
        summary["site_us"] = {str(i): metrics(row[6 + i] for row in full) for i in range(TIMED_SITES)}
        if len(full[0]) > 6 + TIMED_SITES:
            summary["soldier_work"] = {key: metrics(row[j] for row in full)
                                       for j, key in enumerate(SOLDIER_WORK, 6 + TIMED_SITES)}
    census = [key for key, value in meta.items() if "census" in key and value is True]
    if isinstance(meta.get("army_storm"), dict):
        census.append("army_storm")
    if isinstance(meta.get("brain2"), dict) and meta["brain2"].get("requested_census") is True:
        census.append("brain2.requested_census")
    return {"valid": not issues, "issues": issues, "entries_count": count, "window": window,
            "first_full_tick": full[0][0] if full else None, "last_full_tick": full[-1][0] if full else None,
            "full_updates": summary, "census": census,
            "game_exited": meta.get("game_exited"),
            "game_exit_code": meta.get("game_exit_code") if meta.get("game_exited") is True else None,
            "semantics": {"valid": "tick measurements only; not proof of clean game exit or speedup",
                          "duration_us": "tick body wall time including instrumentation, excluding exit hold cleanup",
                          "site_us": "inclusive overlapping wall times, not additive CPU time",
                          "full_updates": "site 5 or 6 called; window endpoints inclusive"}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--ticks", type=Path, required=True)
    parser.add_argument("--receipt", type=Path, required=True)
    parser.add_argument("--window", type=int, nargs=2, metavar=("FIRST", "LAST"),
                        help="require one full update per model tick, inclusive")
    args = parser.parse_args()
    try:
        report = analyze(args.ticks, args.receipt, args.window)
        print(json.dumps(report, indent=2, allow_nan=False))
    except (OSError, ValueError, struct.error) as exc:
        parser.error(f"invalid capture: {exc}")
    return 0 if report["valid"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
