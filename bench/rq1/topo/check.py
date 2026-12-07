#!/usr/bin/env python3
"""Read-only readiness and trial validation for the isolated RQ1 topology."""

import argparse
import bisect
import csv
import ipaddress
import json
import math
from pathlib import Path
import statistics
import subprocess
import sys
import time
import urllib.request

try:
    import sample
except ImportError:  # imported as topo.check by analysis.py
    from topo import sample

PREFIX = "10.0.2.0/24"
PLUGIN = "rq1-receiver"
IDLE_PREFIX = "10.0.254.0/24"
# check.py wait exits with this status when the state never became ready.
NOT_READY_EXIT = 3
# Load prefixes of the update ladder; the sentinel keeps PREFIX.
LOAD_SCOPE = "10.1.0.0/16"
SID_A, SID_B = "fd00:a::100", "fd00:b::100"
ENDPOINTS = {SID_A: "pe-a", SID_B: "pe-b"}
MODES = ("builtin", "builtin-idle", "cplane", "cplane-native", "relay", "direct", "composition-native", "composition-wasm")
GROUP_MODES = ("builtin", "builtin-idle")
# results.csv of a ladder trial; analysis.py recomputes every column from the raw records.
LADDER_FIELDS = ("trial", "mode", "load_rate", "load_burst", "prefixes", "updates_ok", "updates_skipped",
                 "sentinel_skipped", "initial_ok", "sentinel_moves", "sentinel_unmeasurable", "sentinel_latency_max_us", "sentinel_lost",
                 "old_after_first_new", "other_endpoint", "sentinel_misdelivered", "drain_us", "burst_us",
                 "final_ok", "plugin_dropped", "plugin_snapshots", "cpu_s", "cpu_per_1k_s", "probes_sent",
                 "probes_received", "quality_flags")
PLUGIN_MODES = ("cplane", "cplane-native", "builtin-idle", "composition-native", "composition-wasm")


def rpc(address, service, method, body=None):
    request = urllib.request.Request(
        f"http://{address}/vinbero.v1.{service}/{method}",
        data=json.dumps(body or {}).encode(),
        headers={"Content-Type": "application/json", "Connect-Protocol-Version": "1"},
    )
    # Environment proxy settings must not redirect namespace-local RPCs.
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=2) as response:
        return json.load(response)


def snapshot(address, mode):
    return {
        "headend": rpc(address, "Headendv4Service", "Headendv4List"),
        "groups": rpc(address, "HeadendGroupService", "HeadendGroupList"),
        "plugins": rpc(address, "PluginService", "CplanePluginStats") if mode not in ("relay", "direct") else {},
    }


def require(condition, message):
    if not condition:
        raise ValueError(message)


def verify_entry(entry, sid):
    require(entry.get("mode") == "SRV6_HEADEND_BEHAVIOR_H_ENCAPS", "wrong encap mode")
    require(ipaddress.ip_address(entry.get("srcAddr", "::")) == ipaddress.ip_address("fd00:100::"), "wrong encap source")
    require(entry.get("segments") == [sid], "wrong headend SID")
    require(entry.get("dstAddr") == sid, "wrong outer destination")


def wanted_entries(sid, load):
    """The prefix -> SID map a state must hold: the sentinel (PREFIX) unless
    sid is None, and every load prefix."""
    wanted = dict(load or {})
    if sid is not None:
        wanted[PREFIX] = sid
    return wanted


def verify(state, mode, sid, previous=None, load=None):
    """Check the forwarding and plugin state of one mode.

    sid is the SID of PREFIX ("" for an empty node, None for a ladder run
    without the sentinel); load maps the ladder's load prefixes to their SID.
    """
    plugins = state["plugins"].get("plugins", [])
    require(not state["plugins"].get("unrestored"), "unrestored plugins are present")
    entries = state["headend"].get("headendv4s", [])
    groups = state["groups"].get("groups", [])
    if sid == "" and not load:
        require(not entries and not groups and not plugins, "initial state is not empty")
        return

    wanted = wanted_entries(sid, load)
    by_prefix = {e.get("triggerPrefix"): e for e in entries}
    require(len(by_prefix) == len(entries), "duplicate headend entries")
    if load is None:
        require(len(entries) == 1, "expected exactly one headend entry")
        require(entries[0].get("triggerPrefix") == PREFIX, "wrong headend prefix")
    else:
        require(set(by_prefix) == set(wanted), f"headend prefixes differ: {len(by_prefix)} present, {len(wanted)} expected")
    for prefix, want in wanted.items():
        verify_entry(by_prefix[prefix], want)

    if mode in GROUP_MODES:
        by_group = {}
        for group in groups:
            for prefix in group.get("prefixes", []):
                by_group.setdefault(prefix, []).append(group)
        require(len(groups) == len(wanted) and all(len(by_group.get(p, [])) == 1 for p in wanted), "expected one builtin group per prefix")
        for prefix, want in wanted.items():
            members = by_group[prefix][0].get("members", [])
            require(len(members) == 1 and members[0].get("segments") == [want], "wrong group SID")
    else:
        require(not groups, "direct headend unexpectedly has an ECMP group")

    if mode not in PLUGIN_MODES:
        require(not plugins, "baseline unexpectedly has a plugin")
        return
    verify_plugin(plugins, mode, previous, load is not None, len(wanted))


def verify_plugin(plugins, mode, previous, ladder, owned):
    require(len(plugins) == 1 and plugins[0].get("name") == PLUGIN, "measurement plugin is absent")
    plugin = plugins[0]
    if mode.startswith("composition-"):
        require(not plugin.get("endpointBehaviors"), "unexpected behavior claim")
        require(plugin.get("capabilities") == ["headend", "mup"], "wrong capabilities")
        require(plugin.get("backend") == mode.removeprefix("composition-"), "wrong backend")
        require(plugin.get("inputReady"), "composition input incomplete")
        require(not plugin.get("inputFault") and not plugin.get("outputFailure"), "composition output failed")
        require(plugin.get("desiredRevision") == plugin.get("appliedRevision") and int(plugin.get("appliedRevision", 0)) > 0, "revision not applied")
        if mode == "composition-native":
            require(plugin.get("nativeId") == "mup-composition" and plugin.get("nativeVersion") == "1" and plugin.get("nativeIdentity"), "wrong native implementation")
    else:
        require(plugin.get("endpointBehaviors") == [0x8001], "wrong behavior claim")
        require(plugin.get("capabilities") == ["headend"], "wrong capabilities")
        if mode == "cplane-native":
            require(plugin.get("backend") == "native" and plugin.get("nativeId") == "custom-behavior" and
                    plugin.get("nativeVersion") == "1" and plugin.get("nativeIdentity"), "wrong native implementation")
        elif mode == "cplane":
            require(plugin.get("backend", "wasm") == "wasm", "wrong backend")
    require(not plugin.get("dead"), "plugin is dead")
    # A plugin that cannot keep up drops events and recovers from a fresh
    # snapshot. In the single-move trial that would invalidate the move; on
    # the ladder it is the arm's behaviour, which final_state records.
    counters = ("pendingDeclarations", "localSids", "advertisedRoutes")
    if not ladder:
        counters += ("droppedEvents", "restarts", "quarantinedEvents")
    for field in counters:
        require(int(plugin.get(field, 0)) == 0, f"plugin {field} is nonzero")
    idle = mode == "builtin-idle"
    families = ["mup_ipv4", "mup_ipv6"] if mode.startswith("composition-") else ["vpnv6" if idle else "vpnv4"]
    require(plugin.get("families") == families, "wrong family subscription")
    require(plugin.get("deliveryIdle") is True, "plugin delivery or initial replay has not finished")
    require(int(plugin.get("snapshots", 0)) > 0, "plugin has not replayed its initial view")
    scope = [IDLE_PREFIX] if idle else ([PREFIX, LOAD_SCOPE] if ladder else [PREFIX])
    require(plugin.get("scope", {}).get("headendPrefixes") == scope, "wrong headend scope")
    require(int(plugin.get("headendEntries", 0)) == (0 if idle else owned), "wrong plugin headend ownership count")
    require(plugin.get("since"), "plugin start time is missing")
    if previous and not ladder:
        before = previous["plugins"]["plugins"][0]
        require(plugin["since"] == before["since"], "plugin restarted during the trial")
        require(plugin.get("snapshots", "0") == before.get("snapshots", "0"), "unexpected replay during the trial")


def load_prefixes(base, count, sid):
    first = ipaddress.ip_address(base)
    return {f"{first + i}/32": sid for i in range(count)}


def expected_load(expected):
    """The load prefixes and the sentinel SID of an rq1mupload expected.json."""
    load = {p["prefix"]: p["sid"] for p in expected["prefixes"]}
    return load, (expected["sentinel_sid"] if expected["sentinel"] else None)


def final_state(state, mode, expected, initial):
    """Compare the final RPC state with the generator's expected state.

    Differences are results of the arm, not instrument failures: they are
    counted and the first one is recorded instead of raising. final_ok needs
    the forwarding state and a live plugin without pending declarations; the
    plugin's drops, restarts, quarantined events and snapshots over the
    measurement are recorded beside it.
    """
    load, sid = expected_load(expected)
    wanted = wanted_entries(sid, load)
    entries = {e.get("triggerPrefix"): e for e in state["headend"].get("headendv4s", [])}
    missing = sorted(set(wanted) - set(entries))
    extra = sorted(set(entries) - set(wanted))
    wrong = sorted(p for p in set(wanted) & set(entries)
                   if entries[p].get("segments") != [wanted[p]] or entries[p].get("dstAddr") != wanted[p])
    result = {"expected_entries": len(wanted), "missing": len(missing), "extra": len(extra), "wrong": len(wrong),
              "first_difference": (missing or extra or wrong or [None])[0]}
    try:
        verify(state, mode, sid, initial, load)
        result["error"] = ""
    except (KeyError, ValueError, AttributeError) as error:
        result["error"] = str(error)
    plugins = state["plugins"].get("plugins", [])
    before = initial["plugins"].get("plugins", [])
    if plugins and before:
        plugin, start = plugins[0], before[0]
        result["plugin_dead"] = bool(plugin.get("dead"))
        result["plugin_headendEntries"] = int(plugin.get("headendEntries", 0))
        result["plugin_restarted"] = plugin.get("since") != start.get("since")
        # Counted over the measurement: from the initial snapshot to the end.
        for field in ("droppedEvents", "restarts", "quarantinedEvents", "snapshots"):
            result["plugin_" + field] = int(plugin.get(field, 0)) - int(start.get(field, 0))
    result["final_ok"] = not result["error"]
    return result


def rpc_listing(address):
    """Every headend entry of both tables in every VRF, as the CLI lists them."""
    request = {"allVrfs": True}
    out = []
    for service, method, table, key in (("Headendv4Service", "Headendv4List", "headend_v4", "headendv4s"),
                                        ("Headendv6Service", "Headendv6List", "headend_v6", "headendv6s")):
        for entry in rpc(address, service, method, request).get(key, []):
            out.append((table, int(entry.get("vrfId", 0)), entry["triggerPrefix"], entry.get("mode", ""),
                        entry.get("srcAddr", ""), entry.get("dstAddr", ""), tuple(entry.get("segments", [])),
                        int(entry.get("argsOffset", 0))))
    return sorted(out)


def cli_listing(documents):
    """The same tuples from `vinbero headend-v4|v6 list --all-vrfs --json` output."""
    out = []
    for table, entries in documents:
        for entry in entries or []:
            mode = entry.get("mode", 0)
            if isinstance(mode, int):
                mode = MODE_NAMES.get(mode, str(mode))
            out.append((table, int(entry.get("vrf_id", 0)), entry["trigger_prefix"], mode, entry.get("src_addr", ""),
                        entry.get("dst_addr", ""), tuple(entry.get("segments", [])), int(entry.get("args_offset", 0))))
    return sorted(out)


# Srv6HeadendBehavior: the CLI's JSON carries the number, the RPC the name.
MODE_NAMES = dict(enumerate("SRV6_HEADEND_BEHAVIOR_" + name for name in (
    "UNSPECIFIED", "H_INSERT", "H_ENCAPS", "H_ENCAPS_L2", "H_M_GTP4_D", "H_ENCAPS_RED", "H_ENCAPS_L2_RED",
    "H_INSERT_RED", "H_M_GTP4_D_TEID", "H_M_GTP6_D", "H_M_GTP6_D_TEID")))


def mapwatch_listing(document):
    return sorted((e["table"], int(e["vrf"]), e["prefix"], e["mode"], e["src"], e["dst"], tuple(e["segments"]),
                   int(e["args_offset"])) for e in document["entries"])


def compare_listings(read_rpc, read_maps, read_cli=None, attempts=5):
    """Compare the daemon's listing with rq1mapwatch's, and with the CLI's
    when read_cli is given, while the tables stand still: the RPC is read
    before and after the map snapshot and the CLI listing. Equal RPC reads
    can still bracket a change and its reversal, so a difference is an
    instrument failure only when two consecutive windows see the same one,
    from the same source over the same state; a state that keeps moving, as
    when an arm has not converged, is reported as unstable."""
    seen = {}
    for attempt in range(1, attempts + 1):
        before = read_rpc()
        maps = read_maps()
        cli = read_cli() if read_cli else None
        after = read_rpc()
        if before != after:
            seen = {}
            time.sleep(0.2)
            continue
        diffs = {name: listing for name, listing in (("rq1mapwatch", maps), ("the vinbero CLI", cli))
                 if listing is not None and listing != before}
        if not diffs:
            result = {"equal": True, "entries": len(before), "attempts": attempt}
            if read_cli:
                result["cli_equal"] = True
            return result
        for name, listing in diffs.items():
            if seen.get(name) == (before, listing):
                only_rpc = sorted(set(before) - set(listing))
                only_other = sorted(set(listing) - set(before))
                raise ValueError(f"{name} differs from the RPC listing: rpc-only {only_rpc[:3]} other-only {only_other[:3]}")
        seen = {name: (before, listing) for name, listing in diffs.items()}
        time.sleep(0.2)
    return {"equal": None, "unstable": True, "attempts": attempts}


def verify_capture(sent_path, received_paths, change_ns):
    with open(sent_path) as stream:
        sent = {int(r["seq"]): int(r["sent_unix_ns"]) for r in csv.DictReader(stream)}
    received = []
    for path in received_paths:
        with open(path) as stream:
            received.extend(csv.DictReader(stream))
    require(any(t < change_ns for t in sent.values()), "no probes before the change")
    require(any(t >= change_ns for t in sent.values()), "no probes after the change")
    before = [r for r in received if int(r["seq"]) in sent and int(r["recv_unix_ns"]) < change_ns]
    require(any(r["endpoint"] == "pe-a" for r in before), "initial traffic never reached pe-a")
    require(not any(r["endpoint"] == "pe-b" for r in before), "traffic reached pe-b before the change")


def read_csv(path, header):
    with open(path, newline="") as stream:
        reader = csv.reader(stream)
        if next(reader, None) != header:
            raise ValueError(f"{path}: invalid CSV header")
        for line, row in enumerate(reader, 2):
            if len(row) != len(header) or not all(row):
                raise ValueError(f"{path}:{line}: invalid row")
            yield row


def nearest_rank(values, fraction):
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def read_events(path):
    with open(path) as stream:
        return [json.loads(line) for line in stream if line.strip()]


def sentinel_moves(events):
    """Successful sentinel moves after the start barrier, in time order."""
    moves = [(e["start_ns"], e["sid"]) for e in events
             if e["kind"] == "sentinel" and not e.get("initial") and not e.get("err")]
    moves.sort()
    if any(sid not in ENDPOINTS for _at, sid in moves):
        raise ValueError("sentinel moved to an unknown SID")
    return moves


def probe_records(trial):
    """Sent probes {seq: (sent_ns, tag)} and arrivals {seq: {endpoint: first_recv_ns}}.

    Malformed or contradictory records are instrument failures. An arrival at
    any endpoint is kept, so that deliveries to an unexpected endpoint are
    counted as misdelivery rather than rejected."""
    sent = {}
    for seq, tag, at in read_csv(trial / "sent.csv", ["seq", "tag", "sent_unix_ns"]):
        seq, tag, at = int(seq), int(tag), int(at)
        if seq in sent or at <= 0:
            raise ValueError("invalid or duplicate sender record")
        sent[seq] = (at, tag)
    arrivals, duplicates, negatives = {}, 0, 0
    for name, endpoint in (("pea.csv", "pe-a"), ("peb.csv", "pe-b")):
        for seq, tag, where, at in read_csv(trial / name, ["seq", "tag", "endpoint", "recv_unix_ns"]):
            seq, tag, at = int(seq), int(tag), int(at)
            if where != endpoint or seq not in sent or sent[seq][1] != tag or at <= 0:
                raise ValueError(f"{name}: unknown probe, tag, timestamp or endpoint")
            seen = arrivals.setdefault(seq, {})
            duplicates += bool(seen)
            negatives += at < sent[seq][0]
            seen[where] = min(at, seen.get(where, at))
    return sent, arrivals, duplicates, negatives


class ProbeIndex:
    """Probes ordered by send time, and arrivals per endpoint ordered by
    receive time, for per-move lookups."""

    def __init__(self, sent, arrivals):
        self.by_send = sorted((t, seq) for seq, (t, _tag) in sent.items())
        self.send_times = [t for t, _seq in self.by_send]
        self.at_endpoint = {}
        for seq, where in arrivals.items():
            for endpoint, at in where.items():
                self.at_endpoint.setdefault(endpoint, []).append((at, sent[seq][0], seq))
        for values in self.at_endpoint.values():
            values.sort()

    def sent_between(self, start, until):
        lo, hi = bisect.bisect_left(self.send_times, start), bisect.bisect_left(self.send_times, until)
        return [seq for _t, seq in self.by_send[lo:hi]]

    def first_arrival(self, endpoint, at, sent_floor, sent_ceiling, exclude=None):
        """(receive time, send time, seq) of the first arrival at endpoint
        from at on, of a probe other than exclude sent in [sent_floor,
        sent_ceiling); None without one."""
        values = self.at_endpoint.get(endpoint, [])
        for recv, sent_at, seq in values[bisect.bisect_left(values, (at, -1, -1)):]:
            if sent_floor <= sent_at < sent_ceiling and seq != exclude:
                return recv, sent_at, seq
        return None


def move_metrics(index, moves, index_, arrivals, end_ns, measurable=True, sent_floor=0, exclude=None):
    at, sid = moves[index]
    new = ENDPOINTS[sid]
    old = ENDPOINTS[moves[index - 1][1]] if index else "pe-a"
    until = moves[index + 1][0] if index + 1 < len(moves) else end_ns
    # The first arrival on the new path after the move. Probes sent before
    # the move but still in flight count, as in the single-move trial; a
    # probe sent before sent_floor (the probe that showed the previous move
    # in effect), or after the next move, belongs to another transition, so a
    # move that never converged stays undetected.
    first = index_.first_arrival(new, at, sent_floor, until, exclude)
    first_new, first_sent, first_seq = first if first else (None, None, None)
    # Seen only after the next move started: the move did not take effect
    # within its own window, so it counts as undetected. The late latency is
    # kept for reporting.
    late = first_new is not None and first_new >= until and index + 1 < len(moves)
    window = index_.sent_between(at, until)
    lost = misdelivered = old_after = other = 0
    for seq in window:
        where = arrivals.get(seq)
        if not where:
            lost += 1
            continue
        other += any(endpoint not in (old, new) for endpoint in where)
        if old in where and old != new:
            if first_new is None or where[old] < first_new:
                misdelivered += 1
            else:
                old_after += 1
    return {"index": index, "at_ns": at, "old": old, "new": new, "sent": len(window), "measurable": measurable,
            "first_new_sent_ns": first_sent, "first_new_seq": first_seq,
            "latency_us": (first_new - at) / 1000 if first_new is not None and measurable and not late else None,
            "late_latency_us": (first_new - at) / 1000 if late and measurable else None,
            "converged_after_next_move": late,
            "lost": lost, "misdelivered": misdelivered, "old_after_first_new": old_after, "other_endpoint": other}


def probe_quality(trial, sent, arrivals, negatives):
    schedule = json.loads((trial / "sender-schedule.json").read_text())
    rate, start, duration = schedule["rate"], schedule["start_unix_ns"], schedule["duration_ns"]
    if any(type(n) is not int or n <= 0 for n in (rate, start, duration)) or rate > 1000000000:
        raise ValueError("invalid sender schedule")
    step = 1000000000 // rate
    times = sorted(t for t, _tag in sent.values())
    lags = [t - (start + seq * step) for seq, (t, _tag) in sent.items()]
    stamps = sorted(min(where.values()) for where in arrivals.values())
    gaps = [b - a for a, b in zip(stamps, stamps[1:])] or [0]
    achieved = (len(times) - 1) * 1e9 / (times[-1] - times[0]) if len(times) > 1 and times[-1] > times[0] else 0
    unsent = max(0, (duration + step - 1) // step - len(sent))
    flags = []
    if negatives or min(lags) < 0:
        flags.append("clock_or_schedule_reversal")
    if statistics.median(gaps) > 1.5e9 / rate or nearest_rank(gaps, .99) > 5e9 / rate:
        flags.append("coarse_arrival_intervals")
    if not rate * .95 <= achieved <= rate * 1.05:
        flags.append("offered_rate_mismatch")
    if unsent:
        flags.append("unsent_schedule_slots")
    return {"probe_rate": rate, "achieved_pps": achieved, "unsent_schedule_slots": unsent,
            "gap_p99_us": nearest_rank(gaps, .99) / 1000, "send_lag_p99_us": nearest_rank(lags, .99) / 1000}, flags


def sentinel_metrics(trial, events):
    """Per-move convergence of the sentinel and totals over the trial.

    A move's latency runs from the start of the sentinel's advertise call to
    the first probe on the new endpoint. The moves after the first one that
    did not take effect within its window are unmeasurable: they have no
    latency and do not count as undetected. lost counts probes sent after the
    move, before the next one, that reached no endpoint; old_after_first_new
    those that reached the old endpoint after the new one had been seen;
    other_endpoint those that reached an endpoint that was neither."""
    moves = sentinel_moves(events)
    if not moves:
        raise ValueError("no sentinel move to measure")
    sent, arrivals, duplicates, negatives = probe_records(trial)
    end_ns = max(t for t, _tag in sent.values()) + 1
    index = ProbeIndex(sent, arrivals)
    # The sentinel alternates between two SIDs, so an arrival on a PE says
    # which of them is installed, not which version. While every move takes
    # effect within its own window the versions are applied in order and
    # each first arrival belongs to its move. After a move that did not, a
    # later arrival on the same PE may come from that late version instead:
    # the rest of the cell is unmeasurable (no latency, not undetected), and
    # the cell already fails through the undetected move.
    # A probe sent before the one that first showed a move in effect may
    # still have taken the older path, so the next move only counts arrivals
    # of probes sent after it.
    per_move, measurable, floor, shown_by = [], True, 0, None
    for i in range(len(moves)):
        move = move_metrics(i, moves, index, arrivals, end_ns, measurable, floor, shown_by)
        per_move.append(move)
        measurable = measurable and move["latency_us"] is not None
        floor = max(moves[i][0], move["first_new_sent_ns"] or 0)
        # The probe that showed this move in effect cannot also show the
        # next one, even as a duplicate delivered to the other PE.
        shown_by = move["first_new_seq"]
    before = [seq for seq, (t, _tag) in sent.items() if t < moves[0][0]]
    initial_other = sum(any(e != "pe-a" for e in arrivals.get(seq, {})) for seq in before)
    if not any("pe-a" in arrivals.get(seq, {}) for seq in before):
        raise ValueError("initial traffic never reached pe-a")
    latencies = [m["latency_us"] for m in per_move if m["measurable"]]
    detected = [v for v in latencies if v is not None]
    quality, flags = probe_quality(trial, sent, arrivals, negatives)
    received = len(arrivals)
    return {
        "sentinel_moves": len(per_move),
        "sentinel_unmeasurable": len(per_move) - len(latencies),
        "sentinel_undetected": len(latencies) - len(detected),
        "sentinel_latency_max_us": max(latencies) if len(detected) == len(latencies) else None,
        "sentinel_latency_median_us": statistics.median(detected) if detected else None,
        "sentinel_lost": sum(m["lost"] for m in per_move),
        "sentinel_misdelivered": sum(m["misdelivered"] for m in per_move),
        "old_after_first_new": sum(m["old_after_first_new"] for m in per_move),
        "other_endpoint": sum(m["other_endpoint"] for m in per_move) + initial_other,
        "probes_sent": len(sent), "probes_received": received, "duplicate_arrivals": duplicates,
        "delivery_ratio": received / len(sent), **quality, "quality_flags": flags, "moves": per_move,
    }


def not_ready_record(args):
    """What is known about an arm that never reached the initial state."""
    reason = Path(args.readiness).read_text().strip().splitlines()[-1:] or ["readiness failed"]
    record = {"reason": reason[0], "load_rate": args.load_rate, "load_burst": args.load_burst, "prefixes": args.prefixes,
              "daemon_alive": process_alive(args.daemon_pid), "relay_alive": process_alive(args.relay_pid) if args.relay_pid else None,
              "plugin": None, "guest_errors": []}
    log = Path(args.daemon_log).read_text(errors="replace") if Path(args.daemon_log).exists() else ""
    record["guest_errors"] = sorted({m for m in ("out of memory", "unreachable", "stack overflow") if m in log})
    if record["daemon_alive"] and args.mode in PLUGIN_MODES:
        try:
            plugins = rpc(args.rpc, "PluginService", "CplanePluginStats").get("plugins", [])
            record["plugin"] = plugins[0] if plugins else None
        except (OSError, ValueError) as error:
            record["plugin_error"] = str(error)
    return record


def process_alive(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().split(")")[-1].split()[0] not in ("Z", "X")
    except (OSError, IndexError):
        return False


def not_ready_verdict(trial):
    record = json.loads((trial / "not-ready.json").read_text())
    plugin = record.get("plugin") or {}
    return {"load_rate": record["load_rate"], "load_burst": record["load_burst"], "prefixes": record["prefixes"],
            "initial_ok": False, "initial_error": record["reason"], "sentinel": not record["load_burst"],
            "slots": 0, "updates_ok": 0, "updates_skipped": 0, "sentinel_skipped": 0,
            "drain_matched": False, "drain_applicable": not record["load_burst"], "drain_us": None, "burst_us": None,
            "final_ok": False, "final_error": record["reason"], "daemon_alive": record["daemon_alive"],
            "plugin_restarts": int(plugin["restarts"]) if "restarts" in plugin else None,
            "plugin_dead": bool(plugin.get("dead")) if plugin else None,
            "guest_errors": ";".join(record["guest_errors"]), "quality_flags": ""}


def ladder_verdict(trial):
    """Everything the ladder analysis needs from one trial directory."""
    trial = Path(trial)
    if (trial / "not-ready.json").exists():
        return not_ready_verdict(trial)
    expected = json.loads((trial / "expected.json").read_text())
    if not expected["complete"] or expected["family"] != "vpnv4":
        raise ValueError(f"load generator did not complete: {expected.get('error')}")
    events = read_events(trial / "events.jsonl")
    verdict = {"initial_ok": True, "load_rate": expected["rate"], "load_burst": expected["burst"], "prefixes": len(expected["prefixes"]),
               "slots": expected["slots"], "updates_ok": expected["updates_ok"], "updates_skipped": expected["updates_skipped"],
               "sentinel_skipped": expected["sentinel_skipped"], "sentinel": expected["sentinel"]}
    flags = []
    if expected["updates_skipped"] or expected["sentinel_skipped"]:
        flags.append("generator_skipped_slots")
    if expected["sentinel"]:
        metrics = sentinel_metrics(trial, events)
        flags += metrics.pop("quality_flags")
        verdict.update(metrics)
    drain = json.loads((trial / "drain.json").read_text())
    verdict["drain_matched"] = drain["matched"]
    observed = drain["observed"]["end_unix_ns"] if drain["matched"] else None
    verdict["drain_resolution_us"] = ((observed - drain["observed"]["prev_start_unix_ns"]) / 1000
                                      if drain["matched"] and drain["observed"].get("prev_start_unix_ns") else None)
    verdict["mapwatch_interval_us"] = drain["interval_ns"] / 1000
    verdict["mapwatch_max_sweep_us"] = drain["max_sweep_ns"] / 1000
    updated = expected["updates_ok"] > 0
    verdict["drain_applicable"] = updated and not expected["burst"]
    verdict["drain_us"] = (observed - expected["last_update_start_ns"]) / 1000 if observed and verdict["drain_applicable"] else None
    verdict["burst_us"] = (observed - expected["first_update_start_ns"]) / 1000 if observed and expected["burst"] else None
    if any(v is not None and v < 0 for v in (verdict["drain_us"], verdict["burst_us"])):
        # The tables matched before the update they should reflect, as a burst
        # of two rounds over the same prefixes ends where it started.
        flags.append("matched_before_reference")
    final = json.loads((trial / "final.json").read_text())
    verdict["final_ok"] = final["final_ok"]
    verdict["final_error"] = final["error"]
    verdict["plugin_dropped"] = final.get("plugin_droppedEvents")
    verdict["plugin_snapshots"] = final.get("plugin_snapshots")
    verdict["plugin_restarted"] = final.get("plugin_restarted")
    verdict.update(cpu_usage(trial, expected, observed))
    verdict["quality_flags"] = ";".join(flags)
    return verdict


def cpu_usage(trial, expected, observed):
    """CPU seconds of the daemon and any relay from the load start until the
    tables matched (or the load window ended, when they never did)."""
    series = sample.load(trial / "samples.jsonl")
    start = expected["start_ns"]
    end = max(observed or 0, start + expected["duration_ns"])
    cpu = {name: sample.cpu_between(points, start, end) for name, points in series.items()}
    total = sum(cpu.values())
    updates = expected["updates_ok"]
    result = {"cpu_window_s": (end - start) / 1e9, "cpu_s": total, "cpu_daemon_s": cpu.get("daemon", 0.0),
              "cpu_relay_s": cpu.get("relay", 0.0), "cpu_per_1k_s": total / (updates / 1000) if updates else None,
              "rss_peak_kib": max((sample.peak_rss_kib(p, start, end) or 0) for p in series.values())}
    host = sample.load_host(trial / "samples.jsonl")
    if host:
        steal = [(t, s, 0) for t, s, _load in host]
        result["host_steal_s"] = sample.cpu_between(steal, start, end)
        loads = [load for t, _s, load in host if start <= t <= end]
        result["host_loadavg_max"] = max(loads) if loads else None
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    wait = commands.add_parser("wait")
    wait.add_argument("--rpc", default="127.0.0.1:18081")
    wait.add_argument("--mode", choices=MODES, required=True)
    wait.add_argument("--sid", default="")
    wait.add_argument("--previous", type=Path)
    wait.add_argument("--out", type=Path, required=True)
    wait.add_argument("--timeout", type=float, default=60)
    wait.add_argument("--load-prefixes", type=int, default=0, help="ladder: also expect this many load /32s")
    wait.add_argument("--load-base", default="10.1.0.0")
    wait.add_argument("--load-sid", default=SID_A)
    wait.add_argument("--no-sentinel", action="store_true", help="ladder without the sentinel prefix")
    capture = commands.add_parser("capture")
    capture.add_argument("--sent", required=True)
    capture.add_argument("--recv", nargs=2, required=True)
    capture.add_argument("--change-ns", type=int, required=True)
    final = commands.add_parser("final", help="record how the final state differs from the generator's")
    final.add_argument("--rpc", default="127.0.0.1:18081")
    final.add_argument("--mode", choices=MODES, required=True)
    final.add_argument("--expected", type=Path, required=True)
    final.add_argument("--previous", type=Path, required=True)
    final.add_argument("--out", type=Path, required=True)
    final.add_argument("--timeout", type=float, default=5)
    compare = commands.add_parser("mapcompare", help="rq1mapwatch must list what the RPC lists")
    compare.add_argument("--rpc", default="127.0.0.1:18081")
    compare.add_argument("--mapwatch", required=True)
    compare.add_argument("--pid", type=int, required=True)
    compare.add_argument("--vbctl", help="also compare `vinbero --json headend-v4|v6 list --all-vrfs`, run with this binary")
    compare.add_argument("--cli-out", nargs=2, type=Path, metavar=("V4_JSON", "V6_JSON"),
                         help="where to keep the CLI listings of the compared state (required with --vbctl)")
    compare.add_argument("--out", type=Path, required=True)
    ladder = commands.add_parser("ladder", help="derive one ladder trial's metrics from its raw records")
    ladder.add_argument("--trial", type=Path, required=True)
    ladder.add_argument("--out", type=Path, required=True)
    ladder.add_argument("--row", help="also append the results.csv row to this file descriptor number")
    ladder.add_argument("--trial-number", default="1")
    ladder.add_argument("--mode", choices=MODES)
    commands.add_parser("ladder-header", help="print the results.csv header of a ladder trial")
    ready = commands.add_parser("not-ready", help="record an arm that never reached the initial state")
    ready.add_argument("--rpc", default="127.0.0.1:18081")
    ready.add_argument("--mode", choices=MODES, required=True)
    ready.add_argument("--readiness", required=True)
    ready.add_argument("--daemon-log", required=True)
    ready.add_argument("--daemon-pid", type=int, required=True)
    ready.add_argument("--relay-pid", type=int)
    ready.add_argument("--load-rate", type=int, required=True)
    ready.add_argument("--load-burst", type=int, required=True)
    ready.add_argument("--prefixes", type=int, required=True)
    ready.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "capture":
        verify_capture(args.sent, args.recv, args.change_ns)
    elif args.command == "final":
        run_final(args)
    elif args.command == "mapcompare":
        if bool(args.vbctl) != bool(args.cli_out):
            parser.error("--vbctl and --cli-out go together")
        run_mapcompare(args)
    elif args.command == "ladder":
        verdict = ladder_verdict(args.trial)
        args.out.write_text(json.dumps(verdict, indent=2) + "\n")
        if args.row:
            values = [args.trial_number, args.mode] + ["" if verdict.get(k) is None else verdict[k] for k in LADDER_FIELDS[2:]]
            with open(int(args.row), "a", newline="", closefd=False) as stream:
                csv.writer(stream).writerow(values)
    elif args.command == "ladder-header":
        print(",".join(LADDER_FIELDS))
    elif args.command == "not-ready":
        args.out.write_text(json.dumps(not_ready_record(args), indent=2) + "\n")
    else:
        run_wait(args)


def run_wait(args):
    previous = json.loads(args.previous.read_text()) if args.previous else None
    load = load_prefixes(args.load_base, args.load_prefixes, args.load_sid) if args.load_prefixes else None
    sid = None if args.no_sentinel else args.sid
    deadline = time.monotonic() + args.timeout
    last_error, observed = "no attempts", False
    while time.monotonic() < deadline:
        try:
            state = snapshot(args.rpc, args.mode)
        except (OSError, ValueError) as error:
            last_error, observed = f"the daemon's RPC did not answer: {error}", False
            time.sleep(0.2)
            continue
        try:
            verify(state, args.mode, sid, previous, load)
            args.out.write_text(json.dumps(state, indent=2) + "\n")
            return
        except (AssertionError, ValueError, KeyError) as error:
            last_error, observed = str(error), True
            time.sleep(0.2)
    print(f"readiness failed: {last_error}", file=sys.stderr)
    # NOT_READY_EXIT only when the last attempt read the node's state and it
    # was not ready; a daemon whose RPC stopped answering is not a result.
    raise SystemExit(NOT_READY_EXIT if observed else 1)


def run_final(args):
    expected = json.loads(args.expected.read_text())
    initial = json.loads(args.previous.read_text())
    deadline = time.monotonic() + args.timeout
    attempts = 0
    while True:
        attempts += 1
        state = snapshot(args.rpc, args.mode)
        result = final_state(state, args.mode, expected, initial)
        if result["final_ok"] or time.monotonic() >= deadline:
            break
        time.sleep(0.2)
    result["attempts"] = attempts
    args.out.write_text(json.dumps(result, indent=2) + "\n")


def run_mapcompare(args):
    def read_maps():
        out = subprocess.run([args.mapwatch, "snapshot", "-pid", str(args.pid)], check=True, capture_output=True, text=True, timeout=30)
        return mapwatch_listing(json.loads(out.stdout))

    def read_cli():
        # Read inside the stable window, so a table that is still moving makes
        # the comparison unstable instead of a false difference.
        documents = []
        for table, command, path in (("headend_v4", "headend-v4", args.cli_out[0]), ("headend_v6", "headend-v6", args.cli_out[1])):
            out = subprocess.run([args.vbctl, "-s", f"http://{args.rpc}", "--json", command, "list", "--all-vrfs"],
                                 check=True, capture_output=True, text=True, timeout=5)
            path.write_text(out.stdout)
            documents.append((table, json.loads(out.stdout)))
        return cli_listing(documents)

    result = compare_listings(lambda: rpc_listing(args.rpc), read_maps, read_cli if args.vbctl else None)
    args.out.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    main()
