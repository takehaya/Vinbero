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
import threading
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
MODES = ("builtin", "builtin-idle", "cplane", "cplane-native", "relay", "direct", "composition-native", "composition-wasm", "fault")
GROUP_MODES = ("builtin", "builtin-idle")
# results.csv of a ladder trial; analysis.py recomputes every column from the raw records.
LADDER_FIELDS = ("trial", "mode", "load_rate", "load_burst", "prefixes", "updates_ok", "updates_skipped",
                 "sentinel_skipped", "initial_ok", "sentinel_moves", "sentinel_unmeasurable", "sentinel_latency_max_us", "sentinel_lost",
                 "old_after_first_new", "other_endpoint", "sentinel_misdelivered", "drain_us", "burst_us",
                 "final_ok", "plugin_dropped", "plugin_snapshots", "cpu_s", "cpu_per_1k_s", "probes_sent",
                 "probes_received", "quality_flags")
# Modes that run only as a step of the update ladder.
LADDER_ONLY_MODES = ("fault",)
PLUGIN_MODES = ("cplane", "cplane-native", "builtin-idle", "composition-native", "composition-wasm", "fault")
# The fault mode runs a second plugin, F, beside the measured one (V). F owns
# FAULT_SCOPE and is armed by TRIGGER_PREFIX; the builtin applier keeps
# FIXED_PREFIX on PE A throughout and carries its own probe stream.
FAULT_PLUGIN = "rq1-faulty"
FAULT_SCOPE = "10.99.0.0/16"
TRIGGER_PREFIX = "10.99.200.0/24"
FIXED_PREFIX = "10.0.3.0/24"
# Daemon log messages that record a failure of F. A line counts only when it
# also names F. apply_begin is left out: an instance refused a capability it
# was not granted logs it at every start, failure or not.
FAULT_RECORDS = ("restarting a control-plane plugin after a failed call",
                 "control-plane plugin stopped after repeated failures",
                 "plugin apply_put failed",
                 "plugin apply_commit failed",
                 "dropped log lines from a plugin writing faster than the limit")
# F's counters whose change marks a recorded failure.
FAULT_COUNTERS = ("since", "restarts", "dead", "pendingDeclarations", "outputFailure")


def rpc(address, service, method, body=None, timeout=2):
    request = urllib.request.Request(
        f"http://{address}/vinbero.v1.{service}/{method}",
        data=json.dumps(body or {}).encode(),
        headers={"Content-Type": "application/json", "Connect-Protocol-Version": "1"},
    )
    # Environment proxy settings must not redirect namespace-local RPCs.
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=timeout) as response:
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


def wanted_entries(sid, load, mode=None):
    """The prefix -> SID map a state must hold: the sentinel (PREFIX) unless
    sid is None, every load prefix, and in the fault mode the builtin's fixed
    prefix."""
    wanted = dict(load or {})
    if sid is not None:
        wanted[PREFIX] = sid
    if mode == "fault":
        wanted[FIXED_PREFIX] = SID_A
    return wanted


def in_fault_scope(prefix):
    try:
        return ipaddress.ip_network(prefix).subnet_of(ipaddress.ip_network(FAULT_SCOPE))
    except (TypeError, ValueError):
        return False


def measured_entries(entries, mode):
    """The headend entries a mode checks: in the fault mode F's own entries
    are what the run observes, not part of the state it requires."""
    if mode != "fault":
        return entries
    return [e for e in entries if not in_fault_scope(e.get("triggerPrefix"))]


def split_plugins(plugins, mode):
    """(the measured plugins, F's stats or None)."""
    if mode != "fault":
        return plugins, None
    faulty = [p for p in plugins if p.get("name") == FAULT_PLUGIN]
    require(len(faulty) == 1, "fault plugin is absent")
    return [p for p in plugins if p.get("name") != FAULT_PLUGIN], faulty[0]


def verify_faulty(plugin):
    """F before its trigger: registered, replayed and holding nothing."""
    require(plugin.get("endpointBehaviors") == [0x80FA], "wrong fault plugin behavior claim")
    require(plugin.get("scope", {}).get("headendPrefixes") == [FAULT_SCOPE], "wrong fault plugin scope")
    require(not plugin.get("dead") and plugin.get("deliveryIdle") is True and int(plugin.get("snapshots", 0)) > 0,
            "fault plugin has not finished its initial replay")
    require(int(plugin.get("headendEntries", 0)) == 0, "fault plugin holds entries before its trigger")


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

    plugins, faulty = split_plugins(plugins, mode)
    if faulty is not None and previous is None:
        verify_faulty(faulty)
    entries = measured_entries(entries, mode)
    wanted = wanted_entries(sid, load, mode)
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
    elif mode == "fault":
        # The builtin applier puts its fixed prefix in a group of its own.
        require(len(groups) == 1 and groups[0].get("prefixes") == [FIXED_PREFIX], "expected one builtin group, for the fixed prefix")
        members = groups[0].get("members", [])
        require(len(members) == 1 and members[0].get("segments") == [SID_A], "wrong group SID")
    else:
        require(not groups, "direct headend unexpectedly has an ECMP group")

    if mode not in PLUGIN_MODES:
        require(not plugins, "baseline unexpectedly has a plugin")
        return
    owned = len(wanted) - (mode == "fault")
    verify_plugin(plugins, mode, previous, load is not None, owned)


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
        elif mode in ("cplane", "fault"):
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
    wanted = wanted_entries(sid, load, mode)
    entries = {e.get("triggerPrefix"): e for e in measured_entries(state["headend"].get("headendv4s", []), mode)}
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
    plugins = [p for p in state["plugins"].get("plugins", []) if p.get("name") == PLUGIN]
    before = [p for p in initial["plugins"].get("plugins", []) if p.get("name") == PLUGIN]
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
            record["plugin"] = next((p for p in plugins if p.get("name") == PLUGIN), None)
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
    final = json.loads((trial / "final.json").read_text())
    if final.get("daemon_exited") and not (trial / "drain.json").exists():
        # The daemon died during a fault run, and rq1mapwatch with it.
        drain = {"matched": False, "observed": {}, "interval_ns": 0, "max_sweep_ns": 0}
    else:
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
    verdict["final_ok"] = final["final_ok"]
    verdict["final_error"] = final["error"]
    verdict["plugin_dropped"] = final.get("plugin_droppedEvents")
    verdict["plugin_snapshots"] = final.get("plugin_snapshots")
    verdict["plugin_restarted"] = final.get("plugin_restarted")
    verdict.update(cpu_usage(trial, expected, observed, bool(final.get("daemon_exited"))))
    verdict["quality_flags"] = ";".join(flags)
    return verdict


OBSERVED_FIELDS = FAULT_COUNTERS + ("headendEntries", "droppedEvents", "deliveryIdle",
                                    "memoryPages", "memoryPeakPages", "memoryMaxPages")


class LogFollower:
    """New complete lines of a file that another process appends to."""

    def __init__(self, path):
        self.path, self.offset, self.partial = path, 0, b""

    def read(self):
        try:
            with open(self.path, "rb") as log:
                log.seek(self.offset)
                data = log.read()
        except OSError:
            return []
        self.offset += len(data)
        *lines, self.partial = (self.partial + data).split(b"\n")
        return [line.decode(errors="replace") for line in lines]


def observe(address, log_path, out, hz, stop_file, timeout=0.5, clock=time.time_ns, sleep=time.sleep, log_hz=100):
    """Record F's and V's plugin counters hz times a second, and every new
    daemon log line, until stop_file exists. The log is followed on its own
    thread, log_hz times a second, so a slow stats call does not delay it;
    each line is stamped when first read, which bounds when the daemon wrote
    it to one interval: the daemon's own timestamps have whole seconds only."""
    lock, stop = threading.Lock(), threading.Event()
    with open(out, "a") as stream:
        def write(record):
            with lock:
                stream.write(json.dumps(record) + "\n")
                stream.flush()

        def follow():
            follower = LogFollower(log_path)
            while True:
                last = stop.is_set()
                lines = follower.read()
                stamp = clock()
                for line in lines:
                    write({"kind": "log", "unix_ns": stamp, "line": line})
                if last:
                    return
                stop.wait(1 / log_hz)

        thread = threading.Thread(target=follow, daemon=True)
        thread.start()
        try:
            while not Path(stop_file).exists():
                at = clock()
                # A record is stamped when the answer arrived: the state it
                # shows held at some moment between request_ns and unix_ns.
                try:
                    plugins = rpc(address, "PluginService", "CplanePluginStats", timeout=timeout).get("plugins", [])
                    write({"kind": "stats", "request_ns": at, "unix_ns": clock(), "plugins": {
                        p.get("name"): {k: p.get(k) for k in OBSERVED_FIELDS} for p in plugins}})
                except (OSError, ValueError) as error:
                    write({"kind": "rpc_error", "request_ns": at, "unix_ns": clock(), "error": str(error)})
                sleep(max(0, 1 / hz - (clock() - at) / 1e9))
        finally:
            # The follower reads once more after the stop, then returns.
            stop.set()
            thread.join()


def read_observations(path):
    stats, logs, errors = [], [], []
    for record in read_events(path):
        {"stats": stats, "log": logs, "rpc_error": errors}[record["kind"]].append(record)
    return stats, logs, errors


def fault_detection(trigger_ns, stats, logs):
    """When the daemon first recorded F's failure after the trigger: a change
    of F's counters in the 10 Hz stats, or a failure line naming F in its
    log. Also when F was first and last running again (a new instance) and
    when it was stopped. The baseline is the last answer that arrived before
    the trigger; a poll that straddles the trigger is neither."""
    before = [r for r in stats if r["unix_ns"] < trigger_ns and FAULT_PLUGIN in r["plugins"]]
    base = before[-1]["plugins"][FAULT_PLUGIN] if before else None
    result = {"stats_detect_ns": None, "log_detect_ns": None, "first_record": None, "restart_ns": None,
              "last_restart_ns": None, "stop_ns": None}
    since = base.get("since") if base else None
    for r in stats:
        f = r["plugins"].get(FAULT_PLUGIN)
        if r.get("request_ns", r["unix_ns"]) < trigger_ns or f is None or base is None:
            continue
        if result["stats_detect_ns"] is None and any(f.get(k) != base.get(k) for k in FAULT_COUNTERS):
            result["stats_detect_ns"] = r["unix_ns"]
        if f.get("since") != since:
            since = f.get("since")
            result["restart_ns"] = result["restart_ns"] or r["unix_ns"]
            result["last_restart_ns"] = r["unix_ns"]
        if result["stop_ns"] is None and f.get("dead"):
            result["stop_ns"] = r["unix_ns"]
    for r in logs:
        if r["unix_ns"] >= trigger_ns and FAULT_PLUGIN in r["line"]:
            record = next((m for m in FAULT_RECORDS if m in r["line"]), None)
            if record:
                result["log_detect_ns"], result["first_record"] = r["unix_ns"], record
                break
    return result


def lost_between(sent, received, start_ns, end_ns):
    """Probes sent in [start_ns, end_ns) that reached no endpoint."""
    return sum(seq not in received for seq, at in sent.items() if start_ns <= at < end_ns)


def builtin_probe(trial, trigger_ns, end_ns):
    """Probes to the builtin's fixed prefix: sent, and lost before the
    trigger, from it on, and within [trigger_ns, end_ns)."""
    sent = {int(seq): int(at) for seq, _tag, at in read_csv(trial / "builtin-sent.csv", ["seq", "tag", "sent_unix_ns"])}
    received = {int(seq) for seq, _tag, _where, _at in read_csv(trial / "builtin-pea.csv", ["seq", "tag", "endpoint", "recv_unix_ns"])}
    if received - set(sent):
        raise ValueError("builtin-pea.csv: unknown probe")
    # A sender held off the CPU sends nothing, and loses nothing: compare
    # what it sent in the window with its schedule, and flag a gap.
    schedule = json.loads((trial / "builtin-schedule.json").read_text())
    step = 1_000_000_000 // schedule["rate"]
    start, stop = max(trigger_ns, schedule["start_unix_ns"]), min(end_ns, schedule["start_unix_ns"] + schedule["duration_ns"])
    planned = max(0, (stop - start) // step)
    times = sorted(at for at in sent.values() if trigger_ns <= at < end_ns)
    gap = max((b - a for a, b in zip([trigger_ns] + times, times + [min(end_ns, max(sent.values(), default=end_ns))])), default=0)
    return {"builtin_sent": len(sent), "builtin_lost_before": lost_between(sent, received, 0, trigger_ns),
            "builtin_lost": lost_between(sent, received, trigger_ns, math.inf),
            "builtin_window_sent": len(times), "builtin_window_planned": planned,
            "builtin_window_lost": lost_between(sent, received, trigger_ns, end_ns),
            "builtin_window_gap_us": gap / 1000,
            # Long enough to hide an outage; scheduling jitter is far shorter.
            "builtin_probe_gap": len(times) < 0.95 * planned or gap > max(5 * step, 100_000_000),
            "builtin_last_sent_ns": max(sent.values()) if sent else None,
            # The stream reaches the window's end when its last probe is no
            # more than one interval before it.
            "builtin_covers_window": bool(sent) and max(sent.values()) + step >= end_ns}


def sentinel_after(trial, ladder, trigger_ns, end_ns):
    """V's sentinel from the trigger on: probes lost before it, after it and
    within [trigger_ns, end_ns), counted from the probe records; and the
    ladder's per-move delivery counts over the moves whose span reaches past
    the trigger."""
    sent, arrivals, _duplicates, _negatives = probe_records(trial)
    times = {seq: at for seq, (at, _tag) in sent.items()}
    moves = ladder.get("moves", [])
    starts = [m["at_ns"] for m in moves]
    # Each probe sent from the trigger on is judged against the move it was
    # sent under, as the ladder judges it: delivered to a PE that is
    # neither the move's old nor its new one, or to the old one after the
    # new one was first reached. A move's first arrival on its new PE is its
    # start plus its latency (or its late latency).
    old_after = other = 0
    for seq, at in times.items():
        i = bisect.bisect_right(starts, at) - 1
        if at < trigger_ns or i < 0 or seq not in arrivals:
            continue
        m, where = moves[i], arrivals[seq]
        old, new = m.get("old"), m.get("new")
        other += any(e not in (old, new) for e in where)
        late = m.get("latency_us") if m.get("latency_us") is not None else m.get("late_latency_us")
        first_new = m["at_ns"] + late * 1000 if late is not None else None
        old_after += old in where and old != new and first_new is not None and where[old] >= first_new
    return {"sentinel_lost_before": lost_between(times, arrivals, 0, trigger_ns),
            "sentinel_lost_after": lost_between(times, arrivals, trigger_ns, math.inf),
            "sentinel_window_lost": lost_between(times, arrivals, trigger_ns, end_ns),
            "sentinel_after_old_after_first_new": old_after, "sentinel_after_other_endpoint": other,
            # Only moves that started after the trigger can have been held up by it.
            "sentinel_after_undetected": sum(m["at_ns"] >= trigger_ns and m["measurable"] and m["latency_us"] is None for m in moves)}


def other_owner_changes(trial, trigger_ns, expected):
    """Changes rq1mapwatch saw from the trigger until the driver told the
    generator to stop (which withdraws every route) to entries that are
    neither F's (its scope) nor the keys the generator moves (the sentinel
    and the load prefixes), all in VRF 0's headend_v4: the builtin's fixed
    prefix and any other key."""
    path = trial / "maps.jsonl"
    if not path.exists():
        return None
    stop = trial / "stop-load"
    # The driver writes the time it told the generator to stop into the file.
    text = stop.read_text().strip() if stop.exists() else ""
    until = int(text) if text.isdigit() else (stop.stat().st_mtime_ns if stop.exists() else math.inf)
    moving = {PREFIX} | {p["prefix"] for p in expected.get("prefixes") or []}
    changes = 0
    for record in read_events(path):
        key = record.get("key")
        if record.get("kind") not in ("set", "del") or not key:
            continue
        # A sweep sees a change made after the previous sweep started and
        # before it ended itself: count it only when all of that lies after
        # the trigger and before the stop.
        made_after = record.get("prev_start_unix_ns") or record.get("start_unix_ns", 0)
        if not (trigger_ns <= made_after and record.get("end_unix_ns", math.inf) < until):
            continue
        prefix = key.get("prefix", "")
        if key.get("table") == "headend_v4" and key.get("vrf", 0) == 0 and (prefix in moving or in_fault_scope(prefix)):
            continue
        changes += 1
    return changes


def fault_verdict(trial, kind, detect_budget_ms, hold_ms=5000):
    """Where one injected fault reached, and how soon the daemon recorded it.

    impact is the widest of: node (the daemon exited or was replaced), dp
    (the builtin's probes were lost, or an entry of another owner changed),
    cp (the daemon's RPC stopped answering, or V was restarted or stopped),
    f+v (V's sentinel lost a probe, delivered one to the old PE after the new
    one or to neither PE, or a move never took effect) and f (only F). The isolation window runs from the trigger to
    hold_ms after F was running again or stopped (after the detection when
    it neither restarted nor stopped)."""
    trial = Path(trial)
    expected = json.loads((trial / "expected.json").read_text())
    trigger = expected.get("trigger_start_ns")
    if not trigger or expected.get("trigger_error"):
        raise ValueError(f"the trigger was not advertised: {expected.get('trigger_error')}")
    stats, logs, errors = read_observations(trial / "fault-observe.jsonl")
    detection = fault_detection(trigger, stats, logs)
    stamps = [t for t in (detection["stats_detect_ns"], detection["log_detect_ns"]) if t]
    detected = min(stamps) if stamps else None
    # F settles when it is stopped, or else at the last new instance seen.
    settled = detection["stop_ns"] or detection["last_restart_ns"] or detected or trigger
    window_end = settled + hold_ms * 1_000_000
    daemon = json.loads((trial / "daemon-end.json").read_text())
    probe = builtin_probe(trial, trigger, window_end)
    ladder = json.loads((trial / "verdict.json").read_text())
    v = sentinel_after(trial, ladder, trigger, window_end)
    # V against its last answer before the trigger: a restart of V before
    # the fault is not the fault's.
    v_base = next((r["plugins"].get(PLUGIN) for r in reversed(stats) if r["unix_ns"] < trigger and r["plugins"].get(PLUGIN)), None)
    v_disturbed = v_base is not None and any(
        v is None or v.get("since") != v_base.get("since") or v.get("dead")
        for v in (r["plugins"].get(PLUGIN) for r in stats if r.get("request_ns", r["unix_ns"]) >= trigger))
    window_errors = sum(trigger <= r.get("request_ns", r["unix_ns"]) < window_end for r in errors)
    map_changes = other_owner_changes(trial, trigger, expected)
    # The ladder's own cell limits on loss and delivery, from the trigger
    # on; probes that reached the old PE before the new one
    # ("misdelivered") are reported only, as there.
    v_ok = all(v[k] == 0 for k in ("sentinel_lost_after", "sentinel_after_old_after_first_new",
                                   "sentinel_after_other_endpoint", "sentinel_after_undetected"))
    # alive means the same process: a PID that now names another one
    # (another start time) is a daemon that exited.
    replaced = daemon["starttime_ticks"] is not None and daemon["starttime_ticks"] != daemon["initial_starttime_ticks"]
    if not daemon["alive"] or replaced:
        impact = "node"
    elif probe["builtin_lost"] or map_changes:
        impact = "dp"
    elif window_errors or v_disturbed:
        impact = "cp"
    elif not v_ok:
        impact = "f+v"
    else:
        impact = "f"
    ms = lambda t: (t - trigger) / 1e6 if t else None
    detect_ms = ms(detected)
    # Losses before the trigger say the trial was not clean before the fault.
    flags = ["loss_before_trigger"] if probe["builtin_lost_before"] or v["sentinel_lost_before"] else []
    if probe["builtin_probe_gap"]:
        flags.append("builtin_probe_gap")
    # Without an answer from before the trigger neither F's counters nor V's
    # instance can be compared: the trial cannot say what changed.
    if v_base is None or not any(r["unix_ns"] < trigger and FAULT_PLUGIN in r["plugins"] for r in stats):
        flags.append("no_stats_baseline")
    return {
        "kind": kind, "trigger_ns": trigger, "detect_ms": detect_ms,
        "stats_detect_ms": ms(detection["stats_detect_ns"]), "log_detect_ms": ms(detection["log_detect_ns"]),
        "first_record": detection["first_record"], "restart_ms": ms(detection["restart_ns"]),
        "last_restart_ms": ms(detection["last_restart_ns"]), "stop_ms": ms(detection["stop_ns"]),
        "window_end_ns": window_end, "window_short": not probe["builtin_covers_window"],
        **probe, **v, "sentinel_lost": ladder.get("sentinel_lost"),
        "sentinel_misdelivered": ladder.get("sentinel_misdelivered"), "sentinel_undetected": ladder.get("sentinel_undetected"),
        "old_after_first_new": ladder.get("old_after_first_new"), "other_endpoint": ladder.get("other_endpoint"),
        "sentinel_latency_max_us": ladder.get("sentinel_latency_max_us"), "v_restarted_or_stopped": v_disturbed,
        "rpc_errors_in_window": window_errors, "other_owner_changes": map_changes,
        "daemon_alive": daemon["alive"], "daemon_replaced": replaced,
        "rss_peak_kib": ladder.get("rss_peak_kib"), "impact": impact,
        "detect_budget_ms": detect_budget_ms, "detected_in_budget": detect_ms is not None and detect_ms <= detect_budget_ms,
        "quality_flags": ";".join(flags),
    }


def cpu_usage(trial, expected, observed, exited=False):
    """CPU seconds of the daemon and any relay from the load start until the
    tables matched (or the load window ended, when they never did). A
    daemon that exited during a fault run is counted until its last
    sample."""
    series = sample.load(trial / "samples.jsonl")
    start = expected["start_ns"]
    end = max(observed or 0, start + expected["duration_ns"])
    until = {name: min(end, points[-1][0]) if exited and points else end for name, points in series.items()}
    cpu = {name: sample.cpu_between(points, start, until[name]) for name, points in series.items()}
    total = sum(cpu.values())
    updates = expected["updates_ok"]
    result = {"cpu_window_s": (end - start) / 1e9, "cpu_s": total, "cpu_daemon_s": cpu.get("daemon", 0.0),
              "cpu_relay_s": cpu.get("relay", 0.0), "cpu_per_1k_s": total / (updates / 1000) if updates else None,
              "rss_peak_kib": max((sample.peak_rss_kib(p, start, end) or 0) for p in series.values())}
    host = sample.load_host(trial / "samples.jsonl")
    if host:
        steal = [(t, s, 0) for t, s, _load in host]
        # The sampler stops once every target has exited.
        result["host_steal_s"] = sample.cpu_between(steal, start, min(end, steal[-1][0]) if exited else end)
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
    watch = commands.add_parser("observe", help="record F's and V's counters and the daemon log at a fixed rate")
    watch.add_argument("--rpc", default="127.0.0.1:18081")
    watch.add_argument("--daemon-log", required=True)
    watch.add_argument("--hz", type=float, default=10)
    watch.add_argument("--stop-file", required=True)
    watch.add_argument("--out", required=True)
    fault = commands.add_parser("fault", help="derive one fault run's isolation verdict from its raw records")
    fault.add_argument("--trial", type=Path, required=True)
    fault.add_argument("--kind", required=True)
    fault.add_argument("--detect-budget-ms", type=float, required=True)
    fault.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    if args.command == "observe":
        observe(args.rpc, args.daemon_log, args.out, args.hz, args.stop_file)
        return
    if args.command == "fault":
        args.out.write_text(json.dumps(fault_verdict(args.trial, args.kind, args.detect_budget_ms), indent=2) + "\n")
        return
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
