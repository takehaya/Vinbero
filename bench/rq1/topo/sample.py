#!/usr/bin/env python3
"""Sample the CPU time and memory of running processes from /proc.

Each tick appends one JSON line per process with its cumulative user and
system CPU seconds (all threads, from /proc/<pid>/stat), thread count and
resident memory (VmRSS and VmHWM from /proc/<pid>/status). Times are wall
(CLOCK_REALTIME) and CLOCK_MONOTONIC nanoseconds read at the same moment.
A process that exits, or whose PID is reused, gets one final "exited" line.
With --host every tick also records the host's 1-minute load average and its
cumulative steal time (a VM's CPU time taken by the hypervisor) as "_host".
"""

import argparse
import json
import os
from pathlib import Path
import signal
import sys
import time

CLOCK_TICKS = os.sysconf('SC_CLK_TCK')


def read_proc(pid, proc=Path('/proc')):
    """Return one sample, or None when the process no longer exists."""
    try:
        stat = (proc / str(pid) / 'stat').read_text()
        status = (proc / str(pid) / 'status').read_text()
    except (FileNotFoundError, ProcessLookupError):
        return None
    # comm may contain spaces and parentheses; the fields follow the last ')'.
    fields = stat[stat.rindex(')') + 2:].split()
    if fields[0] in ('Z', 'X'):
        return None
    memory = {}
    for line in status.splitlines():
        key, _, value = line.partition(':')
        if key in ('VmRSS', 'VmHWM'):
            memory[key] = int(value.split()[0])
    utime, stime = int(fields[11]), int(fields[12])
    return {'utime_s': utime / CLOCK_TICKS, 'stime_s': stime / CLOCK_TICKS,
            'cpu_s': (utime + stime) / CLOCK_TICKS, 'threads': int(fields[17]),
            'starttime_ticks': int(fields[19]),
            'rss_kib': memory.get('VmRSS', 0), 'hwm_kib': memory.get('VmHWM', 0)}


def read_host(proc=Path('/proc')):
    """Load average and cumulative steal and busy CPU seconds of the host."""
    fields = (proc / 'stat').read_text().splitlines()[0].split()
    ticks = [int(v) for v in fields[1:9]]  # user nice system idle iowait irq softirq steal
    return {'loadavg1': float((proc / 'loadavg').read_text().split()[0]), 'steal_s': ticks[7] / CLOCK_TICKS,
            'busy_s': (sum(ticks) - ticks[3] - ticks[4]) / CLOCK_TICKS}


def parse_targets(values):
    targets = {}
    for value in values:
        name, sep, pid = value.partition('=')
        if not sep or not name or name.startswith('_') or not pid.isdigit() or int(pid) <= 0 or name in targets:
            raise ValueError(f'target must be a unique NAME=PID: {value!r}')
        targets[name] = int(pid)
    return targets


def run(targets, out, hz, stop_file=None, duration=None, proc=Path('/proc'), stopped=lambda: False, host=False):
    """Sample until every target exited, the stop file exists, duration elapses or stopped() is true."""
    period = 1 / hz
    start = time.monotonic()
    starttime = {}
    alive = dict(targets)
    tick = 0
    with out.open('x') as stream:
        while alive and not stopped():
            wall, mono = time.time_ns(), time.monotonic_ns()
            for name, pid in list(alive.items()):
                sample = read_proc(pid, proc)
                if sample is not None and starttime.setdefault(name, sample['starttime_ticks']) != sample['starttime_ticks']:
                    sample = None  # the PID now belongs to another process
                record = {'name': name, 'pid': pid, 'tick': tick, 'unix_ns': wall, 'mono_ns': mono}
                if sample is None:
                    record['exited'] = True
                    del alive[name]
                else:
                    record.update(sample)
                stream.write(json.dumps(record) + '\n')
            if host:
                stream.write(json.dumps({'name': '_host', 'tick': tick, 'unix_ns': wall, 'mono_ns': mono, **read_host(proc)}) + '\n')
            stream.flush()
            if stop_file is not None and stop_file.exists():
                break
            if duration is not None and time.monotonic() - start >= duration:
                break
            # A late wakeup skips the missed ticks instead of bunching samples.
            tick = max(tick + 1, int((time.monotonic() - start) / period))
            time.sleep(max(0, start + tick * period - time.monotonic()))


def load(path):
    """Read a sample file into {name: [(unix_ns, cpu_s, rss_kib), ...]} in time order."""
    series = {}
    for line in Path(path).read_text().splitlines():
        record = json.loads(line)
        if record.get('exited') or record['name'].startswith('_'):
            continue
        series.setdefault(record['name'], []).append((record['unix_ns'], record['cpu_s'], record['rss_kib']))
    for samples in series.values():
        samples.sort()
    return series


def load_host(path):
    """The host records of a sample file as [(unix_ns, steal_s, loadavg1)] in time order."""
    out = []
    for line in Path(path).read_text().splitlines():
        record = json.loads(line)
        if record['name'] == '_host':
            out.append((record['unix_ns'], record['steal_s'], record['loadavg1']))
    return sorted(out)


def _at(samples, when):
    for (t0, c0, _), (t1, c1, _) in zip(samples, samples[1:]):
        if t0 <= when <= t1:
            return c0 if t1 == t0 else c0 + (c1 - c0) * (when - t0) / (t1 - t0)
    raise ValueError('time outside the sampled interval')


def cpu_between(samples, start_ns, end_ns):
    """CPU seconds used in [start_ns, end_ns], interpolated between samples.

    The interval must lie inside the sampled period; the error is at most
    one clock tick per endpoint plus the interpolation over one period.
    """
    if not samples or end_ns < start_ns:
        raise ValueError('empty samples or reversed interval')
    if start_ns < samples[0][0] or end_ns > samples[-1][0]:
        raise ValueError('time outside the sampled interval')
    return _at(samples, end_ns) - _at(samples, start_ns)


def peak_rss_kib(samples, start_ns, end_ns):
    """Largest sampled VmRSS in the interval, or None without a sample in it."""
    values = [rss for t, _cpu, rss in samples if start_ns <= t <= end_ns]
    return max(values) if values else None


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--out', type=Path, required=True, help='new JSONL file')
    parser.add_argument('--hz', type=float, default=10, help='samples per second (default 10)')
    parser.add_argument('--stop-file', type=Path, help='stop after the tick that sees this file')
    parser.add_argument('--duration', type=float, help='stop after this many seconds')
    parser.add_argument('--host', action='store_true', help='also record the load average and steal time')
    parser.add_argument('--proc', type=Path, default=Path('/proc'), help=argparse.SUPPRESS)
    parser.add_argument('targets', nargs='+', metavar='NAME=PID')
    args = parser.parse_args()
    if not 0 < args.hz <= 1000:
        parser.error('--hz must be in (0, 1000]')
    targets = parse_targets(args.targets)
    flag = {'stop': False}

    def stop(_signum, _frame):
        flag['stop'] = True

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    run(targets, args.out, args.hz, args.stop_file, args.duration, args.proc, lambda: flag['stop'], args.host)


if __name__ == '__main__':
    try:
        main()
    except (OSError, ValueError) as error:
        sys.exit(f'sample: {error}')
