#!/usr/bin/env python3
"""Run a balanced, seeded convergence experiment over several modes, either
single route moves or the update ladder (modes x update rates)."""

import argparse
from datetime import datetime, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import random
import re
import shutil
import signal
import stat
import subprocess
import sys
import tempfile
import time

import affinity

ROOT = Path(__file__).resolve().parents[2]
ALL_MODES = ('builtin', 'builtin-idle', 'cplane', 'cplane-native', 'relay', 'direct',
             'composition-native', 'composition-wasm')
# The default selection, and the modes the update ladder supports.
MODES = ('builtin', 'builtin-idle', 'cplane')
LADDER_MODES = ('builtin', 'builtin-idle', 'cplane', 'cplane-native', 'relay', 'direct')
CLEANUP_GRACE_SECONDS = 15
SCRIPTS = [
    'bench/rq1/suite.py', 'bench/rq1/analysis.py', 'bench/rq1/affinity.py',
    'bench/rq1/topo/run_bgp.sh', 'bench/rq1/topo/setup.sh', 'bench/rq1/topo/teardown.sh',
    'bench/rq1/topo/check.py', 'bench/rq1/topo/sample.py', 'bench/rq1/topo/vinbero-bgp.yml',
    'examples/common/netns.sh',
    'bench/rq1/topo/composition-config.json', 'bench/rq1/topo/composition-policy.json',
    'go.mod', 'go.sum',
]
BINARIES = ['out/bin/vinberod', 'out/bin/vinbero', 'out/bench/rq1probe',
            'out/bench/rq1bgp', 'out/bench/rq1relay', 'out/bench/rq1mupload', 'out/bench/rq1mapwatch',
            'sdk/examples/cplane-custom-behavior/plugin.wasm']
COMPOSITION_WASM = 'out/cplane-route-composition.wasm'
# The WASM run_bgp.sh copies to bin/plugin.wasm for each mode that loads one.
PLUGIN_WASM = {'cplane': 'sdk/examples/cplane-custom-behavior/plugin.wasm',
               'builtin-idle': 'sdk/examples/cplane-custom-behavior/plugin.wasm',
               'composition-wasm': COMPOSITION_WASM}


def binaries(modes):
    return BINARIES + ([COMPOSITION_WASM] if any(m.startswith('composition-') for m in modes) else [])


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write_json(path, value):
    path = Path(path)
    fd, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(fd, 'w') as stream:
            json.dump(value, stream, indent=2, allow_nan=False)
            stream.write('\n')
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def balanced_orders(n):
    """Orders of n cells in which every cell takes every position equally
    often: all permutations up to three cells, a Williams design (also
    balancing which cell precedes which) from four on."""
    if n <= 3:
        return list(itertools.permutations(range(n)))
    first, low, high = [0], 1, n - 1
    for k in range(1, n):
        if k % 2:
            first.append(low)
            low += 1
        else:
            first.append(high)
            high -= 1
    rows = [tuple((x + r) % n for x in first) for r in range(n)]
    if n % 2:
        rows += [row[::-1] for row in rows]
    return rows


def cell_id(mode, level, build=None):
    label = mode if build is None else f'{mode}@{build}'
    return label if level is None else f'{label}-{level}'


def schedule(blocks, warmups, seed, smoke=False, cells=None, design='balanced'):
    """Tasks for warm-up and measurement blocks. A cell is (mode, level) or
    (mode, level, build); level is None for a single route move, rN for N
    updates/s on the ladder and bN for one burst of N updates, and build names
    the daemon build when a suite compares several. Every block runs every
    cell once."""
    cells = [tuple(c) + (None,) * (3 - len(c)) for c in (cells or [(mode, None) for mode in MODES])]
    if not cells or len(set(cells)) != len(cells):
        raise ValueError('cells must be distinct and nonempty')
    if type(blocks) is not int or blocks < 1 or blocks > 300:
        raise ValueError('blocks must be between 1 and 300')
    if not 0 <= warmups <= 30:
        raise ValueError('warmups must be between 0 and 30')
    if not 0 <= seed < 2**64:
        raise ValueError('seed must be an unsigned 64-bit integer')
    if smoke:
        orders = [cells, list(reversed(cells))][:blocks]
    elif design == 'balanced':
        rows = balanced_orders(len(cells))
        if blocks % len(rows):
            raise ValueError(f'blocks must be a multiple of {len(rows)} to balance the order of {len(cells)} cells; '
                             'use --design shuffled otherwise')
        orders = [[cells[i] for i in row] for row in rows] * (blocks // len(rows))
        random.Random(seed).shuffle(orders)
    elif design == 'shuffled':
        rng = random.Random(seed)
        orders = [rng.sample(cells, len(cells)) for _ in range(blocks)]
    else:
        raise ValueError('design must be balanced or shuffled')
    result = []
    for phase, sequences in [('warmup', [cells] * warmups), ('measure', orders)]:
        for block, sequence in enumerate(sequences, 1):
            for mode, level, build in sequence:
                task = {'id': f'{len(result)+1:03d}-{cell_id(mode, level, build)}', 'phase': phase,
                        'block': block, 'mode': mode, 'state': 'pending'}
                if level is not None:
                    task['level'] = level
                if build is not None:
                    task['build'] = build
                result.append(task)
    return result


def trusted_directory(path):
    # Match the trial driver's policy; do not follow even parent symlinks.
    path = Path(os.path.abspath(path))
    for part in [*reversed(path.parents), path]:
        info = part.lstat()
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or
                (info.st_mode & 0o022 and not info.st_mode & stat.S_ISVTX)):
            raise ValueError(f'need root-owned directories without symlinks: {part}')
    return path


def local_filesystem(path):
    """Refuse 9p, a VM's view of a host directory: a read concurrent with an
    append there can lose the appended lines that readiness waits look for."""
    kind = subprocess.run(['stat', '-f', '-c', '%T', '--', str(path)], capture_output=True, text=True, check=True).stdout.strip()
    if kind == 'v9fs':
        raise ValueError(f'{path} is on a 9p filesystem, where concurrent reads lose appended log lines; use a local tmpfs')


def new_work(path):
    if path is None:
        trusted_directory('/tmp')
        local_filesystem('/tmp')
        return Path(tempfile.mkdtemp(prefix='vinbero-rq1-suite.', dir='/tmp'))
    path = Path(os.path.abspath(path))
    trusted_directory(path.parent)
    local_filesystem(path.parent)
    path.mkdir(mode=0o700)  # Existing paths, including symlinks, are refused.
    return path


def host_info():
    governors = {}
    for cpu in sorted(os.sched_getaffinity(0)):
        path = Path(f'/sys/devices/system/cpu/cpu{cpu}/cpufreq/scaling_governor')
        governors[str(cpu)] = path.read_text().strip() if path.exists() else None
    return {'kernel': platform.release(), 'machine': platform.machine(),
            'python': platform.python_version(), 'cpu_affinity': sorted(os.sched_getaffinity(0)),
            'cpu_governors': governors, 'loadavg': list(os.getloadavg()),
            'cpuinfo': Path('/proc/cpuinfo').read_text(),
            'kernel_cmdline': Path('/proc/cmdline').read_text().strip()}


def calibration_errors(result, rate):
    errors = []
    for key in ('lost', 'duplicates', 'unknown', 'negative_delays', 'unsent_schedule_slots'):
        if result[key] != 0:
            errors.append(f'{key}={result[key]}')
    if result['rate'] != rate or result['sent'] < 2 or result['received'] < 2:
        errors.append('missing samples or wrong calibration rate')
    if not rate * 0.95 <= result['achieved_pps'] <= rate * 1.05:
        errors.append('achieved pps is outside 95%..105% of target')
    if not 0 < result['gap_median_us'] <= 1.5e6 / rate:
        errors.append('median arrival gap exceeds 1.5 target intervals')
    if not 0 < result['gap_p99_us'] <= 5e6 / rate:
        errors.append('p99 arrival gap exceeds 5 target intervals')
    return errors


class ChildRunner:
    """Forward cancellation to the owned driver and let its cleanup finish."""

    def __init__(self):
        self.child = None
        self.cancelled = 0

    def interrupt(self, signum, _frame):
        self.cancelled = 128 + signum
        # The wait loop sends TERM once, then allows the driver's cleanup grace.

    def cleanup_group(self, stream, deadline, send_term=True):
        # The driver has exited. Its session may still contain orphaned workers.
        pgid = self.child.pid
        if send_term:
            try:
                os.killpg(pgid, signal.SIGTERM)
            except ProcessLookupError:
                return
            print(f'suite: TERM remaining owned process group {pgid}', file=stream, flush=True)
        while time.monotonic() < deadline:
            try:
                os.killpg(pgid, 0)
            except ProcessLookupError:
                return
            time.sleep(min(0.05, max(0, deadline - time.monotonic())))
        try:
            os.killpg(pgid, signal.SIGKILL)
            print(f'suite: KILL remaining owned process group {pgid}', file=stream, flush=True)
        except ProcessLookupError:
            pass

    def run(self, command, log, env, timeout):
        if self.cancelled:
            return self.cancelled
        with Path(log).open('x') as stream:
            # No cancellation may land between fork and publishing the child.
            prior = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT, signal.SIGTERM})
            def reset_signals():
                for sig in (signal.SIGINT, signal.SIGTERM):
                    signal.signal(sig, signal.SIG_DFL)
                signal.pthread_sigmask(signal.SIG_SETMASK, prior)

            try:
                if self.cancelled:
                    return self.cancelled
                self.child = subprocess.Popen(command, stdout=stream, stderr=subprocess.STDOUT,
                                              env=env, start_new_session=True,
                                              # The child must not inherit the temporary mask.
                                              preexec_fn=reset_signals)
            finally:
                signal.pthread_sigmask(signal.SIG_SETMASK, prior)
            try:
                deadline = time.monotonic() + timeout
                while True:
                    try:
                        code = self.child.wait(timeout=min(0.2, max(0, deadline-time.monotonic())))
                        if code != 0 or self.cancelled:
                            self.cleanup_group(stream, time.monotonic() + CLEANUP_GRACE_SECONDS)
                        return self.cancelled or code
                    except subprocess.TimeoutExpired:
                        if not self.cancelled and time.monotonic() < deadline:
                            continue
                        break
                cleanup_deadline = time.monotonic() + CLEANUP_GRACE_SECONDS
                try:
                    self.child.send_signal(signal.SIGTERM)
                except ProcessLookupError:
                    pass
                try:
                    self.child.wait(timeout=max(0, cleanup_deadline - time.monotonic()))
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(self.child.pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                    self.child.wait()
                else:
                    # The driver may have forwarded TERM before exiting. Do not
                    # interrupt descendant cleanup with a second TERM or new grace.
                    self.cleanup_group(stream, cleanup_deadline, send_term=False)
                return self.cancelled or 124
            finally:
                self.child = None


def recover_topology(run_dir, source, log):
    owned = run_dir / 'topology-owned'
    if not owned.exists() or not owned.read_text().strip():
        return
    metadata = json.loads((run_dir / 'run.json').read_text())
    env = dict(os.environ, TOPO_NS_PREFIX=metadata['namespace_prefix'],
               TOPOLOGY_OWNED_FILE=str(owned), NETNS_HELPER=str(source / 'examples/common/netns.sh'))
    with log.open('a') as stream:
        subprocess.run(['bash', str(source / 'bench/rq1/topo/teardown.sh')],
                       env=env, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=15)
    owned.unlink()


def parse_modes(text, ladder):
    modes = tuple(text.split(','))
    allowed = LADDER_MODES if ladder else ALL_MODES
    if not modes or len(set(modes)) != len(modes) or not set(modes) <= set(allowed):
        raise ValueError('modes must be distinct names from: ' + ', '.join(allowed))
    return modes


def ladder_config(args):
    """The update ladder's fixed parameters, or None for single route moves."""
    if args.load_rates is None and args.load_burst is None:
        return None
    rates = [] if args.load_rates is None else [int(r) for r in args.load_rates.split(',')]
    if len(set(rates)) != len(rates) or any(not 0 <= r <= 100000 for r in rates):
        raise ValueError('load rates must be distinct integers in 0..100000')
    if args.load_burst is not None and not 1 <= args.load_burst <= 1000000:
        raise ValueError('load burst must be 1..1000000')
    if not 1 <= args.load_prefixes <= 4095 or not 1 <= args.burst_prefixes <= 4096:
        raise ValueError('load prefixes must be 1..4095 and burst prefixes 1..4096')
    if not 1 <= args.load_seconds <= 300 or not 1 <= args.burst_seconds <= 300:
        raise ValueError('load and burst seconds must be 1..300')
    interval = re.fullmatch(r'([1-9][0-9]*)(us|ms)', args.mapwatch_interval)
    if not interval or int(interval[1]) * (1 if interval[2] == 'us' else 1000) > 10000:
        raise ValueError('mapwatch interval must be a whole number of us or ms, at most 10ms')
    if not re.fullmatch(r'[0-9]+(ns|us|ms|s)', args.relay_batch_window) or not 1 <= args.relay_batch <= 65536:
        raise ValueError('relay batch must be 1..65536 and its window a Go duration such as 1ms')
    levels = [f'r{r}' for r in sorted(rates)] + ([f'b{args.load_burst}'] if args.load_burst else [])
    return {'levels': levels, 'prefixes': args.load_prefixes, 'seconds': args.load_seconds,
            'burst_prefixes': args.burst_prefixes, 'burst_seconds': args.burst_seconds,
            'relay_batch': args.relay_batch, 'relay_batch_window': args.relay_batch_window,
            'mapwatch_interval': args.mapwatch_interval, 'log_updates': not args.no_log_updates}


LADDER_ENV = ('LOAD_RATE', 'LOAD_BURST', 'LOAD_PREFIXES', 'LOAD_SECONDS', 'LOAD_LOG_UPDATES', 'RELAY_BATCH',
              'RELAY_BATCH_WINDOW', 'MAPWATCH_INTERVAL', 'CRITERIA_REF')


def ladder_env(ladder, task):
    """The run_bgp.sh environment of one ladder task."""
    if not ladder:
        return {}
    level = task['level']
    burst = level.startswith('b')
    env = {'LOAD_PREFIXES': str(ladder['burst_prefixes'] if burst else ladder['prefixes']),
           'LOAD_SECONDS': str(ladder['burst_seconds'] if burst else ladder['seconds']),
           'LOAD_LOG_UPDATES': '1' if ladder['log_updates'] else '0',
           'RELAY_BATCH': str(ladder['relay_batch']), 'RELAY_BATCH_WINDOW': ladder['relay_batch_window'],
           'MAPWATCH_INTERVAL': ladder['mapwatch_interval']}
    env['LOAD_BURST' if burst else 'LOAD_RATE'] = level[1:]
    return env


BUILD_NAME = re.compile(r'[a-z][a-z0-9_]{0,15}')


def parse_builds(args, modes, ladder):
    """Daemon builds to compare within each block, or None. The checkout's
    out/bin/vinberod is the build named --build-name; every --build adds
    NAME=PATH. The modes in --build-modes (default all) run on every build,
    the others only on the checkout's build."""
    if not args.build:
        if args.build_modes is not None or args.build_name is not None:
            raise ValueError('--build-modes and --build-name need --build')
        return None
    if not ladder:
        raise ValueError('daemon builds can be compared on the update ladder only')
    base = 'current' if args.build_name is None else args.build_name
    if not BUILD_NAME.fullmatch(base):
        raise ValueError('a build name is a lowercase letter followed by up to 15 of [a-z0-9_]')
    extra = {}
    for spec in args.build:
        name, sep, path = spec.partition('=')
        if not sep or not BUILD_NAME.fullmatch(name) or name == base or name in extra:
            raise ValueError(f'--build must be a new NAME=PATH with a valid name: {spec!r}')
        path = Path(path)
        if not path.is_absolute() or not path.is_file() or not os.access(path, os.X_OK):
            raise ValueError(f'--build {name}: {path} is not an absolute path to an executable')
        extra[name] = str(path)
    build_modes = tuple(args.build_modes.split(',')) if args.build_modes is not None else tuple(modes)
    if len(set(build_modes)) != len(build_modes) or not set(build_modes) <= set(modes):
        raise ValueError('--build-modes must name distinct selected modes')
    return {'base': base, 'extra': extra, 'modes': list(build_modes)}


def builds_of(builds, mode):
    """The builds a mode runs on, or [None] when the suite compares none."""
    if not builds:
        return [None]
    return [builds['base']] + (list(builds['extra']) if mode in builds['modes'] else [])


def build_bytes(builds):
    """Disk the added builds need beyond estimate_bytes: one snapshot each,
    which the trials scheduled on them hard-link."""
    if not builds:
        return 0
    return sum(Path(path).stat().st_size for path in builds['extra'].values())


def build_env(builds, task, source):
    """VINBEROD for a task on an added build; the checkout's build needs none."""
    build = task.get('build')
    if not builds or build is None or build == builds['base']:
        return {}
    return {'VINBEROD': str(source / 'builds' / build / 'vinberod')}


def load_thresholds(path):
    """Read and check a ladder pass-rule file (see ladder-thresholds.example.json)."""
    import analysis
    thresholds = json.loads(Path(path).read_text())
    analysis.validate_thresholds(thresholds)
    return thresholds


def raw_bytes(rate, ladder, task):
    """An upper bound on the raw records of one trial. A probe costs about
    60 bytes across the sender's and receivers' records, an update about
    700 across the generator's log and mapwatch's, an advertised prefix
    about 2 KB across the initial advertisement and the state listings, and
    a second of the trial about 7 KB of samples; the bound allows for each
    to grow by a third or more. A burst sends no probes and offers its
    updates once."""
    if not ladder:
        return rate * 3 * 100
    level = task.get('level', 'r0')
    burst = level.startswith('b')
    seconds = ladder['burst_seconds'] if burst else ladder['seconds']
    probes = 0 if burst else rate * (seconds + 2)
    updates = int(level[1:]) * (1 if burst else seconds)
    prefixes = ladder['burst_prefixes'] if burst else ladder['prefixes']
    return probes * 100 + updates * 1000 + prefixes * 3000 + (seconds + 2) * 10000


def estimate_bytes(rate, ladder, tasks, modes):
    # The session keeps one snapshot of every executable, which each trial
    # hard-links (LINK_EXECUTABLES), and every trial its raw records; the
    # calibration counts as one more trial of the largest kind.
    copies = sum((ROOT / name).stat().st_size for name in binaries(modes))
    raws = [raw_bytes(rate, ladder, task) for task in tasks] or [0]
    return int((copies + sum(raws) + max(raws)) * 1.2)


def prepare(args):
    ladder = ladder_config(args)
    modes = parse_modes(args.modes, ladder is not None)
    config = affinity.suggest(shared=True) if args.smoke else json.loads(args.affinity.read_text())
    topology = affinity.validate(config)
    if config['allow_shared_cores'] and not args.smoke:
        raise ValueError('shared cores are supported only with --smoke')
    if ladder and 'observer' not in config['cpus']:
        raise ValueError('the update ladder needs observer CPUs in the affinity configuration')
    builds = parse_builds(args, modes, ladder)
    cells = [(m, level, b) for m in modes for level in (ladder['levels'] if ladder else [None]) for b in builds_of(builds, m)]
    tasks = schedule(2 if args.smoke else args.blocks, 0 if args.smoke else args.warmups,
                     args.seed, args.smoke, cells, args.design)
    rate = 10000 if args.smoke else (args.rate or (10000 if ladder else 100000))
    if not 2 <= rate <= 1000000:
        raise ValueError('rate must be between 2 and 1000000 for one-second calibration')
    thresholds = None
    if args.thresholds is not None:
        thresholds = load_thresholds(args.thresholds)
        if not ladder:
            raise ValueError('--thresholds applies to the update ladder')
        if args.load_burst and 'burst' not in thresholds:
            raise ValueError('a burst cell needs a burst section in the thresholds')
    elif ladder and not args.smoke:
        raise ValueError('a performance ladder needs --thresholds')
    timeout = 180 if not ladder else 240 + max(ladder['seconds'], ladder['burst_seconds'])
    manifest = {'version': 1, 'kind': 'smoke' if args.smoke else 'performance',
                'state': 'planned', 'seed': args.seed, 'rate': rate, 'modes': list(modes),
                'design': 'smoke' if args.smoke else args.design, 'ladder': ladder,
                'thresholds': thresholds, 'criteria_ref': args.criteria_ref, 'builds': builds,
                'affinity': config, 'topology': topology, 'tasks': tasks,
                'trial_timeout_s': timeout, 'created_at': now()}
    if args.plan:
        print(json.dumps(manifest, indent=2))
        return
    if os.geteuid() != 0:
        raise ValueError('run the suite with sudo after make bench-rq1-build')
    os.umask(0o077)
    for name in SCRIPTS + binaries(modes):
        if not (ROOT / name).is_file():
            raise ValueError(f'missing {name}; run make bench-rq1-build')
    for command in ('bash', 'ip', 'ethtool', 'timeout', 'flock', 'ping6', 'git', 'cp', 'taskset'):
        if not shutil.which(command):
            raise ValueError(f'missing executable: {command}')
    required = estimate_bytes(rate, ladder, tasks, modes) + build_bytes(builds)
    parent = Path(args.work).absolute().parent if args.work else Path('/tmp')
    if shutil.disk_usage(parent).free < required:
        raise ValueError(f'need approximately {required / 2**30:.1f} GiB free for snapshots and raw records')
    work = new_work(args.work)
    manifest['estimated_bytes'] = required
    manifest['state'] = 'preparing'
    write_json(work / 'suite.json', manifest)
    try:
        manifest['host'] = host_info()
        commit = subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip()
        status = subprocess.check_output(['git', '--no-optional-locks', 'status', '--porcelain'],
                                         cwd=ROOT, text=True).strip()
        manifest['source'] = {'commit': commit, 'dirty': bool(status), 'status': status}
        (work / 'source.diff').write_bytes(subprocess.check_output(['git', 'diff', 'HEAD'], cwd=ROOT))
        source = work / 'source'
        hashes = {}
        for name in SCRIPTS + binaries(modes):
            target = source / name
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / name, target)
            hashes[name] = digest(target)
        for build, origin in (builds or {}).get('extra', {}).items():
            target = source / 'builds' / build / 'vinberod'
            target.parent.mkdir(parents=True)
            shutil.copy2(origin, target)
            hashes[f'builds/{build}/vinberod'] = digest(target)
        manifest['sha256'] = hashes
        write_json(work / 'source.json', manifest['source'])
        write_json(work / 'affinity.json', config)
        (work / 'runs').mkdir()
        manifest['state'] = 'prepared'
        write_json(work / 'suite.json', manifest)
    except BaseException as error:
        manifest.update(state='failed', error=str(error), finished_at=now())
        write_json(work / 'suite.json', manifest)
        raise
    print(f'suite artifacts: {work}', flush=True)
    # Run the exact Python source included in the artifact hashes as well.
    os.execv(sys.executable, [sys.executable, str(source / 'bench/rq1/suite.py'), '--execute', str(work)])


def execute(work):
    work = trusted_directory(work)
    if os.geteuid() != 0 or work.stat().st_mode & 0o077:
        raise ValueError('execute requires a private root-owned suite directory')
    manifest = json.loads((work / 'suite.json').read_text())
    if manifest['version'] != 1 or manifest['state'] != 'prepared':
        raise ValueError('only a newly prepared suite can execute')
    source = work / 'source'
    runner = ChildRunner()
    old_handlers = {}
    for sig in (signal.SIGINT, signal.SIGTERM):
        old_handlers[sig] = signal.signal(sig, runner.interrupt)
    env = dict(os.environ)
    # A caller's single-run overrides must not redirect any suite child.
    for key in ('OUT', 'WORK', 'MODE', 'RATE', 'TOPO_NS_PREFIX', 'TOPOLOGY_OWNED_FILE',
                'VINBEROD', 'VBCTL', 'WASM', 'AFFINITY_FILE', 'SOURCE_METADATA', 'GOMAXPROCS',
                'LINK_EXECUTABLES') + LADDER_ENV:
        env.pop(key, None)
    manifest.update(state='calibrating', started_at=now())
    write_json(work / 'suite.json', manifest)
    active = None
    active_task = None
    exit_code = 0
    try:
        for name, expected in manifest['sha256'].items():
            if digest(source / name) != expected:
                raise ValueError(f'snapshot changed before execution: {name}')
        if json.loads((work / 'affinity.json').read_text()) != manifest['affinity']:
            raise ValueError('affinity changed after preparation')
        affinity.validate(manifest['affinity'])
        cpus = sorted(set(manifest['affinity']['cpus']['sender'] + manifest['affinity']['cpus']['receiver_a']))
        calibration_env = dict(env, GOMAXPROCS=str(len(cpus)))
        command = ['taskset', '-c', ','.join(map(str, cpus)), str(source / 'out/bench/rq1probe'),
                   'calibrate', '-rate', str(manifest['rate'])]
        code = runner.run(command, work / 'calibration.log', calibration_env, 15)
        if code:
            raise ValueError(f'calibration process failed with exit {code}; see calibration.log')
        calibration = json.loads((work / 'calibration.log').read_text())
        errors = calibration_errors(calibration, manifest['rate'])
        manifest['calibration'] = {'result': calibration, 'quality_errors': errors,
                                   'enforced': manifest['kind'] == 'performance', 'cpus': cpus}
        write_json(work / 'suite.json', manifest)
        if errors and manifest['kind'] == 'performance':
            raise ValueError('calibration failed: ' + '; '.join(errors))
        for task in manifest['tasks']:
            if runner.cancelled:
                raise InterruptedError('suite cancelled before next trial')
            active = work / 'runs' / task['id']
            active_task = task
            task.update(state='running', started_at=now(), loadavg=list(os.getloadavg()))
            manifest['state'] = 'running'
            write_json(work / 'suite.json', manifest)
            child_env = dict(env, MODE=task['mode'], RATE=str(manifest['rate']), WORK=str(active),
                             AFFINITY_FILE=str(work / 'affinity.json'), SOURCE_METADATA=str(work / 'source.json'),
                             LINK_EXECUTABLES=str(source),
                             CRITERIA_REF=manifest.get('criteria_ref') or '', **ladder_env(manifest.get('ladder'), task),
                             **build_env(manifest.get('builds'), task, source))
            print(f"{task['id']} {task['phase']} block={task['block']}", flush=True)
            log = work / f"{task['id']}.log"
            code = runner.run(['bash', str(source / 'bench/rq1/topo/run_bgp.sh'), '1'],
                              log, child_env, manifest['trial_timeout_s'])
            task.update(exit_code=code, finished_at=now())
            if code:
                task['state'] = 'failed'
                write_json(work / 'suite.json', manifest)
                raise ValueError(f"{task['id']} failed with exit {code}; stopping without excluding it")
            status = json.loads((active / 'status.json').read_text())
            if status != {'exit_code': 0, 'completed_trials': 1, 'requested_trials': 1}:
                raise ValueError(f"{task['id']} did not complete exactly one trial")
            task['state'] = 'complete'
            write_json(work / 'suite.json', manifest)
            active = None
            active_task = None
        if runner.cancelled:
            raise InterruptedError('suite cancelled after last trial')
        manifest['state'] = 'complete'
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        exit_code = runner.cancelled or 1
        manifest.update(state='interrupted' if runner.cancelled else 'failed', error=str(error))
        if active_task is not None:
            active_task.update(state='failed', error=str(error), finished_at=now())
        print(f'suite: {error}', file=sys.stderr)
    finally:
        if active is not None:
            try:
                recover_topology(active, source, work / 'recovery.log')
            except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
                manifest['cleanup_error'] = str(error)
                manifest['state'] = 'failed'
                exit_code = 1
        manifest.update(finished_at=now(), exit_code=exit_code)
        write_json(work / 'suite.json', manifest)
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
    # Aggregation is run after traffic and cleanup, never alongside a trial.
    import analysis
    try:
        _rows, summary = analysis.summarize(work)
        if manifest['state'] == 'complete' and not summary['complete']:
            raise ValueError('completed trial artifacts failed validation; see trials.csv')
    except (OSError, ValueError, KeyError) as error:
        manifest.update(state='failed', analysis_error=str(error), exit_code=1)
        write_json(work / 'suite.json', manifest)
        print(f'analysis: {error}', file=sys.stderr)
        exit_code = 1
    print(f'suite artifacts: {work}', flush=True)
    return exit_code


def build_parser():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--affinity', type=Path, help='CPU assignment from affinity.py suggest, reviewed for this host')
    parser.add_argument('--work', type=Path, help='new private output directory; defaults to a fresh /tmp directory')
    parser.add_argument('--seed', type=int, default=20260915)
    parser.add_argument('--blocks', type=int, default=30, help='trials per cell; balanced designs need a multiple of the design size')
    parser.add_argument('--warmups', type=int, default=3, help='warm-up blocks before measuring')
    parser.add_argument('--rate', type=int, help='probe packets per second (default 100000; 10000 on the ladder)')
    parser.add_argument('--modes', default=','.join(MODES), help='comma-separated modes; default ' + ','.join(MODES))
    parser.add_argument('--design', choices=('balanced', 'shuffled'), default='balanced',
                        help='balanced: every cell in every position equally often (blocks must be a multiple of '
                             'the design); shuffled: an independent seeded order per block')
    ladder = parser.add_argument_group('update ladder')
    ladder.add_argument('--load-rates', help='comma-separated update rates per second, e.g. 0,100,1000; 0 moves only the sentinel')
    ladder.add_argument('--load-burst', type=int, help='add one burst cell of this many updates per mode')
    ladder.add_argument('--load-prefixes', type=int, default=512)
    ladder.add_argument('--load-seconds', type=int, default=20)
    ladder.add_argument('--burst-prefixes', type=int, default=4096, help='prefixes of the burst cell; each gets one update when equal to the burst')
    ladder.add_argument('--burst-seconds', type=int, default=5, help='load window of the burst cell')
    ladder.add_argument('--relay-batch', type=int, default=1, help='relay and direct: route events per write')
    ladder.add_argument('--relay-batch-window', default='0s', help='relay and direct: collect a batch this long (Go duration)')
    ladder.add_argument('--mapwatch-interval', default='1ms', help='rq1mapwatch sweep interval (Go duration, at most 10ms)')
    ladder.add_argument('--no-log-updates', action='store_true', help='do not log every load update (counts remain)')
    ladder.add_argument('--thresholds', type=Path, help='pass-rule JSON; required for a performance ladder')
    parser.add_argument('--criteria-ref', default='', help='free-form reference to the criteria version, recorded in every run.json')
    builds = parser.add_argument_group('daemon builds (update ladder)')
    builds.add_argument('--build', action='append', metavar='NAME=PATH',
                        help='also run on this vinberod build, interleaved in every block (repeatable)')
    builds.add_argument('--build-name', help='name of the checkout\'s out/bin/vinberod (default current)')
    builds.add_argument('--build-modes', help='comma-separated modes that run on every build (default all selected modes)')
    parser.add_argument('--plan', action='store_true', help='print the schedule without changing the network or filesystem')
    parser.add_argument('--smoke', action='store_true', help='two blocks at 10k pps, shared CPUs, no warm-up or speed gate')
    parser.add_argument('--execute', type=Path, help=argparse.SUPPRESS)
    return parser


def main():
    parser = build_parser()
    args = parser.parse_args()
    if args.execute:
        return execute(args.execute)
    if not args.smoke and args.affinity is None:
        parser.error('--affinity is required for performance measurements')
    if args.smoke and args.affinity is not None:
        parser.error('--smoke supplies its own shared CPU assignment; omit --affinity')
    prepare(args)
    return 0


if __name__ == '__main__':
    try:
        sys.exit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        sys.exit(f'suite: {error}')
