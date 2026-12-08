#!/usr/bin/env python3
"""Validate raw convergence captures and summarize one complete or failed suite."""

import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import random
import re
import statistics
import sys

import affinity
from suite import ALL_MODES, BINARIES, BUILD_NAME, MODES, PLUGIN_WASM, builds_of
from topo import check

COMPOSITION_SIDS = ('fd00:a:0:1ac:1000:124:0:100', 'fd00:b:0:1ac:1000:124:0:100')


def suite_modes(manifest):
    """The modes a suite measured; manifests that predate the choice used MODES."""
    return tuple(manifest.get('modes') or MODES)


def read_json(path):
    return json.loads(Path(path).read_text())


def csv_rows(path, header):
    with Path(path).open(newline='') as stream:
        reader = csv.reader(stream)
        if next(reader, None) != header:
            raise ValueError(f'{path}: invalid CSV header')
        for line, row in enumerate(reader, 2):
            if len(row) != len(header):
                raise ValueError(f'{path}:{line}: invalid column count')
            yield row


def unsigned(value):
    if not re.fullmatch(r'[0-9]+', value):
        raise ValueError(f'invalid unsigned integer: {value!r}')
    return int(value)


def quantile(values, fraction):
    ordered = sorted(values)
    if not ordered:
        raise ValueError('quantile needs observations')
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def capture_metrics(directory):
    matches = re.findall(r'^change_ns=([0-9]+)$', (directory / 'churn.log').read_text(), re.MULTILINE)
    if len(matches) != 1 or int(matches[0]) <= 0:
        raise ValueError(f'{directory}: missing or ambiguous change timestamp')
    change = int(matches[0])
    sent = {}
    for seq, tag, at in csv_rows(directory / 'sent.csv', ['seq', 'tag', 'sent_unix_ns']):
        seq, tag, at = unsigned(seq), unsigned(tag), unsigned(at)
        if seq in sent or at <= 0:
            raise ValueError(f'{directory}: invalid or duplicate sender record')
        sent[seq] = (at, tag)
    if len(sent) < 2:
        raise ValueError(f'{directory}: too few send records')
    post = {seq for seq, (at, _tag) in sent.items() if at >= change}
    if not post or len(post) == len(sent):
        raise ValueError(f'{directory}: probes are required before and after the change')
    arrivals, all_arrivals, old, late_old = {}, {}, {}, []
    first_new = None
    initial_old = False
    negatives = duplicates = 0
    for filename, endpoint in (('pea.csv', 'pe-a'), ('peb.csv', 'pe-b')):
        for seq, tag, name, at in csv_rows(directory / filename, ['seq', 'tag', 'endpoint', 'recv_unix_ns']):
            seq, tag, at = unsigned(seq), unsigned(tag), unsigned(at)
            if at <= 0 or name != endpoint or seq not in sent or sent[seq][1] != tag:
                raise ValueError(f'{directory}: unknown probe, tag, timestamp or endpoint')
            negatives += at < sent[seq][0]
            duplicates += seq in all_arrivals
            all_arrivals[seq] = min(at, all_arrivals.get(seq, at))
            if at < change:
                if name == 'pe-b':
                    raise ValueError(f'{directory}: new path was active before the change')
                initial_old = True
                continue
            arrivals[seq] = min(at, arrivals.get(seq, at))
            if name == 'pe-b':
                first_new = at if first_new is None else min(at, first_new)
            elif seq in post:
                old[seq] = min(at, old.get(seq, at))
                late_old.append((seq, at))
    if not initial_old or first_new is None or len(arrivals) < 2:
        raise ValueError(f'{directory}: incomplete forwarding transition')
    stamps = sorted(arrivals.values())
    gaps = [b-a for a, b in zip(stamps, stamps[1:])]
    # Match Analyze's integer nanosecond median before converting to µs.
    sample_gap = int(statistics.median(gaps)) / 1000
    if sample_gap <= 0:
        raise ValueError(f'{directory}: no positive observation interval')
    prior = [at for at in all_arrivals.values() if at < first_new]
    times = [at for at, _ in sent.values()]
    if max(times) <= min(times):
        raise ValueError(f'{directory}: no positive sender duration')
    schedule = read_json(directory / 'sender-schedule.json')
    rate, start, duration = schedule['rate'], schedule['start_unix_ns'], schedule['duration_ns']
    if any(type(n) is not int or n <= 0 for n in (rate, start, duration)) or rate > 1000000000:
        raise ValueError(f'{directory}: invalid sender schedule')
    step = 1000000000 // rate
    if any(at < start or at >= start + duration for at in times):
        raise ValueError(f'{directory}: sender record outside its schedule')
    lags = [at - (start + seq * step) for seq, (at, _tag) in sent.items()]
    result = {
        'latency_us': (first_new-change) / 1000,
        'lost': len(post - arrivals.keys()),
        'misdelivered': sum(at < first_new for at in old.values()),
        'old_after_first_new': len({seq for seq, at in late_old if at >= first_new}),
        'sent_total': len(sent), 'sent_after_change': len(post),
        'requested_rate': rate,
        'sample_gap_us': sample_gap, 'gap_p99_us': quantile(gaps, .99) / 1000,
        'gap_max_us': max(gaps) / 1000,
        'gap_before_first_new_us': (first_new-max(prior)) / 1000 if prior else None,
        'achieved_pps': (len(sent)-1)*1e9 / (max(times)-min(times)),
        'send_lag_median_us': statistics.median(lags)/1000,
        'send_lag_p99_us': quantile(lags, .99)/1000,
        'send_lag_max_us': max(lags)/1000,
        'sender_start_lateness_us': (start-int(schedule['requested_start_unix_ns']))/1000,
        'unsent_schedule_slots': max(0, (duration+step-1)//step-len(sent)),
        'negative_receive_delays': negatives, 'duplicate_arrivals': duplicates,
    }
    result['loss_percent'] = 100 * result['lost'] / len(post)
    flags = []
    if negatives or min(lags) < 0:
        flags.append('clock_or_schedule_reversal')
    if result['sample_gap_us'] > 1.5e6/rate or result['gap_p99_us'] > 5e6/rate:
        flags.append('coarse_arrival_intervals')
    if result['gap_before_first_new_us'] is None or result['gap_before_first_new_us'] > 5e6/rate:
        flags.append('coarse_transition_observation')
    if not rate*.95 <= result['achieved_pps'] <= rate*1.05:
        flags.append('offered_rate_mismatch')
    if result['unsent_schedule_slots']:
        flags.append('unsent_schedule_slots')
    result['quality_flags'] = ';'.join(flags)
    return result


def forwarding_state(state):
    """Remove allocation/ownership IDs, retaining every reported forwarding field."""
    groups = [{k: v for k, v in group.items() if k not in ('groupId', 'owner')}
              for group in state['groups'].get('groups', [])]
    return {'headend': state['headend'], 'groups': sorted(groups, key=lambda value: json.dumps(value, sort_keys=True))}


def check_executables(directory, task, manifest, meta):
    """Every executable the trial snapshot must match the suite's hashes, both
    as recorded in run.json and as stored in the trial's own bin/."""
    observed = {Path(name).name: sha for name, sha in meta['artifacts'].items() if Path(name).parent.name == 'bin'}
    sources = {Path(name).name: name for name in BINARIES if name in manifest['sha256'] and not name.endswith('.wasm')}
    if task['mode'] in PLUGIN_WASM:
        sources['plugin.wasm'] = PLUGIN_WASM[task['mode']]
    builds = manifest.get('builds')
    if builds and task.get('build') not in builds_of(builds, task['mode']):
        raise ValueError(f"{task['id']}: unknown build {task.get('build')!r}")
    if builds and task['build'] != builds['base']:
        sources['vinberod'] = f"builds/{task['build']}/vinberod"
    for name, source in sources.items():
        if observed.get(name) != manifest['sha256'][source]:
            raise ValueError(f"{task['id']}: executable changed: {name}")
        # Use this archive's copy, not the original absolute path in run.json.
        with (directory / 'bin' / name).open('rb') as stream:
            actual = hashlib.file_digest(stream, 'sha256').hexdigest()
        if actual != manifest['sha256'][source]:
            raise ValueError(f"{task['id']}: stored executable changed: {name}")


def check_affinity(trial, task, config, records):
    """records maps each affinity record name to the role it was launched with."""
    for name, role in records.items():
        record = read_json(trial / f'{name}-affinity.json')
        gomax = config['gomaxprocs'] if role == 'daemon' else len(config['cpus'][role])
        if (record['role'] != role or record['cpus'] != sorted(config['cpus'][role]) or
                record['gomaxprocs'] != gomax or record['pid'] <= 0):
            raise ValueError(f"{task['id']}: incorrect effective CPU assignment for {name}")


def validate_run(work, task, manifest):
    if not re.fullmatch(r'[0-9]{3,6}-(' + '|'.join(map(re.escape, ALL_MODES)) + ')', task['id']):
        raise ValueError('invalid trial artifact ID')
    directory = work / 'runs' / task['id']
    status = read_json(directory / 'status.json')
    if status != {'exit_code': 0, 'completed_trials': 1, 'requested_trials': 1} or task.get('exit_code') != 0:
        raise ValueError(f"{task['id']}: trial status contradicts completion")
    meta = read_json(directory / 'run.json')
    if meta['mode'] != task['mode'] or meta['rate'] != manifest['rate'] or meta['trials'] != 1:
        raise ValueError(f"{task['id']}: measurement conditions changed")
    if meta['source_commit'] != manifest['source']['commit'] or meta['source_dirty'] != manifest['source']['dirty']:
        raise ValueError(f"{task['id']}: source provenance changed")
    check_executables(directory, task, manifest, meta)
    config = read_json(directory / 'affinity.json')['config']
    if config != manifest['affinity']:
        raise ValueError(f"{task['id']}: CPU assignment changed")
    trial = directory / 'trial-1'
    records = {role: role for role in affinity.ROLES}
    if task['mode'] in ('relay', 'direct'):
        records['relay'] = 'daemon'
    check_affinity(trial, task, config, records)
    initial, final = read_json(trial / 'initial.json'), read_json(trial / 'final.json')
    first, second = COMPOSITION_SIDS if task['mode'].startswith('composition-') else (check.SID_A, check.SID_B)
    check.verify(initial, task['mode'], first)
    check.verify(final, task['mode'], second, initial)
    metrics = capture_metrics(trial)
    if metrics['requested_rate'] != manifest['rate']:
        raise ValueError(f"{task['id']}: sender rate changed")
    rows = list(csv_rows(directory / 'results.csv', ['trial', 'mode', 'latency_us', 'lost', 'misdelivered', 'sample_gap_us']))
    if len(rows) != 1 or rows[0][:2] != ['1', task['mode']]:
        raise ValueError(f"{task['id']}: expected exactly one result row")
    for key, value in zip(('latency_us', 'lost', 'misdelivered', 'sample_gap_us'), rows[0][2:]):
        reported = float(value)
        if not math.isfinite(reported) or abs(reported - metrics[key]) > 0.0011:
            raise ValueError(f"{task['id']}: {key} disagrees with raw captures")
    return metrics, {stage: forwarding_state(state) for stage, state in (('initial', initial), ('final', final))}


def summarize_rows(rows, manifest, repetitions=2000):
    modes = suite_modes(manifest)
    reference, others = modes[0], modes[1:]
    measured = [r for r in rows if r['phase'] == 'measure']
    summary = {'kind': manifest['kind'], 'state': manifest['state'], 'modes': {},
               'comparisons': {}, 'confidence_method': '95% percentile bootstrap of complete blocks',
               'bootstrap_repetitions': repetitions, 'bootstrap_seed': manifest['seed'],
               'warmup_completed': sum(r['phase'] == 'warmup' and r['state'] == 'complete' for r in rows)}
    for mode in modes:
        expected = [r for r in measured if r['mode'] == mode]
        complete = [r for r in expected if r['state'] == 'complete']
        item = {'planned': len(expected), 'completed': len(complete),
                'failed': sum(r['state'] == 'failed' for r in expected),
                'not_completed': sum(r['state'] not in ('complete', 'failed') for r in expected)}
        if complete:
            values = [r['latency_us'] for r in complete]
            item.update(latency_median_us=statistics.median(values), latency_min_us=min(values), latency_max_us=max(values),
                        lost=sum(r['lost'] for r in complete), sent_after_change=sum(r['sent_after_change'] for r in complete),
                        misdelivered_median=statistics.median(r['misdelivered'] for r in complete),
                        old_after_first_new=sum(r['old_after_first_new'] for r in complete),
                        sample_gap_median_us=statistics.median(r['sample_gap_us'] for r in complete),
                        quality_flagged=sum(bool(r['quality_flags']) for r in complete))
        summary['modes'][mode] = item
    blocks = {}
    for row in measured:
        group = blocks.setdefault(row['block'], {})
        if row['mode'] in group:
            raise ValueError('a block contains duplicate modes')
        group[row['mode']] = row
    complete = (manifest['state'] == 'complete' and all(r['state'] == 'complete' for r in rows) and
                bool(blocks) and all(set(group) == set(modes) for group in blocks.values()))
    summary['complete'] = complete
    summary['performance_usable'] = (complete and manifest['kind'] == 'performance' and
                                       manifest.get('calibration', {}).get('enforced') is True and
                                       not manifest['calibration']['quality_errors'] and
                                       not any(r.get('quality_flags') for r in measured))
    # Failed and smoke runs retain descriptive values, but never receive an
    # apparently complete A/B estimate or confidence interval.
    if not summary['performance_usable']:
        return summary
    groups = list(blocks.values())
    rng = random.Random(manifest['seed'])
    samples = {mode: [] for mode in modes}
    differences = {mode: [] for mode in others}
    for _ in range(repetitions):
        drawn = [rng.choice(groups) for _ in groups]
        for mode in modes:
            samples[mode].append(statistics.median(g[mode]['latency_us'] for g in drawn))
        for mode in others:
            differences[mode].append(statistics.median(g[mode]['latency_us']-g[reference]['latency_us'] for g in drawn))
    for mode in modes:
        summary['modes'][mode]['median_ci95_us'] = [quantile(samples[mode], .025), quantile(samples[mode], .975)]
    for mode in others:
        summary['comparisons'][f'{mode}-minus-{reference}'] = {
            'paired_blocks': len(groups),
            'paired_median_difference_us': statistics.median(g[mode]['latency_us']-g[reference]['latency_us'] for g in groups),
            'ci95_us': [quantile(differences[mode], .025), quantile(differences[mode], .975)],
        }
    return summary


def summarize(work):
    work = Path(work)
    manifest = read_json(work / 'suite.json')
    if manifest['version'] != 1:
        raise ValueError('unsupported suite schema')
    if manifest.get('ladder'):
        return summarize_ladder(work, manifest)
    rows, fingerprints = [], {}
    seen = set()
    modes = suite_modes(manifest)
    for order, task in enumerate(manifest['tasks'], 1):
        if task['id'] in seen or task['mode'] not in modes or task['phase'] not in ('warmup', 'measure'):
            raise ValueError('invalid or duplicate scheduled trial')
        seen.add(task['id'])
        row = {'order': order, 'id': task['id'], 'phase': task['phase'], 'block': task['block'],
               'mode': task['mode'], 'state': task['state'], 'exit_code': task.get('exit_code', ''),
               'error': task.get('error', '')}
        if task['state'] == 'complete':
            try:
                metrics, state = validate_run(work, task, manifest)
                row.update(metrics)
                if task['phase'] == 'measure':
                    fingerprints.setdefault(task['block'], {})[task['mode']] = state
            except (OSError, ValueError, KeyError) as error:
                row.update(state='failed', error=f'artifact validation: {error}')
        rows.append(row)
    for block, states in fingerprints.items():
        if 'builtin' in states and 'builtin-idle' in states and states['builtin'] != states['builtin-idle']:
            for row in rows:
                if row['phase'] == 'measure' and row['block'] == block and row['mode'] in ('builtin', 'builtin-idle'):
                    row.update(state='failed', error='builtin and idle plugin used different forwarding state')
    fields = list(dict.fromkeys(key for row in rows for key in row))
    with (work / 'trials.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(rows)
    summary = summarize_rows(rows, manifest)
    if manifest['state'] == 'complete' and not summary['complete']:
        summary['state'] = 'validation_failed'
    (work / 'summary.json').write_text(json.dumps(summary, indent=2, allow_nan=False) + '\n')
    lines = ['# BGP 更新の反映時間を比較します', '',
             f"実行状態は `{summary['state']}`、用途は `{summary['kind']}` です。", '',
             '| 条件 | 完了 / 予定 | 失敗 | 中央値 µs | 最小〜最大 µs | 損失 / 更新後送信数 |',
             '|---|---:|---:|---:|---:|---:|']
    for mode, result in summary['modes'].items():
        latency = f"{result['latency_median_us']:.3f}" if result['completed'] else '-'
        span = f"{result['latency_min_us']:.3f}〜{result['latency_max_us']:.3f}" if result['completed'] else '-'
        loss = f"{result['lost']} / {result['sent_after_change']}" if result['completed'] else '-'
        lines.append(f"| {mode} | {result['completed']} / {result['planned']} | {result['failed']} | {latency} | {span} | {loss} |")
    lines += ['', '起点は BGP Advertise 呼び出し直前、終点は新経路への最初の既知 probe の到着です。',
              'builtin と builtin-idle は ECMP group、ほかの条件は直接 headend を使うため、条件間の差は制御経路全体の比較です。', '',
              '失敗・未完了・warm-up の行も [全試行の CSV](trials.csv) に残しています。',
              '観測間隔の p99・最大値、切り替え直前の gap、送信予定からの遅れ、旧経路への継続到着も CSV に保存しています。', '']
    if not summary['performance_usable']:
        lines += ['この run は性能比較の区間推定の対象外です。実行状態、用途、校正と CSV の品質情報を確認してください。', '']
    else:
        for comparison, value in summary['comparisons'].items():
            lo, hi = value['ci95_us']
            lines.append(f"{comparison} の block 内差の中央値は {value['paired_median_difference_us']:.3f} µs、95%区間は {lo:.3f}〜{hi:.3f} µs です。")
        lines += ['', '区間推定は同じ block 内の全条件を一緒に再標本化します。異なる session は別々に集計してください。', '']
    lines += ['[集計 JSON](summary.json) と [測定条件](suite.json) に詳細を保存しています。', '']
    (work / 'report.md').write_text('\n'.join(lines))
    return rows, summary


# ---------------------------------------------------------------------------
# Update ladder
# ---------------------------------------------------------------------------

# rq1mupload moves the sentinel once per second.
SENTINEL_INTERVAL_US = 1_000_000

# The metrics a pass rule may limit. sentinel_misdelivered (deliveries
# while the switch is pending) and the CPU cost are reported, never judged.
NUMERIC_LIMITS = ('sentinel_latency_max_us', 'sentinel_lost', 'old_after_first_new', 'other_endpoint',
                  'drain_us', 'burst_us')
BOOLEAN_LIMITS = ('final_ok', 'initial_ok')


def validate_thresholds(thresholds):
    """Check a pass-rule file: per-cell limits (a metric must be present and at
    most its number, or equal its boolean), the R* rule and the burst rule."""
    def limits(rules, where):
        if not isinstance(rules, dict) or not rules:
            raise ValueError(f'{where} must be a nonempty object')
        for key, value in rules.items():
            if key in BOOLEAN_LIMITS:
                if type(value) is not bool:
                    raise ValueError(f'{where}.{key} must be true or false')
            elif key in NUMERIC_LIMITS:
                if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
                    raise ValueError(f'{where}.{key} must be a nonnegative number')
            else:
                raise ValueError(f'{where}: unknown metric {key!r}')

    if thresholds.get('version') != 1:
        raise ValueError('thresholds need version 1')
    limits(thresholds.get('cell'), 'cell')
    # The latency limit is what fails a cell with an undetected sentinel
    # move, and a move's latency is attributed to its own advertisement only
    # while it takes effect within the one-second move interval.
    if 'sentinel_latency_max_us' not in thresholds['cell']:
        raise ValueError('cell.sentinel_latency_max_us is required: it is what fails a cell whose sentinel move never took effect')
    if thresholds['cell']['sentinel_latency_max_us'] >= SENTINEL_INTERVAL_US:
        raise ValueError(f'cell.sentinel_latency_max_us must be below the {SENTINEL_INTERVAL_US} µs sentinel move interval')
    # A cell whose arm never reached the final state stays valid even when
    # its tables could not be compared (validate_ladder_run), so final_ok is
    # what fails it.
    if thresholds['cell'].get('final_ok') is not True:
        raise ValueError('cell.final_ok must be true: it is what fails a cell whose arm never converged')
    rule = thresholds.get('r_star', {})
    if (type(rule.get('min_valid_blocks')) is not int or rule['min_valid_blocks'] < 1 or
            type(rule.get('min_pass_fraction')) not in (int, float) or not 0 < rule['min_pass_fraction'] <= 1):
        raise ValueError('r_star needs min_valid_blocks >= 1 and 0 < min_pass_fraction <= 1')
    burst = thresholds.get('burst')
    if burst is not None:
        limits(burst.get('cell'), 'burst.cell')
        if burst['cell'].get('final_ok') is not True:
            raise ValueError('burst.cell.final_ok must be true: it is what fails a burst whose arm never converged')
        if type(burst.get('min_passing')) is not int or burst['min_passing'] < 1:
            raise ValueError('burst.min_passing must be a positive integer')
    unknown = set(thresholds) - {'version', 'cell', 'r_star', 'burst', 'note'}
    if unknown:
        raise ValueError(f'unknown threshold sections: {sorted(unknown)}')


# A metric that a cell cannot have is skipped rather than failed.
APPLICABLE = {'drain_us': 'drain_applicable'}


def unmet(row, rules):
    """The limits a cell misses. A metric marked not applicable (the drain of
    a run without load updates) is skipped; a missing value fails."""
    failed = []
    for key, limit in rules.items():
        if key in APPLICABLE and row.get(APPLICABLE[key]) is False:
            continue
        value = row.get(key)
        ok = value is limit if isinstance(limit, bool) else value is not None and value <= limit
        if not ok:
            failed.append(key)
    return failed


def wilson(successes, n, z=1.959963984540054):
    if n == 0:
        return None
    p = successes / n
    centre = (p + z * z / (2 * n)) / (1 + z * z / n)
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / (1 + z * z / n)
    return [max(0.0, centre - half), min(1.0, centre + half)]


def level_value(level):
    return int(level[1:])


def arm_label(mode, build):
    """A mode, or mode@build when a suite compares daemon builds."""
    return mode if build is None else f'{mode}@{build}'


def validate_ladder_run(work, task, manifest):
    """Recompute one ladder trial from its raw records and cross-check what
    the driver reported."""
    if not re.fullmatch(r'[0-9]{3,6}-(' + '|'.join(map(re.escape, ALL_MODES)) + r')(@' + BUILD_NAME.pattern + r')?-[rb][0-9]+',
                        task['id']):
        raise ValueError('invalid trial artifact ID')
    directory = work / 'runs' / task['id']
    status = read_json(directory / 'status.json')
    if status != {'exit_code': 0, 'completed_trials': 1, 'requested_trials': 1} or task.get('exit_code') != 0:
        raise ValueError(f"{task['id']}: trial status contradicts completion")
    meta = read_json(directory / 'run.json')
    import suite
    wanted = suite.ladder_env(manifest['ladder'], task)
    ladder = meta.get('ladder') or {}
    burst = task['level'].startswith('b')
    if (meta['mode'] != task['mode'] or meta['rate'] != manifest['rate'] or meta['trials'] != 1 or
            ladder.get('load_burst' if burst else 'load_rate') != level_value(task['level']) or
            ladder.get('load_prefixes') != int(wanted['LOAD_PREFIXES']) or ladder.get('load_seconds') != int(wanted['LOAD_SECONDS']) or
            meta.get('criteria_ref') != (manifest.get('criteria_ref') or '')):
        raise ValueError(f"{task['id']}: measurement conditions changed")
    if meta['source_commit'] != manifest['source']['commit'] or meta['source_dirty'] != manifest['source']['dirty']:
        raise ValueError(f"{task['id']}: source provenance changed")
    check_executables(directory, task, manifest, meta)
    config = read_json(directory / 'affinity.json')['config']
    if config != manifest['affinity']:
        raise ValueError(f"{task['id']}: CPU assignment changed")
    trial = directory / 'trial-1'
    verdict = check.ladder_verdict(trial)
    # An arm that never reached the initial state stops the trial before the
    # observers and the probes start.
    records = {'daemon': 'daemon', 'bgp': 'bgp'}
    if verdict['initial_ok']:
        records.update(mapwatch='observer', sampler='observer')
        if not burst:
            records.update(sender='sender', receiver_a='receiver_a', receiver_b='receiver_b')
    if task['mode'] in ('relay', 'direct'):
        records['relay'] = 'daemon'
    check_affinity(trial, task, config, records)
    if (verdict['load_rate'], verdict['load_burst'], verdict['prefixes']) != (
            0 if burst else level_value(task['level']), level_value(task['level']) if burst else 0, int(wanted['LOAD_PREFIXES'])):
        raise ValueError(f"{task['id']}: the trial ran another load than scheduled")
    if verdict['initial_ok']:
        load = check.load_prefixes('10.1.0.0', int(wanted['LOAD_PREFIXES']), check.SID_A)
        check.verify(read_json(trial / 'initial.json'), task['mode'], None if burst else check.SID_A, None, load)
        compare = read_json(trial / 'mapcompare.json')
        # Tables that keep moving after the trial cannot be checked against
        # the daemon. An arm that never converged explains that, and fails
        # the cell on final_ok; only a cell that reports convergence is
        # invalidated, because its tables were not verified.
        if compare.get('equal') is not True and verdict['final_ok'] is not False:
            verdict['quality_flags'] = ';'.join(filter(None, [verdict['quality_flags'], 'mapcompare_unstable']))
    rows = list(csv_rows(directory / 'results.csv', list(check.LADDER_FIELDS)))
    if len(rows) != 1 or rows[0][:2] != ['1', task['mode']]:
        raise ValueError(f"{task['id']}: expected exactly one result row")
    for key, text in zip(check.LADDER_FIELDS[2:], rows[0][2:]):
        if not same_value(verdict.get(key), text) and key != 'quality_flags':
            raise ValueError(f"{task['id']}: {key} disagrees with raw records")
    return verdict


def same_value(value, text):
    if value is None:
        return text == ''
    if isinstance(value, bool):
        return text == str(value)
    if isinstance(value, (int, float)):
        try:
            return math.isclose(float(text), value, rel_tol=1e-9, abs_tol=1e-6)
        except ValueError:
            return False
    return text == str(value)


def measured_latencies(moves):
    """The latencies of a trial's measurable sentinel moves; None marks one
    that was not detected."""
    return [m['latency_us'] for m in moves if m['measurable']]


def pooled_latency(cells, seed, repetitions):
    """Median and p99 of every sentinel move over the cells' blocks, with a
    block bootstrap when there are enough blocks. An undetected move counts
    as infinitely late."""
    def stats(group):
        values = [v if v is not None else math.inf for c in group for v in c['latencies']]
        return statistics.median(values), quantile(values, .99), values

    if not cells:
        return {}
    median, p99, values = stats(cells)
    out = {'events': len(values), 'undetected': sum(v == math.inf for v in values),
           'latency_median_us': finite(median), 'latency_max_us': finite(max(values))}
    if len(values) >= 100:
        out['latency_p99_us'] = finite(p99)
    else:
        out.update(latency_p99_us=None, n_below_min=True)
    if len(cells) >= 10:
        rng = random.Random(seed)
        medians, p99s = [], []
        for _ in range(repetitions):
            m, p, _values = stats([rng.choice(cells) for _ in cells])
            medians.append(m)
            p99s.append(p)
        out['latency_median_ci95_us'] = [finite(quantile(medians, .025)), finite(quantile(medians, .975))]
        if len(values) >= 100:
            out['latency_p99_ci95_us'] = [finite(quantile(p99s, .025)), finite(quantile(p99s, .975))]
    return out


def finite(value):
    return value if value is not None and math.isfinite(value) else None


def median_with_ci(values, seed, repetitions):
    values = [v for v in values if v is not None]
    if not values:
        return {'median': None}
    out = {'median': statistics.median(values), 'max': max(values), 'n': len(values)}
    if len(values) >= 10:
        rng = random.Random(seed)
        draws = [statistics.median(rng.choice(values) for _ in values) for _ in range(repetitions)]
        out['ci95'] = [quantile(draws, .025), quantile(draws, .975)]
    return out


def summarize_cell(rows, thresholds, seed, repetitions):
    burst = rows[0]['level'].startswith('b') if rows else False
    measured = [r for r in rows if r['phase'] == 'measure']
    complete = [r for r in measured if r['state'] == 'complete']
    valid = [r for r in complete if r['valid']]
    passed = [r for r in valid if r['passed']]
    item = {'planned': len(measured), 'completed': len(complete), 'failed': sum(r['state'] == 'failed' for r in measured),
            'valid': len(valid), 'invalid': len(complete) - len(valid), 'passed': len(passed),
            'not_ready': sum(r.get('initial_ok') is False for r in valid),
            'pass_fraction': len(passed) / len(valid) if valid else None, 'pass_fraction_ci95': wilson(len(passed), len(valid)),
            'unmet': {}}
    for r in valid:
        for key in r['unmet']:
            item['unmet'][key] = item['unmet'].get(key, 0) + 1
    item['cpu_per_1k_s'] = median_with_ci([r.get('cpu_per_1k_s') for r in valid], seed, repetitions)
    item['cpu_s'] = median_with_ci([r.get('cpu_s') for r in valid], seed, repetitions)
    item['host_steal_s'] = median_with_ci([r.get('host_steal_s') for r in complete], seed, repetitions)
    item['host_loadavg_max'] = max([r['host_loadavg_max'] for r in complete if r.get('host_loadavg_max') is not None], default=None)
    if burst:
        item['burst_us'] = median_with_ci([r.get('burst_us') for r in valid], seed, repetitions)
    else:
        item['drain_us'] = median_with_ci([r.get('drain_us') for r in valid], seed, repetitions)
        item['sentinel'] = pooled_latency([r for r in valid if r.get('initial_ok')], seed, repetitions)
        item['sentinel_unmeasurable'] = sum(r.get('sentinel_unmeasurable') or 0 for r in valid)
        for key in ('sentinel_lost', 'old_after_first_new', 'other_endpoint', 'sentinel_misdelivered'):
            item[key] = sum(r.get(key) or 0 for r in valid)
    item['plugin_dropped'] = sum(r.get('plugin_dropped') or 0 for r in valid)
    item['plugin_restarted'] = sum(bool(r.get('plugin_restarted')) for r in valid)
    return item


def r_star(levels, rule):
    """The highest rate R that, with every lower rate, has at least
    min_valid_blocks valid blocks of which at least min_pass_fraction pass.
    A rate with too few valid blocks cannot be decided, so the result is then
    bounded by the instrument rather than by the arm."""
    result = {'r_star': None, 'limited_by': 'ladder_top', 'first_unmet_rate': None}
    for rate, cell in sorted((level_value(level), cell) for level, cell in levels.items()
                             if level.startswith('r') and level_value(level) > 0):
        if cell['valid'] < rule['min_valid_blocks']:
            result.update(limited_by='instrument', first_unmet_rate=rate)
            break
        if cell['passed'] < rule['min_pass_fraction'] * cell['valid'] - 1e-9:
            result.update(limited_by='fail', first_unmet_rate=rate)
            break
        result['r_star'] = rate
    return result


def summarize_ladder(work, manifest, repetitions=2000):
    thresholds = manifest.get('thresholds')
    if thresholds:
        validate_thresholds(thresholds)
        if any(level.startswith('b') for level in manifest['ladder']['levels']) and 'burst' not in thresholds:
            raise ValueError('the thresholds have no burst rule for the burst cells')
    modes = suite_modes(manifest)
    builds = manifest.get('builds')
    arms = [(mode, build) for mode in modes for build in builds_of(builds, mode)]
    rows, seen = [], set()
    for order, task in enumerate(manifest['tasks'], 1):
        if (task['id'] in seen or (task['mode'], task.get('build')) not in arms or
                task.get('level') not in manifest['ladder']['levels'] or task['phase'] not in ('warmup', 'measure')):
            raise ValueError('invalid or duplicate scheduled trial')
        seen.add(task['id'])
        row = {'order': order, 'id': task['id'], 'phase': task['phase'], 'block': task['block'], 'mode': task['mode'],
               'build': task.get('build') or '', 'arm': arm_label(task['mode'], task.get('build')),
               'level': task['level'], 'state': task['state'], 'exit_code': task.get('exit_code', ''),
               'error': task.get('error', ''), 'valid': False, 'passed': False, 'unmet': [], 'latencies': []}
        if task['state'] == 'complete':
            try:
                verdict = validate_ladder_run(work, task, manifest)
                row['latencies'] = measured_latencies(verdict.pop('moves', []))
                row.update(verdict)
                row['valid'] = not verdict['quality_flags']
                if thresholds and row['valid']:
                    rules = thresholds['burst']['cell'] if task['level'].startswith('b') else thresholds['cell']
                    row['unmet'] = unmet(row, rules)
                    row['passed'] = not row['unmet']
            except (OSError, ValueError, KeyError, TypeError) as error:
                row.update(state='failed', error=f'artifact validation: {error}')
        rows.append(row)
    summary = {'kind': manifest['kind'], 'state': manifest['state'], 'ladder': manifest['ladder'],
               'criteria_ref': manifest.get('criteria_ref'), 'thresholds': thresholds,
               'bootstrap_repetitions': repetitions, 'bootstrap_seed': manifest['seed'],
               'percentile_method': 'nearest rank; p99 needs 100 events, otherwise the maximum is reported',
               'cells': {}, 'r_star': {}, 'burst': {}}
    summary['builds'] = builds
    for mode, build in arms:
        arm = arm_label(mode, build)
        levels = {level: summarize_cell([r for r in rows if r['arm'] == arm and r['level'] == level], thresholds,
                                        manifest['seed'], repetitions)
                  for level in manifest['ladder']['levels']}
        summary['cells'][arm] = levels
        if thresholds:
            summary['r_star'][arm] = r_star(levels, thresholds['r_star'])
            for level, cell in levels.items():
                if level.startswith('b') and 'burst' in thresholds:
                    summary['burst'][arm] = {'level': level, 'passed': cell['passed'], 'valid': cell['valid'],
                                             'meets': cell['passed'] >= thresholds['burst']['min_passing']}
    complete = manifest['state'] == 'complete' and all(r['state'] == 'complete' for r in rows)
    summary['complete'] = complete
    summary['performance_usable'] = (complete and manifest['kind'] == 'performance' and bool(thresholds) and
                                     manifest.get('calibration', {}).get('enforced') is True and
                                     not manifest['calibration']['quality_errors'])
    if manifest['state'] == 'complete' and not complete:
        summary['state'] = 'validation_failed'
    write_ladder_outputs(work, rows, summary)
    return rows, summary


def write_ladder_outputs(work, rows, summary):
    flat = [{k: (';'.join(v) if k == 'unmet' else v) for k, v in row.items() if k != 'latencies'} for row in rows]
    fields = list(dict.fromkeys(key for row in flat for key in row))
    with (work / 'trials.csv').open('w', newline='') as stream:
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        writer.writerows(flat)
    (work / 'summary.json').write_text(json.dumps(summary, indent=2, allow_nan=False) + '\n')

    def fmt(value, digits=1):
        return '-' if value is None else f'{value:.{digits}f}'

    lines = ['# 継続更新への追従を比較します', '',
             f"実行状態は `{summary['state']}`、用途は `{summary['kind']}` です。", '']
    if summary['r_star']:
        lines += ['| 条件 | R* (更新/s) | 打ち切りの理由 | 最初に満たさなかった R |', '|---|---:|---|---:|']
        for mode, result in summary['r_star'].items():
            lines.append(f"| {mode} | {result['r_star'] if result['r_star'] is not None else '-'} | {result['limited_by']} | "
                         f"{result['first_unmet_rate'] if result['first_unmet_rate'] is not None else '-'} |")
        lines += ['', 'limited_by が instrument の条件は、有効な block が足りず判定できなかったことを示します。', '']
    lines += ['| 条件 | 水準 | 有効 / 予定 | 合格 | sentinel 中央値 µs | sentinel p99 µs | 測れない移動 | drain 中央値 µs | burst 中央値 µs | 1k 更新あたり CPU 秒 |',
              '|---|---|---:|---:|---:|---:|---:|---:|---:|---:|']
    for mode, levels in summary['cells'].items():
        for level, cell in levels.items():
            sentinel = cell.get('sentinel', {})
            p99 = sentinel.get('latency_p99_us')
            p99_text = fmt(p99) if p99 is not None else (f"max {fmt(sentinel.get('latency_max_us'))}" if sentinel else '-')
            lines.append(f"| {mode} | {level} | {cell['valid']} / {cell['planned']} | {cell['passed']} | "
                         f"{fmt(sentinel.get('latency_median_us'))} | {p99_text} | {cell.get('sentinel_unmeasurable', '-')} | "
                         f"{fmt(cell.get('drain_us', {}).get('median'))} | "
                         f"{fmt(cell.get('burst_us', {}).get('median'))} | {fmt(cell['cpu_per_1k_s'].get('median'), 3)} |")
    lines += ['', 'sentinel の遅延は広告の API 呼び出しの開始から新しい endpoint への最初の probe まで、drain は最後に成功した更新の開始から',
              'rq1mapwatch が全 prefix の一致を見た sweep の終わりまでです。burst は最初の更新の開始から同じ sweep までです。',
              '合否は thresholds の値で判定し、generator の slot の欠落や probe の品質の問題がある cell は無効として数えません。',
              '測れない移動は、それより前の移動が自分の窓の中で効かなかったため、遅延を帰属できない移動の数です。分布から除いています。', '',
              '失敗・未完了・warm-up の行も [全試行の CSV](trials.csv) に残しています。', '',
              '[集計 JSON](summary.json) と [測定条件](suite.json) に詳細を保存しています。', '']
    (work / 'report.md').write_text('\n'.join(lines))


def plot(work, rows):
    import matplotlib
    matplotlib.use('Agg')
    import matplotlib.pyplot as plt

    measured = [r for r in rows if r['phase'] == 'measure' and r['state'] == 'complete']
    if not measured:
        raise ValueError('no completed measurement trials to plot')
    modes = suite_modes(read_json(Path(work) / 'suite.json'))
    palette = ('#2364AA', '#22856B', '#CB6015', '#8E44AD', '#B7950B', '#C0392B', '#5D6D7E', '#17A589')
    colors = {mode: palette[i % len(palette)] for i, mode in enumerate(modes)}
    fig, axes = plt.subplots(1, 2, figsize=(11, 4.4), sharey=True)
    for index, mode in enumerate(modes):
        group = [r for r in measured if r['mode'] == mode]
        values = [r['latency_us'] for r in group]
        if not values:
            continue
        jitter = [(i-(len(group)-1)/2)*.45/max(1, len(group)-1) for i in range(len(group))]
        axes[0].scatter([index+j for j in jitter], values, s=22, color=colors[mode], alpha=.8)
        median = statistics.median(values)
        axes[0].plot([index-.3, index+.3], [median, median], color=colors[mode], lw=2)
        axes[1].scatter([r['order'] for r in group], values, s=22, color=colors[mode], label=mode)
    axes[0].set_xticks(range(len(modes)), modes)
    axes[0].set_ylabel('BGP advertisement to first new-path arrival (µs)')
    axes[0].set_title('All completed trials; bar = median')
    axes[1].set_xlabel('Execution order including warm-up')
    axes[1].set_title('Recorded execution order')
    axes[1].legend(frameon=False)
    for ax in axes:
        ax.set_ylim(bottom=0)
        ax.grid(axis='y', alpha=.25)
        ax.set_axisbelow(True)
        ax.spines[['top', 'right']].set_visible(False)
    summary = read_json(Path(work) / 'summary.json')
    qualification = 'performance' if summary['performance_usable'] else 'descriptive only'
    fig.suptitle(f"{summary['kind']} / {summary['state']} / {qualification}")
    fig.tight_layout()
    for extension in ('png', 'svg'):
        fig.savefig(Path(work) / f'latency.{extension}', dpi=180)
    plt.close(fig)
    with (Path(work) / 'report.md').open('a') as stream:
        stream.write('\n![各試行の切り替え時間](latency.png)\n')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('work', type=Path)
    parser.add_argument('--plot', action='store_true', help='also write PNG/SVG; requires matplotlib')
    args = parser.parse_args()
    try:
        rows, summary = summarize(args.work)
        if args.plot and not summary.get('ladder'):
            plot(args.work, rows)
        print(json.dumps(summary, indent=2))
        sys.exit(0 if summary['complete'] else 1)
    except (OSError, ValueError, KeyError, ImportError) as error:
        sys.exit(f'analysis: {error}')
