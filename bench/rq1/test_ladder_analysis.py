import argparse
import copy
import hashlib
import itertools
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import analysis
import suite
from topo import check
from topo import test_ladder

EXAMPLE = json.loads((Path(__file__).parent / 'ladder-thresholds.example.json').read_text())


class ThresholdTests(unittest.TestCase):
    def test_example_is_valid_and_typos_are_refused(self):
        analysis.validate_thresholds(EXAMPLE)
        for edit in (lambda t: t['cell'].update(drain_ms=100), lambda t: t['cell'].update(final_ok=1),
                     lambda t: t['cell'].update(sentinel_latency_max_us=1_000_000),
                     lambda t: t['cell'].pop('sentinel_latency_max_us'),
                     lambda t: t['cell'].update(sentinel_misdelivered=0), lambda t: t['cell'].update(cpu_per_1k_s=1),
                     lambda t: t['cell'].update(drain_us=-1), lambda t: t['r_star'].update(min_pass_fraction=1.5),
                     lambda t: t['r_star'].pop('min_valid_blocks'), lambda t: t['burst'].update(min_passing=0),
                     lambda t: t.update(version=2), lambda t: t.update(extra={}), lambda t: t.update(cell={}),
                     lambda t: t['cell'].pop('final_ok'), lambda t: t['cell'].update(final_ok=False),
                     lambda t: t['burst']['cell'].pop('final_ok')):
            bad = copy.deepcopy(EXAMPLE)
            edit(bad)
            with self.assertRaises(ValueError):
                analysis.validate_thresholds(bad)

    def test_an_undetected_move_fails_the_cell(self):
        row = dict(sentinel_latency_max_us=None, sentinel_lost=0, old_after_first_new=0, other_endpoint=0,
                   drain_us=500, drain_applicable=True, final_ok=True)
        self.assertEqual(analysis.unmet(row, EXAMPLE['cell']), ['sentinel_latency_max_us'])

    def test_unmet_limits(self):
        row = dict(sentinel_latency_max_us=900, sentinel_lost=0, old_after_first_new=0, other_endpoint=0,
                   drain_us=None, drain_applicable=False, final_ok=True)
        self.assertEqual(analysis.unmet(row, EXAMPLE['cell']), [], 'the drain of an idle rate is not applicable')
        row.update(drain_applicable=True)
        self.assertEqual(analysis.unmet(row, EXAMPLE['cell']), ['drain_us'], 'an unmatched drain fails')
        row.update(drain_us=100001, sentinel_latency_max_us=None, final_ok=False)
        self.assertEqual(analysis.unmet(row, EXAMPLE['cell']), ['sentinel_latency_max_us', 'drain_us', 'final_ok'])


def cell(valid, passed):
    return {'valid': valid, 'passed': passed}


class RStarTests(unittest.TestCase):
    rule = EXAMPLE['r_star']

    def test_highest_rate_with_every_lower_rate_passing(self):
        levels = {'r0': cell(20, 0), 'r100': cell(20, 20), 'r300': cell(20, 18), 'r1000': cell(20, 17), 'r3000': cell(20, 20)}
        self.assertEqual(analysis.r_star(levels, self.rule), {'r_star': 300, 'limited_by': 'fail', 'first_unmet_rate': 1000})
        levels['r1000'] = cell(19, 18)
        self.assertEqual(analysis.r_star(levels, self.rule)['r_star'], 3000)
        self.assertEqual(analysis.r_star(levels, self.rule)['limited_by'], 'ladder_top')

    def test_too_few_valid_blocks_is_instrument_limited(self):
        levels = {'r100': cell(20, 20), 'r300': cell(17, 17), 'r1000': cell(20, 20)}
        self.assertEqual(analysis.r_star(levels, self.rule), {'r_star': 100, 'limited_by': 'instrument', 'first_unmet_rate': 300})
        self.assertEqual(analysis.r_star({'r100': cell(20, 17), 'b4096': cell(20, 20)}, self.rule)['r_star'], None)


class PooledTests(unittest.TestCase):
    def test_p99_needs_100_events_and_undetected_moves_count(self):
        few = [{'latencies': [1.0, 2.0, 3.0]}] * 5
        got = analysis.pooled_latency(few, 1, 50)
        self.assertTrue(got['n_below_min'])
        self.assertIsNone(got['latency_p99_us'])
        self.assertEqual(got['latency_max_us'], 3.0)
        many = [{'latencies': [float(i) for i in range(19)] + [None]} for _ in range(10)]
        got = analysis.pooled_latency(many, 1, 50)
        self.assertEqual(got['events'], 200)
        self.assertEqual(got['undetected'], 10)
        self.assertIsNone(got['latency_p99_us'], 'an undetected move is infinitely late')
        self.assertIn('latency_median_ci95_us', got)


class MeasurableTests(unittest.TestCase):
    def test_only_measurable_moves_reach_the_pooled_statistics(self):
        moves = [{'measurable': True, 'latency_us': 40.0}, {'measurable': True, 'latency_us': None},
                 {'measurable': False, 'latency_us': None}, {'measurable': False, 'latency_us': None}]
        self.assertEqual(analysis.measured_latencies(moves), [40.0, None])
        rows = [dict(phase='measure', state='complete', level='r100', valid=True, passed=False, unmet=['sentinel_latency_max_us'],
                     initial_ok=True, latencies=[40.0, None], sentinel_unmeasurable=2, sentinel_lost=0, old_after_first_new=0,
                     other_endpoint=0, sentinel_misdelivered=0, drain_us=None, cpu_s=1.0, cpu_per_1k_s=None)]
        item = analysis.summarize_cell(rows, EXAMPLE, 1, 20)
        self.assertEqual(item['sentinel_unmeasurable'], 2)
        self.assertEqual((item['sentinel']['events'], item['sentinel']['undetected']), (2, 1))
        empty = analysis.summarize_cell([dict(rows[0], initial_ok=False, latencies=[])], EXAMPLE, 1, 20)
        self.assertEqual(empty['sentinel'], {}, 'a cell without a ready trial reports no latency at all')


class ScheduleTests(unittest.TestCase):
    def test_williams_design_balances_positions_and_carryover(self):
        for n in range(4, 9):
            rows = suite.balanced_orders(n)
            self.assertEqual(len(rows), n if n % 2 == 0 else 2 * n)
            for position in range(n):
                counts = [sum(row[position] == cell for row in rows) for cell in range(n)]
                self.assertEqual(len(set(counts)), 1, f'n={n} position {position}')
            pairs = [(row[i], row[i + 1]) for row in rows for i in range(n - 1)]
            counts = {pair: pairs.count(pair) for pair in itertools.permutations(range(n), 2)}
            self.assertEqual(len(set(counts.values())), 1, f'n={n} carryover')
        self.assertEqual(set(suite.balanced_orders(3)), set(itertools.permutations(range(3))))

    def test_ladder_cells_and_designs(self):
        cells = [(m, lvl) for m in ('builtin', 'direct') for lvl in ('r0', 'r1000', 'b4096')]
        tasks = suite.schedule(6, 0, 7, cells=cells)
        self.assertEqual(len(tasks), 36)
        self.assertEqual(tasks[0]['id'].count('-'), 2)
        for block in range(1, 7):
            got = {(t['mode'], t['level']) for t in tasks if t['block'] == block}
            self.assertEqual(got, set(cells))
        with self.assertRaises(ValueError):
            suite.schedule(20, 0, 7, cells=cells)
        shuffled = suite.schedule(20, 1, 7, cells=cells, design='shuffled')
        self.assertEqual(shuffled, suite.schedule(20, 1, 7, cells=cells, design='shuffled'))
        self.assertNotEqual(shuffled, suite.schedule(20, 1, 8, cells=cells, design='shuffled'))
        self.assertEqual(len(shuffled), 21 * 6)

    def test_ladder_configuration(self):
        parse = suite.build_parser().parse_args
        args = parse(['--smoke', '--modes', 'builtin,direct', '--load-rates', '1000,0', '--load-burst', '4096'])
        ladder = suite.ladder_config(args)
        self.assertEqual(ladder['levels'], ['r0', 'r1000', 'b4096'])
        env = suite.ladder_env(ladder, {'level': 'b4096'})
        self.assertEqual((env['LOAD_BURST'], env['LOAD_PREFIXES'], env['LOAD_SECONDS']), ('4096', '4096', '5'))
        env = suite.ladder_env(ladder, {'level': 'r1000'})
        self.assertEqual((env['LOAD_RATE'], env['LOAD_PREFIXES'], env['LOAD_SECONDS']), ('1000', '512', '20'))
        self.assertNotIn('LOAD_BURST', env)
        for bad in (['--load-rates', '1,1'], ['--load-rates', '100001'], ['--load-rates', '10', '--mapwatch-interval', '11ms'],
                    ['--load-rates', '10', '--relay-batch-window', '1'], ['--load-rates', '10', '--load-prefixes', '4096']):
            with self.assertRaises(ValueError):
                suite.ladder_config(parse(bad))
        with self.assertRaises(ValueError):
            suite.parse_modes('builtin,composition-wasm', True)
        self.assertEqual(suite.parse_modes('composition-wasm', False), ('composition-wasm',))


def ladder_session(root, modes=('builtin',), levels=('r0', 'r100'), blocks=2, builds=None):
    """A complete smoke-style ladder session whose trials are the synthetic
    fixture, with every artifact the validation reads. builds compares the
    checkout's daemon with others, as suite.parse_builds describes them."""
    ladder = {'levels': list(levels), 'prefixes': 4, 'seconds': 1, 'burst_prefixes': 4, 'burst_seconds': 1,
              'relay_batch': 1, 'relay_batch_window': '0s', 'mapwatch_interval': '1ms', 'log_updates': True}
    config = dict(version=1, allow_shared_cores=True, gomaxprocs=1, cpus={r: [0] for r in suite.affinity.ROLES + ('observer',)})
    cells = [(m, lvl, b) for m in modes for lvl in levels for b in suite.builds_of(builds, m)]
    manifest = dict(version=1, kind='performance', state='complete', seed=5, rate=100000, modes=list(modes), design='shuffled',
                    ladder=ladder, thresholds=EXAMPLE, criteria_ref='ref-1', affinity=config, builds=builds,
                    tasks=suite.schedule(blocks, 0, 5, cells=cells, design='shuffled'),
                    source=dict(commit='a' * 40, dirty=False), calibration=dict(enforced=True, quality_errors=[]),
                    sha256={name: hashlib.sha256(Path(name).name.encode()).hexdigest() for name in suite.BINARIES})
    for build in (builds or {}).get('extra', {}):
        manifest['sha256'][f'builds/{build}/vinberod'] = hashlib.sha256(f'vinberod-{build}'.encode()).hexdigest()
    for task in manifest['tasks']:
        task.update(state='complete', exit_code=0)
        directory = root / 'runs' / task['id']
        trial = directory / 'trial-1'
        trial.mkdir(parents=True)
        burst = task['level'].startswith('b')
        updates = 0 if task['level'] == 'r0' else 8
        test_ladder.ladder_trial(trial, prefixes=4, updates=updates, burst=analysis.level_value(task['level']) if burst else 0,
                                 sentinel=not burst, rate=0 if burst else analysis.level_value(task['level']))
        (directory / 'bin').mkdir()
        binaries = {Path(n).name: n for n in suite.BINARIES}
        if builds and task.get('build') != builds['base']:
            binaries['vinberod'] = f"builds/{task['build']}/vinberod"
        for name, key in binaries.items():
            content = f"vinberod-{task['build']}" if key.startswith('builds/') else name
            (directory / 'bin' / name).write_bytes(content.encode())
        suite.write_json(directory / 'status.json', dict(exit_code=0, completed_trials=1, requested_trials=1))
        suite.write_json(directory / 'affinity.json', {'config': config})
        env = suite.ladder_env(ladder, task)
        suite.write_json(directory / 'run.json', dict(
            mode=task['mode'], rate=100000, trials=1, source_commit='a' * 40, source_dirty=False, criteria_ref='ref-1',
            artifacts={'bin/' + name: manifest['sha256'][key] for name, key in binaries.items()},
            ladder=dict(load_rate=int(env['LOAD_RATE']) if 'LOAD_RATE' in env else None,
                        load_burst=int(env['LOAD_BURST']) if 'LOAD_BURST' in env else None,
                        load_prefixes=int(env['LOAD_PREFIXES']), load_seconds=int(env['LOAD_SECONDS']))))
        for name, role in dict(daemon='daemon', bgp='bgp', mapwatch='observer', sampler='observer', sender='sender',
                               receiver_a='receiver_a', receiver_b='receiver_b').items():
            suite.write_json(trial / f'{name}-affinity.json', dict(role=role, cpus=[0], pid=1, gomaxprocs=1))
        load = check.load_prefixes('10.1.0.0', 4, check.SID_A)
        suite.write_json(trial / 'initial.json', test_ladder.node_state(task['mode'], load, None if burst else check.SID_A))
        suite.write_json(trial / 'mapcompare.json', {'equal': True, 'entries': 5, 'attempts': 1})
        verdict = check.ladder_verdict(trial)
        values = ['1', task['mode']] + ['' if verdict.get(k) is None else str(verdict[k]) for k in check.LADDER_FIELDS[2:]]
        (directory / 'results.csv').write_text(','.join(check.LADDER_FIELDS) + '\n' + ','.join(values) + '\n')
    suite.write_json(root / 'suite.json', manifest)
    return manifest


class BuildTests(unittest.TestCase):
    def test_builds_are_interleaved_cells(self):
        with tempfile.TemporaryDirectory() as directory:
            exe = Path(directory) / 'vinberod-after'
            exe.write_text('#!/bin/sh\n')
            exe.chmod(0o755)
            parse = suite.build_parser().parse_args
            args = parse(['--smoke', '--modes', 'builtin,cplane-native', '--load-rates', '0,100', '--build', f'after={exe}',
                          '--build-name', 'before', '--build-modes', 'cplane-native'])
            builds = suite.parse_builds(args, ('builtin', 'cplane-native'), suite.ladder_config(args))
            self.assertEqual(builds, {'base': 'before', 'extra': {'after': str(exe)}, 'modes': ['cplane-native']})
            self.assertEqual(suite.builds_of(builds, 'builtin'), ['before'])
            self.assertEqual(suite.builds_of(builds, 'cplane-native'), ['before', 'after'])
            cells = [(m, lvl, b) for m in ('builtin', 'cplane-native') for lvl in ('r0', 'r100') for b in suite.builds_of(builds, m)]
            tasks = suite.schedule(2, 0, 3, cells=cells, design='shuffled')
            self.assertEqual(len(tasks), 12)
            self.assertEqual(sum(t['id'].endswith('cplane-native@after-r100') for t in tasks), 2)
            after = next(t for t in tasks if t.get('build') == 'after')
            self.assertEqual(suite.build_env(builds, after, Path('/s')), {'VINBEROD': '/s/builds/after/vinberod'})
            before = next(t for t in tasks if t.get('build') == 'before')
            self.assertEqual(suite.build_env(builds, before, Path('/s')), {})
            ladder = {'levels': ['r0']}
            self.assertIsNotNone(suite.parse_builds(parse(['--smoke', '--build', f'after={exe}']), ('builtin',), ladder))
            for bad, message in ((['--build', f'current={exe}'], 'new NAME=PATH'), (['--build', f'Bad={exe}'], 'new NAME=PATH'),
                                 (['--build', 'after=relative/vinberod'], 'absolute path'),
                                 (['--build', f'after={exe}', '--build', f'after={exe}'], 'new NAME=PATH'),
                                 (['--build', f'after={exe}', '--build-modes', 'relay'], 'distinct selected modes'),
                                 (['--build', f'after={exe}', '--build-modes', ''], 'distinct selected modes'),
                                 (['--build', f'after={exe}', '--build-name', 'Before'], 'lowercase letter'),
                                 (['--build', f'after={exe}', '--build-name', ''], 'lowercase letter'),
                                 (['--build-modes', 'builtin'], 'need --build'), (['--build-name', 'before'], 'need --build')):
                with self.assertRaisesRegex(ValueError, message, msg=bad):
                    suite.parse_builds(parse(['--smoke'] + bad), ('builtin',), ladder)
            with self.assertRaises(ValueError):
                suite.parse_builds(parse(['--smoke', '--build', f'after={exe}']), ('builtin',), None)

    def test_disk_estimate_counts_one_snapshot_per_build(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'out/bin').mkdir(parents=True)
            (root / 'out/bin/vinberod').write_bytes(b'x' * 100)
            big = root / 'big'
            big.write_bytes(b'x' * 1000)
            builds = {'base': 'current', 'extra': {'big': str(big)}, 'modes': ['cplane']}
            with patch.object(suite, 'ROOT', root):
                self.assertEqual(suite.build_bytes(builds), 1000, 'trials hard-link the snapshot')
                self.assertEqual(suite.build_bytes(None), 0)

    def test_disk_estimate_counts_executables_once(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name in suite.binaries(('builtin',)):
                (root / name).parent.mkdir(parents=True, exist_ok=True)
                (root / name).write_bytes(b'x' * 1000)
            copies = 1000 * len(suite.binaries(('builtin',)))
            ladder = {'seconds': 30, 'burst_seconds': 10, 'prefixes': 512, 'burst_prefixes': 4096}
            tasks = [{'level': 'r0'}, {'level': 'r1000'}, {'level': 'b4096'}]
            with patch.object(suite, 'ROOT', root):
                one = suite.estimate_bytes(0, None, [{}], ('builtin',))
                many = suite.estimate_bytes(0, None, [{}] * 99, ('builtin',))
                levels = suite.estimate_bytes(10, ladder, tasks, ('builtin',))
            self.assertEqual(one, int(copies * 1.2))
            self.assertEqual(many, one, 'every trial hard-links the same snapshot')
            rated = 10 * 32 * 100 + 512 * 3000 + 32 * 10000
            raws = [rated, rated + 1000 * 30 * 1000, 4096 * 1000 + 4096 * 3000 + 12 * 10000]
            self.assertEqual(levels, int((copies + sum(raws) + max(raws)) * 1.2),
                             'each trial is charged for its own level')

    def test_each_build_is_validated_and_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            builds = {'base': 'before', 'extra': {'after': '/x/vinberod'}, 'modes': ['builtin']}
            manifest = ladder_session(root, levels=('r100',), builds=builds)
            rows, summary = analysis.summarize(root)
            self.assertTrue(summary['complete'], [r['error'] for r in rows if r['error']])
            self.assertEqual(set(summary['cells']), {'builtin@before', 'builtin@after'})
            self.assertEqual({r['arm'] for r in rows}, {'builtin@before', 'builtin@after'})
            # A trial of the added build that ran the checkout's daemon is refused.
            task = next(t for t in manifest['tasks'] if t['build'] == 'after')
            (root / 'runs' / task['id'] / 'bin' / 'vinberod').write_bytes(b'vinberod')
            rows, summary = analysis.summarize(root)
            bad = next(r for r in rows if r['id'] == task['id'])
            self.assertIn('stored executable changed: vinberod', bad['error'])


class LadderSummaryTests(unittest.TestCase):
    def test_not_ready_arm_fails_the_cell_and_the_suite_goes_on(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = ladder_session(root, levels=('b8',), blocks=2)
            task = manifest['tasks'][0]
            directory = root / 'runs' / task['id']
            trial = directory / 'trial-1'
            for name in ('expected.json', 'drain.json', 'final.json', 'samples.jsonl', 'initial.json', 'mapcompare.json',
                         'mapwatch-affinity.json', 'sampler-affinity.json'):
                (trial / name).unlink(missing_ok=True)
            suite.write_json(trial / 'not-ready.json', dict(reason='readiness failed: plugin is dead', load_rate=0, load_burst=8,
                                                            prefixes=4, daemon_alive=True, relay_alive=None,
                                                            plugin={'restarts': '5', 'dead': True}, guest_errors=['out of memory']))
            verdict = check.ladder_verdict(trial)
            values = ['1', task['mode']] + ['' if verdict.get(k) is None else str(verdict[k]) for k in check.LADDER_FIELDS[2:]]
            (directory / 'results.csv').write_text(','.join(check.LADDER_FIELDS) + '\n' + ','.join(values) + '\n')
            rows, summary = analysis.summarize(root)
            self.assertTrue(summary['complete'], [r['error'] for r in rows if r['error']])
            cell = summary['cells']['builtin']['b8']
            self.assertEqual((cell['valid'], cell['passed'], cell['not_ready']), (2, 1, 1))
            self.assertEqual(rows[0]['plugin_restarts'], 5)

    def test_moving_tables_invalidate_only_a_cell_that_reports_convergence(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = ladder_session(root, levels=('b8',), blocks=2)
            for task, converged in zip(manifest['tasks'], (True, False)):
                directory = root / 'runs' / task['id']
                trial = directory / 'trial-1'
                suite.write_json(trial / 'mapcompare.json', {'equal': None, 'unstable': True, 'attempts': 5})
                suite.write_json(trial / 'final.json', {'final_ok': converged, 'error': '' if converged else 'wrong headend SID'})
                verdict = check.ladder_verdict(trial)
                values = ['1', task['mode']] + ['' if verdict.get(k) is None else str(verdict[k]) for k in check.LADDER_FIELDS[2:]]
                (directory / 'results.csv').write_text(','.join(check.LADDER_FIELDS) + '\n' + ','.join(values) + '\n')
            rows, summary = analysis.summarize(root)
            self.assertTrue(summary['complete'], [r['error'] for r in rows if r['error']])
            by_id = {r['id']: r for r in rows}
            converged, stuck = (by_id[t['id']] for t in manifest['tasks'])
            self.assertFalse(converged['valid'], 'unverified tables cannot pass')
            self.assertIn('mapcompare_unstable', converged['quality_flags'])
            self.assertTrue(stuck['valid'], 'an arm that never converged fails, it is not an instrument fault')
            self.assertFalse(stuck['passed'])
            cell = summary['cells']['builtin']['b8']
            self.assertEqual((cell['valid'], cell['passed']), (1, 0))

    def test_session_is_validated_and_judged(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_session(root, levels=('r0', 'r100', 'b8'))
            rows, summary = analysis.summarize(root)
            self.assertTrue(summary['complete'], [r['error'] for r in rows if r['error']])
            self.assertTrue(all(r['state'] == 'complete' and r['valid'] for r in rows))
            cells = summary['cells']['builtin']
            # The fixture loses one probe and delivers twice to a wrong endpoint.
            self.assertEqual(cells['r100']['passed'], 0)
            self.assertEqual(cells['r100']['unmet'], {'sentinel_lost': 2, 'old_after_first_new': 2, 'other_endpoint': 2})
            self.assertEqual(cells['r100']['drain_us']['median'], 50.0)
            self.assertEqual(cells['b8']['passed'], 2)
            self.assertEqual(summary['r_star']['builtin']['limited_by'], 'instrument', 'two blocks are fewer than the 18 required')
            self.assertFalse(summary['burst']['builtin']['meets'])
            self.assertTrue((root / 'report.md').read_text().startswith('# 継続更新'))

    def test_tampered_results_and_lost_records_fail_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manifest = ladder_session(root, levels=('r100',), blocks=2)
            first, second = manifest['tasks']
            results = root / 'runs' / first['id'] / 'results.csv'
            header, row = results.read_text().splitlines()
            fields = row.split(',')
            fields[check.LADDER_FIELDS.index('drain_us')] = '1.0'
            results.write_text(header + '\n' + ','.join(fields) + '\n')
            (root / 'runs' / second['id'] / 'trial-1' / 'drain.json').unlink()
            rows, summary = analysis.summarize(root)
            self.assertIn('drain_us disagrees', rows[0]['error'])
            self.assertEqual(rows[1]['state'], 'failed')
            self.assertFalse(summary['complete'])
            self.assertEqual(summary['state'], 'validation_failed')


if __name__ == '__main__':
    unittest.main()
