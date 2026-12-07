import copy
import json
from pathlib import Path
import tempfile
import unittest

try:
    import check
except ImportError:  # imported from bench/rq1 by the analysis tests
    from topo import check

STEP = 10_000  # 100 kpps in nanoseconds


def write_jsonl(path, records):
    path.write_text(''.join(json.dumps(r) + '\n' for r in records))


def ladder_trial(root, prefixes=4, updates=8, burst=0, sentinel=True, drain_matched=True, final_ok=True,
                 skipped=0, relay=False, rate=100):
    """A synthetic ladder trial. Two sentinel moves (to PE B at 1.0 ms, back
    to PE A at 2.0 ms) switch the probes at 1.02 ms and 2.03 ms. One probe is
    lost, one arrives at the old PE after the new one was seen, and one probe
    from before the first move also reaches PE B."""
    root = Path(root)
    load = [{'prefix': f'10.1.0.{i}/32', 'sid': check.SID_B if (updates // prefixes + (i < updates % prefixes)) % 2 else check.SID_A,
             'successful_updates': updates // prefixes + (i < updates % prefixes)} for i in range(prefixes)]
    events = [{'kind': 'initial', 'initial': True, 'route_type': 'vpn', 'prefix': p['prefix'], 'sid': check.SID_A,
               'start_ns': 100, 'end_ns': 200} for p in load]
    if sentinel:
        events += [{'kind': 'sentinel', 'initial': True, 'route_type': 'vpn', 'prefix': check.PREFIX, 'sid': check.SID_A, 'start_ns': 300},
                   {'kind': 'sentinel', 'tag': 1, 'prefix': check.PREFIX, 'sid': check.SID_B, 'start_ns': 1_000_000, 'end_ns': 1_000_500},
                   {'kind': 'sentinel', 'tag': 2, 'prefix': check.PREFIX, 'sid': check.SID_A, 'start_ns': 2_000_000, 'end_ns': 2_000_500}]
    write_jsonl(root / 'events.jsonl', events)
    expected = {'complete': True, 'error': '', 'family': 'vpnv4', 'start_ns': 1_000_000, 'end_ns': 2_100_000,
                'rate': 0 if burst else rate, 'burst': burst, 'duration_ns': 1_000_000, 'sessions': None, 'prefixes': load,
                'sentinel': sentinel, 'sentinel_prefix': check.PREFIX if sentinel else '', 'sentinel_sid': check.SID_A if sentinel else '',
                'sentinel_successful_updates': 2 if sentinel else 0, 'sentinel_skipped': 0, 'slots': updates + skipped,
                'updates_ok': updates, 'updates_failed': 0, 'updates_skipped': skipped,
                'first_update_start_ns': 1_000_100 if updates else 0, 'last_update_start_ns': 1_900_000 if updates else 0,
                'last_update_end_ns': 1_900_100 if updates else 0}
    (root / 'expected.json').write_text(json.dumps(expected))
    drain = {'matched': drain_matched, 'timed_out': not drain_matched, 'interval_ns': 1_000_000, 'max_sweep_ns': 400_000}
    if drain_matched:
        drain['observed'] = {'sweep': 9, 'end_unix_ns': 1_950_000, 'prev_start_unix_ns': 1_940_000}
    (root / 'drain.json').write_text(json.dumps(drain))
    (root / 'final.json').write_text(json.dumps({'final_ok': final_ok, 'error': '' if final_ok else 'wrong headend SID'}))
    samples = [{'name': 'daemon', 'pid': 1, 'tick': 0, 'unix_ns': 0, 'cpu_s': 0.0, 'rss_kib': 100},
               {'name': 'daemon', 'pid': 1, 'tick': 1, 'unix_ns': 3_000_000, 'cpu_s': 3.0, 'rss_kib': 200}]
    if relay:
        samples += [{'name': 'relay', 'pid': 2, 'tick': 0, 'unix_ns': 0, 'cpu_s': 0.0, 'rss_kib': 10},
                    {'name': 'relay', 'pid': 2, 'tick': 1, 'unix_ns': 3_000_000, 'cpu_s': 1.5, 'rss_kib': 20}]
    write_jsonl(root / 'samples.jsonl', samples)
    if not sentinel:
        return expected
    sent, pea, peb = [], [], []
    for seq in range(130):
        t = 900_000 + seq * STEP
        sent.append((seq, 1, t))
        if t == 1_500_000:
            continue  # lost
        endpoint = 'pe-a' if t < 1_020_000 or t >= 2_030_000 else 'pe-b'
        (pea if endpoint == 'pe-a' else peb).append((seq, 1, endpoint, t + 5_000))
        if t == 1_040_000:
            pea.append((seq, 1, 'pe-a', 1_200_000))  # old path after the new one was seen
        if t == 950_000:
            peb.append((seq, 1, 'pe-b', 960_000))  # wrong endpoint before the first move
    (root / 'sent.csv').write_text('seq,tag,sent_unix_ns\n' + ''.join(f'{a},{b},{c}\n' for a, b, c in sent))
    for name, rows in (('pea.csv', pea), ('peb.csv', peb)):
        (root / name).write_text('seq,tag,endpoint,recv_unix_ns\n' + ''.join(f'{a},{b},{c},{d}\n' for a, b, c, d in rows))
    (root / 'sender-schedule.json').write_text(json.dumps({'rate': 100000, 'start_unix_ns': 900_000, 'duration_ns': 1_300_000,
                                                          'requested_start_unix_ns': 900_000}))
    return expected


class SentinelTests(unittest.TestCase):
    def test_per_move_metrics(self):
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory)
            got = check.sentinel_metrics(Path(directory), check.read_events(Path(directory) / 'events.jsonl'))
            first, second = got['moves']
            self.assertEqual((first['old'], first['new'], first['latency_us']), ('pe-a', 'pe-b', 25.0))
            self.assertEqual((second['old'], second['new'], second['latency_us']), ('pe-b', 'pe-a', 35.0))
            self.assertEqual((first['misdelivered'], first['old_after_first_new'], first['lost']), (2, 1, 1))
            self.assertEqual((second['misdelivered'], second['old_after_first_new'], second['lost']), (3, 0, 0))
            self.assertEqual(got['sentinel_latency_max_us'], 35.0)
            self.assertEqual(got['other_endpoint'], 1, 'the early arrival at PE B is a misdelivery, not a validation failure')
            self.assertEqual((got['sentinel_lost'], got['old_after_first_new'], got['sentinel_misdelivered']), (1, 1, 5))
            self.assertEqual((got['probes_sent'], got['probes_received'], got['duplicate_arrivals']), (130, 129, 2))
            self.assertEqual(got['quality_flags'], [])

    def test_undetected_move_has_no_maximum(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # PE B never receives anything after the first move.
            lines = (root / 'peb.csv').read_text().splitlines()
            (root / 'peb.csv').write_text('\n'.join(l for l in lines if l.startswith('seq') or int(l.split(',')[3]) < 1_000_000) + '\n')
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            self.assertIsNone(got['moves'][0]['latency_us'])
            self.assertIsNone(got['sentinel_latency_max_us'])
            self.assertEqual(got['sentinel_undetected'], 1)

    def test_a_move_that_never_converged_is_not_credited_with_later_traffic(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # PE B receives nothing between the moves, but a probe sent after
            # the move back to PE A still reaches PE B (the old path of move 2).
            lines = (root / 'peb.csv').read_text().splitlines()
            kept = [l for l in lines if l.startswith('seq') or int(l.split(',')[3]) < 1_000_000]
            kept.append('125,1,pe-b,2155000')
            (root / 'peb.csv').write_text('\n'.join(kept) + '\n')
            pea = (root / 'pea.csv').read_text().splitlines()
            (root / 'pea.csv').write_text('\n'.join(l for l in pea if not l.startswith('125,')) + '\n')
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            self.assertIsNone(got['moves'][0]['latency_us'])
            self.assertEqual(got['moves'][1]['old_after_first_new'], 1)

    def test_a_move_onto_a_path_already_taken_is_unmeasurable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # A third move, back to PE B, while the move to PE A never took
            # effect: traffic stays on PE B from 1.02 ms on.
            with (root / 'events.jsonl').open('a') as stream:
                stream.write(json.dumps({'kind': 'sentinel', 'tag': 3, 'prefix': check.PREFIX, 'sid': check.SID_B,
                                         'start_ns': 2_100_000, 'end_ns': 2_100_500}) + '\n')
            sent = [l.split(',') for l in (root / 'sent.csv').read_text().splitlines()[1:]]
            pea = ['seq,tag,endpoint,recv_unix_ns'] + [f'{s},1,pe-a,{int(t) + 5000}' for s, _tag, t in sent if int(t) < 1_020_000]
            peb = ['seq,tag,endpoint,recv_unix_ns'] + [f'{s},1,pe-b,{int(t) + 5000}' for s, _tag, t in sent if int(t) >= 1_020_000]
            (root / 'pea.csv').write_text('\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('\n'.join(peb) + '\n')
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            first, second, third = got['moves']
            self.assertTrue(first['measurable'] and second['measurable'])
            self.assertEqual(first['latency_us'], 25.0)
            self.assertIsNone(second['latency_us'], 'the move to PE A never took effect')
            self.assertFalse(third['measurable'], 'after a move that never took effect, arrivals cannot be attributed')
            self.assertIsNone(third['latency_us'])
            self.assertEqual((got['sentinel_undetected'], got['sentinel_unmeasurable']), (1, 1))
            self.assertIsNone(got['sentinel_latency_max_us'])

    def test_a_late_version_is_not_credited_to_a_later_move(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # Four moves (B, A, B, A at 1.0, 2.0, 3.0, 4.0 ms); versions are
            # applied in order but late: B at 1.02 ms, A only at 3.2 ms (move
            # 1 misses its window), B at 3.5 ms, A at 4.1 ms. Move 2 (to B at
            # 3.0 ms) would otherwise be credited with traffic that never left
            # PE B; after the undetected move nothing can be attributed.
            events = [json.loads(l) for l in (root / 'events.jsonl').read_text().splitlines()]
            events += [{'kind': 'sentinel', 'tag': 3, 'prefix': check.PREFIX, 'sid': check.SID_B, 'start_ns': 3_000_000},
                       {'kind': 'sentinel', 'tag': 4, 'prefix': check.PREFIX, 'sid': check.SID_A, 'start_ns': 4_000_000}]
            (root / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events))
            switches = [(1_020_000, 'pe-b'), (3_200_000, 'pe-a'), (3_500_000, 'pe-b'), (4_100_000, 'pe-a')]
            sent, pea, peb = [], [], []
            for seq in range(460):
                t = 900_000 + seq * STEP
                sent.append(f'{seq},1,{t}')
                where = 'pe-a'
                for at, endpoint in switches:
                    if t >= at:
                        where = endpoint
                (pea if where == 'pe-a' else peb).append(f'{seq},1,{where},{t + 5000}')
            (root / 'sent.csv').write_text('seq,tag,sent_unix_ns\n' + '\n'.join(sent) + '\n')
            (root / 'pea.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(peb) + '\n')
            (root / 'sender-schedule.json').write_text(json.dumps({'rate': 100000, 'start_unix_ns': 900_000, 'duration_ns': 4_600_000,
                                                                  'requested_start_unix_ns': 900_000}))
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            self.assertEqual([m['measurable'] for m in got['moves']], [True, True, False, False])
            self.assertEqual([m['latency_us'] for m in got['moves']], [25.0, None, None, None])
            self.assertEqual((got['sentinel_undetected'], got['sentinel_unmeasurable']), (1, 2))

    def test_an_in_flight_probe_does_not_credit_the_next_move(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # Three moves (B, A, B at 1.0, 2.0, 3.0 ms). A lands at 2.985 ms,
            # so move 1 is detected; the probe sent at 2.980 ms still took the
            # B path and arrives after the next move (3.001 ms). B is only
            # applied at 3.5 ms: move 2 must not get 1 µs from that probe.
            events = [json.loads(l) for l in (root / 'events.jsonl').read_text().splitlines()]
            events.append({'kind': 'sentinel', 'tag': 3, 'prefix': check.PREFIX, 'sid': check.SID_B, 'start_ns': 3_000_000})
            (root / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events))
            switches = [(1_020_000, 'pe-b'), (2_985_000, 'pe-a'), (3_500_000, 'pe-b')]
            sent, pea, peb = [], [], []
            for seq in range(360):
                t = 900_000 + seq * STEP
                sent.append(f'{seq},1,{t}')
                where = 'pe-a'
                for at, endpoint in switches:
                    if t >= at:
                        where = endpoint
                delay = 21_000 if t == 2_980_000 else 5_000
                (pea if where == 'pe-a' else peb).append(f'{seq},1,{where},{t + delay}')
            (root / 'sent.csv').write_text('seq,tag,sent_unix_ns\n' + '\n'.join(sent) + '\n')
            (root / 'pea.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(peb) + '\n')
            (root / 'sender-schedule.json').write_text(json.dumps({'rate': 100000, 'start_unix_ns': 900_000, 'duration_ns': 3_600_000,
                                                                  'requested_start_unix_ns': 900_000}))
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            self.assertEqual(got['moves'][1]['latency_us'], 995.0)
            self.assertEqual(got['moves'][2]['latency_us'], 505.0, 'move 2 converges when B lands at 3.5 ms')

    def test_a_move_seen_only_after_the_next_one_ends_attribution(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # Three moves (B, A, B at 1.0, 2.0, 3.0 ms). A lands at 2.0 ms +
            # 990 µs; the probe sent at 2.990 ms reaches A only at 3.002 ms,
            # after move 2 started. Move 1 is late, and move 2 is unmeasurable.
            events = [json.loads(l) for l in (root / 'events.jsonl').read_text().splitlines()]
            events.append({'kind': 'sentinel', 'tag': 3, 'prefix': check.PREFIX, 'sid': check.SID_B, 'start_ns': 3_000_000})
            (root / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events))
            switches = [(1_020_000, 'pe-b'), (2_990_000, 'pe-a'), (3_030_000, 'pe-b')]
            sent, pea, peb = [], [], []
            for seq in range(360):
                t = 900_000 + seq * STEP
                sent.append(f'{seq},1,{t}')
                where = 'pe-a'
                for at, endpoint in switches:
                    if t >= at:
                        where = endpoint
                delay = 12_000 if t == 2_990_000 else 5_000
                (pea if where == 'pe-a' else peb).append(f'{seq},1,{where},{t + delay}')
            (root / 'sent.csv').write_text('seq,tag,sent_unix_ns\n' + '\n'.join(sent) + '\n')
            (root / 'pea.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(peb) + '\n')
            (root / 'sender-schedule.json').write_text(json.dumps({'rate': 100000, 'start_unix_ns': 900_000, 'duration_ns': 3_600_000,
                                                                  'requested_start_unix_ns': 900_000}))
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            late = got['moves'][1]
            self.assertTrue(late['converged_after_next_move'])
            self.assertIsNone(late['latency_us'], 'a move seen after the next one did not take effect in its window')
            self.assertEqual(late['late_latency_us'], 1002.0)
            self.assertFalse(got['moves'][2]['measurable'])
            self.assertEqual((got['sentinel_undetected'], got['sentinel_unmeasurable']), (1, 1))
            self.assertIsNone(got['sentinel_latency_max_us'], 'the cell fails')

    def test_a_late_started_move_cannot_pass_by_converging_after_the_next(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # Move 1 (to A) starts 0.4 ms late at 2.4 ms, the next at 3.0 ms:
            # its window is 0.6 ms. A lands at 3.1 ms, 0.7 ms after the move
            # but after the next move: below a 0.9 ms limit, yet not in time.
            events = [json.loads(l) for l in (root / 'events.jsonl').read_text().splitlines()]
            for e in events:
                if e.get('tag') == 2:
                    e['start_ns'] = 2_400_000
            events.append({'kind': 'sentinel', 'tag': 3, 'prefix': check.PREFIX, 'sid': check.SID_B, 'start_ns': 3_000_000})
            (root / 'events.jsonl').write_text(''.join(json.dumps(e) + '\n' for e in events))
            switches = [(1_020_000, 'pe-b'), (2_990_000, 'pe-a'), (3_500_000, 'pe-b')]
            sent, pea, peb = [], [], []
            for seq in range(360):
                t = 900_000 + seq * STEP
                sent.append(f'{seq},1,{t}')
                where = 'pe-a'
                for at, endpoint in switches:
                    if t >= at:
                        where = endpoint
                delay = 110_000 if t == 2_990_000 else 5_000
                (pea if where == 'pe-a' else peb).append(f'{seq},1,{where},{t + delay}')
            (root / 'sent.csv').write_text('seq,tag,sent_unix_ns\n' + '\n'.join(sent) + '\n')
            (root / 'pea.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('seq,tag,endpoint,recv_unix_ns\n' + '\n'.join(peb) + '\n')
            (root / 'sender-schedule.json').write_text(json.dumps({'rate': 100000, 'start_unix_ns': 900_000, 'duration_ns': 3_600_000,
                                                                  'requested_start_unix_ns': 900_000}))
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            self.assertIsNone(got['moves'][1]['latency_us'])
            self.assertEqual(got['moves'][1]['late_latency_us'], 700.0)
            self.assertIsNone(got['sentinel_latency_max_us'])

    def test_a_duplicate_of_the_showing_probe_does_not_show_the_next_move(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # The probe that shows move 0 (sent 1.020 ms, at PE B) is also
            # delivered to PE A at 2.001 ms, after move 1 to PE A started;
            # A never takes effect, so move 1 must stay undetected.
            sent = [l.split(',') for l in (root / 'sent.csv').read_text().splitlines()[1:]]
            pea = ['seq,tag,endpoint,recv_unix_ns'] + [f'{s},1,pe-a,{int(t) + 5000}' for s, _tag, t in sent if int(t) < 1_020_000]
            peb = ['seq,tag,endpoint,recv_unix_ns'] + [f'{s},1,pe-b,{int(t) + 5000}' for s, _tag, t in sent if int(t) >= 1_020_000]
            shown = next(s for s, _tag, t in sent if int(t) == 1_020_000)
            pea.append(f'{shown},1,pe-a,2001000')
            (root / 'pea.csv').write_text('\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('\n'.join(peb) + '\n')
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            self.assertEqual(got['moves'][0]['latency_us'], 25.0)
            self.assertIsNone(got['moves'][1]['latency_us'], 'the duplicate of the probe that showed move 0 does not show move 1')

    def test_the_last_move_is_not_late_without_a_next_move(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            # The last move (to A at 2.0 ms) is seen at PE A only through the
            # last probe, which arrives after the sender stopped.
            sent = [l.split(',') for l in (root / 'sent.csv').read_text().splitlines()[1:]]
            last = sent[-1]
            pea = [l for l in (root / 'pea.csv').read_text().splitlines() if l.startswith('seq') or int(l.split(',')[3]) < 2_000_000]
            peb = [l for l in (root / 'peb.csv').read_text().splitlines() if l.startswith('seq') or int(l.split(',')[3]) < 2_000_000]
            peb += [f'{s},1,pe-b,{int(t) + 5000}' for s, _tag, t in sent[:-1] if int(t) >= 2_000_000]
            pea.append(f'{last[0]},1,pe-a,{int(last[2]) + 5000}')
            (root / 'pea.csv').write_text('\n'.join(pea) + '\n')
            (root / 'peb.csv').write_text('\n'.join(peb) + '\n')
            got = check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))
            final = got['moves'][-1]
            self.assertFalse(final['converged_after_next_move'])
            self.assertEqual(final['latency_us'], (int(last[2]) + 5000 - 2_000_000) / 1000)

    def test_corrupt_capture_is_an_instrument_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            ladder_trial(root)
            with (root / 'pea.csv').open('a') as stream:
                stream.write('999,1,pe-a,2000000\n')  # never sent
            with self.assertRaises(ValueError):
                check.sentinel_metrics(root, check.read_events(root / 'events.jsonl'))


class VerdictTests(unittest.TestCase):
    def test_rate_cell(self):
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory, relay=True)
            v = check.ladder_verdict(directory)
            self.assertEqual(v['drain_us'], 50.0)  # 1.95 ms observed - 1.90 ms last update start
            self.assertEqual(v['drain_resolution_us'], 10.0)
            self.assertTrue(v['drain_applicable'])
            self.assertIsNone(v['burst_us'])
            self.assertAlmostEqual(v['cpu_s'], 1.5)  # (1+0.5) s per ms over [1 ms, 2 ms]
            self.assertAlmostEqual(v['cpu_per_1k_s'], 1.5 / 0.008)
            self.assertEqual(v['quality_flags'], '')
            self.assertEqual(v['sentinel_latency_max_us'], 35.0)
            for field in check.LADDER_FIELDS[2:]:
                self.assertIn(field, v)

    def test_burst_cell_without_sentinel(self):
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory, burst=8, sentinel=False)
            v = check.ladder_verdict(directory)
            self.assertEqual(v['burst_us'], 949.9)  # from the first update start
            self.assertFalse(v['drain_applicable'])
            self.assertIsNone(v['drain_us'], 'a burst has no drain')
            self.assertNotIn('sentinel_moves', v)

    def test_a_match_before_the_reference_is_invalid(self):
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory, burst=8, sentinel=False)
            drain = json.loads((Path(directory) / 'drain.json').read_text())
            drain['observed']['end_unix_ns'] = 900_000
            (Path(directory) / 'drain.json').write_text(json.dumps(drain))
            v = check.ladder_verdict(directory)
            self.assertLess(v['burst_us'], 0)
            self.assertEqual(v['quality_flags'], 'matched_before_reference')

    def test_idle_rate_and_failures_are_recorded(self):
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory, updates=0)
            v = check.ladder_verdict(directory)
            self.assertFalse(v['drain_applicable'])
            self.assertIsNone(v['cpu_per_1k_s'])
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory, drain_matched=False, final_ok=False, skipped=3)
            v = check.ladder_verdict(directory)
            self.assertIsNone(v['drain_us'])
            self.assertFalse(v['final_ok'])
            self.assertEqual(v['quality_flags'], 'generator_skipped_slots')
        with tempfile.TemporaryDirectory() as directory:
            ladder_trial(directory)
            expected = json.loads((Path(directory) / 'expected.json').read_text())
            expected['complete'] = False
            (Path(directory) / 'expected.json').write_text(json.dumps(expected))
            with self.assertRaises(ValueError):
                check.ladder_verdict(directory)


class NotReadyTests(unittest.TestCase):
    def test_readiness_timeout_has_its_own_status(self):
        import http.server, subprocess, sys, threading

        class Node(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers['Content-Length']))
                body = {'headendv4s': []} if 'Headendv4' in self.path else {}
                raw = json.dumps(body).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def log_message(self, *args):
                pass

        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Node)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as directory:
                out = Path(directory) / 'initial.json'
                wait = [sys.executable, check.__file__, 'wait', '--mode', 'builtin', '--timeout', '0.5', '--out', str(out),
                        '--sid', check.SID_A]
                answered = subprocess.run(wait + ['--rpc', f'127.0.0.1:{server.server_port}'], capture_output=True, text=True)
                self.assertEqual(answered.returncode, check.NOT_READY_EXIT, answered.stderr)
                self.assertIn('readiness failed: expected exactly one headend entry', answered.stderr)
                silent = subprocess.run(wait + ['--rpc', '127.0.0.1:9'], capture_output=True, text=True)
                self.assertEqual(silent.returncode, 1, 'an RPC that never answers is not an observed state')
                self.assertIn('did not answer', silent.stderr)
        finally:
            server.shutdown()

    def test_arm_that_never_got_ready_is_a_failing_cell(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            log = root / 'readiness.log'
            log.write_text('readiness failed: headend prefixes differ: 4088 present, 4096 expected\n')
            (root / 'daemon.log').write_text('WARN restarting ... runtime: out of memory: cannot allocate\n')
            args = type('Args', (), dict(readiness=log, daemon_log=root / 'daemon.log', daemon_pid=1 << 30, relay_pid=None,
                                         load_rate=0, load_burst=4096, prefixes=4096, mode='cplane', rpc='127.0.0.1:1'))()
            record = check.not_ready_record(args)
            self.assertEqual(record['reason'], 'readiness failed: headend prefixes differ: 4088 present, 4096 expected')
            self.assertEqual(record['guest_errors'], ['out of memory'])
            self.assertFalse(record['daemon_alive'])
            (root / 'not-ready.json').write_text(json.dumps(record))
            v = check.ladder_verdict(root)
            self.assertFalse(v['initial_ok'])
            self.assertFalse(v['final_ok'])
            self.assertIsNone(v['burst_us'])
            self.assertEqual(v['quality_flags'], '', 'an arm result, not an invalid cell')
            for field in check.LADDER_FIELDS[2:]:
                self.assertIn(field, v.keys() | {'sentinel_moves', 'sentinel_unmeasurable', 'sentinel_latency_max_us', 'sentinel_lost', 'old_after_first_new',
                                                 'other_endpoint', 'sentinel_misdelivered', 'plugin_dropped', 'plugin_snapshots',
                                                 'cpu_s', 'cpu_per_1k_s', 'probes_sent', 'probes_received'})


def node_state(mode, load, sid=check.SID_A):
    wanted = check.wanted_entries(sid, load)
    entries = [{"triggerPrefix": p, "mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS", "srcAddr": "fd00:100::", "dstAddr": s, "segments": [s]}
               for p, s in wanted.items()]
    groups = [{"groupId": i + 1, "prefixes": [p], "members": [{"segments": [s]}]} for i, (p, s) in enumerate(wanted.items())] \
        if mode in check.GROUP_MODES else []
    plugins = []
    if mode in ("cplane", "cplane-native"):
        plugins = [{"name": check.PLUGIN, "endpointBehaviors": [0x8001], "capabilities": ["headend"], "families": ["vpnv4"],
                    "deliveryIdle": True, "scope": {"headendPrefixes": [check.PREFIX, check.LOAD_SCOPE]},
                    "headendEntries": len(wanted), "since": "2026-12-08T00:00:00Z", "snapshots": "1", "backend": "wasm"}]
        if mode == "cplane-native":
            plugins[0].update(backend="native", nativeId="custom-behavior", nativeVersion="1", nativeIdentity="x")
    return {"headend": {"headendv4s": entries}, "groups": {"groups": groups}, "plugins": {"plugins": plugins}}


class LadderStateTests(unittest.TestCase):
    load = check.load_prefixes("10.1.0.0", 3, check.SID_A)

    def test_ready_state_per_mode(self):
        self.assertEqual(list(self.load), ["10.1.0.0/32", "10.1.0.1/32", "10.1.0.2/32"])
        for mode in ("builtin", "cplane", "cplane-native", "relay", "direct"):
            with self.subTest(mode=mode):
                check.verify(node_state(mode, self.load), mode, check.SID_A, None, self.load)
                check.verify(node_state(mode, self.load, None), mode, None, None, self.load)
                with self.assertRaises(ValueError):
                    check.verify(node_state(mode, dict(list(self.load.items())[:2])), mode, check.SID_A, None, self.load)
        state = node_state("builtin", self.load)
        state["groups"]["groups"][1]["members"][0]["segments"] = [check.SID_B]
        with self.assertRaises(ValueError):
            check.verify(state, "builtin", check.SID_A, None, self.load)
        state = node_state("cplane", self.load)
        state["plugins"]["plugins"][0]["scope"]["headendPrefixes"] = [check.PREFIX]
        with self.assertRaises(ValueError):
            check.verify(state, "cplane", check.SID_A, None, self.load)
        # The initial burst may overflow a plugin's queue; it recovers from a snapshot.
        state = node_state("cplane", self.load)
        state["plugins"]["plugins"][0]["droppedEvents"] = "1"
        check.verify(state, "cplane", check.SID_A, None, self.load)

    def test_final_state_counts_differences(self):
        initial = node_state("cplane", self.load)
        expected = {"prefixes": [{"prefix": p, "sid": check.SID_B} for p in self.load], "sentinel": True, "sentinel_sid": check.SID_A}
        final = node_state("cplane", {p: check.SID_B for p in self.load})
        self.assertTrue(check.final_state(final, "cplane", expected, initial)["final_ok"])
        bad = copy.deepcopy(final)
        entries = bad["headend"]["headendv4s"]
        entries[0]["segments"] = entries[0]["dstAddr"] = None
        entries[0].update(segments=[check.SID_A], dstAddr=check.SID_A)
        del entries[1]
        entries.append(dict(entries[0], triggerPrefix="10.9.0.0/32"))
        bad["plugins"]["plugins"][0]["droppedEvents"] = "4"
        got = check.final_state(bad, "cplane", expected, initial)
        self.assertFalse(got["final_ok"])
        self.assertEqual((got["missing"], got["wrong"], got["extra"], got["plugin_droppedEvents"]), (1, 1, 1, 4))
        # Drops and resync snapshots are recorded; with the right state the run is still final.
        recovered = copy.deepcopy(final)
        recovered["plugins"]["plugins"][0].update(droppedEvents="7", snapshots="3", since="2026-12-08T00:00:09Z")
        initial["plugins"]["plugins"][0]["droppedEvents"] = "2"
        got = check.final_state(recovered, "cplane", expected, initial)
        self.assertTrue(got["final_ok"], got["error"])
        self.assertEqual((got["plugin_droppedEvents"], got["plugin_snapshots"], got["plugin_restarted"]), (5, 2, True))
        dead = copy.deepcopy(recovered)
        dead["plugins"]["plugins"][0]["dead"] = True
        self.assertFalse(check.final_state(dead, "cplane", expected, initial)["final_ok"])


class ListingTests(unittest.TestCase):
    def test_all_three_listings_normalise_alike(self):
        mapwatch = {"entries": [{"table": "headend_v4", "vrf": 0, "prefix": "10.0.2.0/24", "mode": "SRV6_HEADEND_BEHAVIOR_H_ENCAPS",
                                 "src": "fd00:100::", "dst": "fd00:a::100", "segments": ["fd00:a::100"], "args_offset": 0}]}
        cli = [("headend_v4", [{"trigger_prefix": "10.0.2.0/24", "mode": 2, "src_addr": "fd00:100::", "dst_addr": "fd00:a::100",
                                "segments": ["fd00:a::100"]}]), ("headend_v6", None)]
        self.assertEqual(check.mapwatch_listing(mapwatch), check.cli_listing(cli))

    def test_compare_requires_a_stable_equal_state(self):
        a = [("headend_v4", 0, "10.0.2.0/24", "m", "s", "d", ("x",), 0)]
        b = [("headend_v4", 0, "10.0.2.0/24", "m", "s", "d", ("y",), 0)]
        self.assertTrue(check.compare_listings(lambda: a, lambda: a)["equal"])
        with self.assertRaises(ValueError):
            check.compare_listings(lambda: a, lambda: b)
        moving = iter([a, b] * 10)
        got = check.compare_listings(lambda: next(moving), lambda: a, attempts=3)
        self.assertTrue(got["unstable"])

    def test_cli_is_read_inside_the_stable_window(self):
        a = [("headend_v4", 0, "10.0.2.0/24", "m", "s", "d", ("x",), 0)]
        b = [("headend_v4", 0, "10.0.2.0/24", "m", "s", "d", ("y",), 0)]
        calls = []

        def reader(name, value):
            return lambda: calls.append(name) or value

        got = check.compare_listings(reader("rpc", a), reader("maps", a), reader("cli", a))
        self.assertEqual(got, {"equal": True, "entries": 1, "attempts": 1, "cli_equal": True})
        self.assertEqual(calls, ["rpc", "maps", "cli", "rpc"])
        self.assertNotIn("cli_equal", check.compare_listings(lambda: a, lambda: a))
        with self.assertRaisesRegex(ValueError, "CLI differs"):
            check.compare_listings(lambda: a, lambda: a, lambda: b)
        # A change and its reversal between equal RPC reads is retried, not
        # reported as a difference.
        cycle = iter([b, a])
        got = check.compare_listings(lambda: a, lambda: next(cycle), lambda: a)
        self.assertEqual((got["equal"], got["attempts"]), (True, 2))
        # A source that keeps differing is caught even while another one
        # flickers.
        c = [("headend_v4", 0, "10.0.2.0/24", "m", "s", "d", ("z",), 0)]
        flicker = iter([a, c] * 5)
        with self.assertRaisesRegex(ValueError, "rq1mapwatch differs"):
            check.compare_listings(lambda: a, lambda: b, lambda: next(flicker))
        # An arm still applying moves the tables between the reads: unstable,
        # not a difference, even when the CLI saw another state.
        moving = iter([a, b] * 10)
        got = check.compare_listings(lambda: next(moving), lambda: a, lambda: b, attempts=3)
        self.assertEqual(got, {"equal": None, "unstable": True, "attempts": 3})


if __name__ == '__main__':
    unittest.main()
