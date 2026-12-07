import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

import sample

TICKS = sample.CLOCK_TICKS


def fake_proc(root, pid, comm='vinberod', state='S', utime=0, stime=0, threads=8, start=1000, rss=2048, hwm=4096):
    directory = Path(root) / str(pid)
    directory.mkdir(parents=True, exist_ok=True)
    # Fields 3..22 of /proc/<pid>/stat follow the parenthesised comm.
    rest = [state, '1', str(pid), str(pid), '0', '-1', '4194560', '0', '0', '0', '0',
            str(utime), str(stime), '0', '0', '20', '0', str(threads), '0', str(start), '0']
    (directory / 'stat').write_text(f'{pid} ({comm}) ' + ' '.join(rest) + '\n')
    (directory / 'status').write_text(f'Name:\t{comm}\nVmHWM:\t{hwm} kB\nVmRSS:\t{rss} kB\nThreads:\t{threads}\n')


class ReadProc(unittest.TestCase):
    def test_fields_and_awkward_comm(self):
        with tempfile.TemporaryDirectory() as root:
            fake_proc(root, 42, comm='a) b (c', utime=3 * TICKS, stime=TICKS, threads=12, start=777, rss=10, hwm=20)
            got = sample.read_proc(42, Path(root))
            self.assertEqual(got['cpu_s'], 4)
            self.assertEqual((got['utime_s'], got['stime_s']), (3, 1))
            self.assertEqual((got['threads'], got['starttime_ticks'], got['rss_kib'], got['hwm_kib']), (12, 777, 10, 20))
            self.assertIsNone(sample.read_proc(43, Path(root)))
            fake_proc(root, 44, state='Z')
            self.assertIsNone(sample.read_proc(44, Path(root)), 'a zombie has exited')

    def test_live_process(self):
        got = sample.read_proc(os.getpid())
        self.assertGreater(got['rss_kib'], 0)
        self.assertGreaterEqual(got['threads'], 1)

    def test_targets(self):
        self.assertEqual(sample.parse_targets(['daemon=1', 'relay=2']), {'daemon': 1, 'relay': 2})
        for bad in (['daemon'], ['=1'], ['d=x'], ['d=0'], ['d=1', 'd=2']):
            with self.assertRaises(ValueError, msg=bad):
                sample.parse_targets(bad)


class Run(unittest.TestCase):
    def test_exit_and_pid_reuse_end_sampling(self):
        with tempfile.TemporaryDirectory() as root:
            fake_proc(root, 10, utime=TICKS)
            fake_proc(root, 11, start=5)
            out = Path(root) / 'samples.jsonl'
            calls = {'n': 0}

            def stopped():
                calls['n'] += 1
                if calls['n'] == 2:
                    (Path(root) / '10' / 'stat').unlink()  # daemon exited
                    fake_proc(root, 11, start=6)           # PID reused
                return calls['n'] > 5

            sample.run({'daemon': 10, 'relay': 11}, out, 200, proc=Path(root), stopped=stopped)
            records = [json.loads(line) for line in out.read_text().splitlines()]
            self.assertEqual([r['name'] for r in records if r.get('exited')], ['daemon', 'relay'])
            first = records[0]
            for key in ('pid', 'tick', 'unix_ns', 'mono_ns', 'cpu_s', 'rss_kib', 'threads'):
                self.assertIn(key, first)
            self.assertEqual(len([r for r in records if not r.get('exited')]), 2, 'one live tick per process')
            with self.assertRaises(FileExistsError):
                sample.run({'daemon': 10}, out, 200, proc=Path(root), stopped=lambda: True)

    def test_command_line_stops_on_stop_file(self):
        with tempfile.TemporaryDirectory() as root:
            out, stop = Path(root) / 's.jsonl', Path(root) / 'stop'
            child = subprocess.Popen([sys.executable, str(Path(sample.__file__)), '--out', str(out), '--hz', '50',
                                      '--stop-file', str(stop), f'self={os.getpid()}'])
            try:
                for _ in range(200):
                    if out.exists() and out.read_text().count('\n') >= 3:
                        break
                    subprocess.run(['sleep', '0.02'], check=True)
                stop.touch()
                self.assertEqual(child.wait(timeout=5), 0)
            finally:
                child.kill()
            series = sample.load(out)['self']
            self.assertGreaterEqual(len(series), 3)
            self.assertEqual(series, sorted(series))


class Host(unittest.TestCase):
    def test_host_records(self):
        with tempfile.TemporaryDirectory() as root:
            fake_proc(root, 10)
            (Path(root) / 'stat').write_text(f'cpu  {4*TICKS} 0 {TICKS} {50*TICKS} {TICKS} 0 0 {2*TICKS} 0 0\ncpu0 1 2 3\n')
            (Path(root) / 'loadavg').write_text('3.50 2.00 1.00 2/300 1234\n')
            self.assertEqual(sample.read_host(Path(root)), {'loadavg1': 3.5, 'steal_s': 2, 'busy_s': 7})
            out = Path(root) / 'samples.jsonl'
            calls = {'n': 0}

            def stopped():
                calls['n'] += 1
                return calls['n'] > 2

            sample.run({'daemon': 10}, out, 200, proc=Path(root), stopped=stopped, host=True)
            self.assertEqual(len(sample.load_host(out)), 2)
            self.assertEqual(list(sample.load(out)), ['daemon'], 'host records are not a process')
            with self.assertRaises(ValueError):
                sample.parse_targets(['_host=1'])


class Interpolate(unittest.TestCase):
    samples = [(1000, 1.0, 10), (2000, 2.0, 30), (4000, 2.5, 20)]

    def test_cpu_between(self):
        self.assertAlmostEqual(sample.cpu_between(self.samples, 1500, 3000), 2.25 - 1.5)
        self.assertAlmostEqual(sample.cpu_between(self.samples, 1000, 4000), 1.5)
        for start, end in ((500, 2000), (1000, 4500), (3000, 2000)):
            with self.assertRaises(ValueError):
                sample.cpu_between(self.samples, start, end)
        with self.assertRaises(ValueError):
            sample.cpu_between([], 0, 0)

    def test_peak_rss(self):
        self.assertEqual(sample.peak_rss_kib(self.samples, 1500, 4000), 30)
        self.assertIsNone(sample.peak_rss_kib(self.samples, 2100, 3900))


if __name__ == '__main__':
    unittest.main()
