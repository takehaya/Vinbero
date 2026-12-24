#!/usr/bin/env python3
"""Unit tests for scripts/go_test_shards.py, the CI test splitter."""
from __future__ import annotations

import io
import json
import random
import re
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import go_test_shards as shards  # noqa: E402

PKG_A = "example.com/m/a"
PKG_B = "example.com/m/b"


def listed(count: int) -> list[tuple[str, str]]:
    return [(PKG_A if i % 3 else PKG_B, f"Test{i:03d}") for i in range(count)]


class TestPlan(unittest.TestCase):
    def test_every_test_is_in_exactly_one_shard(self):
        rng = random.Random(1)
        for count in (0, 1, 5, 200):
            tests = listed(count)
            weights = {PKG_A: {name: rng.uniform(0, 100) for _, name in tests[::4]}}
            for n in range(1, 9):
                parts, _ = shards.plan(tests, n, weights)
                self.assertEqual(len(parts), n)
                flat = [t for part in parts for t in part]
                self.assertCountEqual(flat, tests, f"{count} tests in {n} shards")

    def test_every_job_computes_the_same_split(self):
        tests = listed(100)
        weights = {PKG_B: {"Test003": 50.0, "Test006": 50.0}}
        want, _ = shards.plan(tests, 4, weights)
        shuffled = list(tests)
        random.Random(2).shuffle(shuffled)
        got, _ = shards.plan(shuffled, 4, weights)
        self.assertEqual(got, want)

    def test_recorded_seconds_balance_the_shards(self):
        tests = [(PKG_A, f"Test{i}") for i in range(8)]
        weights = {PKG_A: {"Test0": 90, "Test1": 60, "Test2": 50, "Test3": 40,
                           "Test4": 30, "Test5": 20, "Test6": 10}}
        parts, loads = shards.plan(tests, 3, weights)
        # Longest first to the lightest shard: the three longest open the
        # three shards, and Test7, unrecorded, weighs DEFAULT_SECONDS.
        heaviest = [next(i for i, p in enumerate(parts) if (PKG_A, f"Test{n}") in p) for n in range(3)]
        self.assertEqual(sorted(heaviest), [0, 1, 2])
        self.assertEqual(sorted(round(x, 1) for x in loads), [90.1, 100.0, 110.0])

    def test_a_test_listed_twice_is_refused(self):
        with self.assertRaises(ValueError):
            shards.plan([(PKG_A, "TestX"), (PKG_A, "TestX")], 2, {})

    def test_the_same_name_in_two_packages_is_two_tests(self):
        parts, _ = shards.plan([(PKG_A, "TestX"), (PKG_B, "TestX")], 1, {})
        self.assertEqual(len(parts[0]), 2)

    def test_check_partition_catches_a_missing_or_doubled_test(self):
        tests = [(PKG_A, "TestX"), (PKG_A, "TestY")]
        with self.assertRaisesRegex(AssertionError, "in no shard"):
            shards.check_partition(tests, [[(PKG_A, "TestX")], []])
        with self.assertRaisesRegex(AssertionError, "in shards 0 and 1"):
            shards.check_partition(tests, [[(PKG_A, "TestX"), (PKG_A, "TestY")], [(PKG_A, "TestY")]])
        with self.assertRaisesRegex(AssertionError, "not listed"):
            shards.check_partition(tests[:1], [[(PKG_A, "TestX"), (PKG_A, "TestY")]])


class TestRunPatterns(unittest.TestCase):
    def test_a_pattern_selects_exactly_its_tests(self):
        part = [(PKG_A, "TestFoo"), (PKG_B, "TestBar"), (PKG_A, "TestBaz")]
        got = dict(shards.run_patterns(part))
        self.assertEqual(list(got), [PKG_A, PKG_B])
        everything = ["TestFoo", "TestFooBar", "TestBaz", "XTestBaz", "TestBar", "TestBarX"]
        # go test matches -run against each top-level name with Go's RE2;
        # these patterns use only syntax RE2 and Python read alike.
        self.assertEqual([n for n in everything if re.search(got[PKG_A], n)], ["TestFoo", "TestBaz"])
        self.assertEqual([n for n in everything if re.search(got[PKG_B], n)], ["TestBar"])

    def test_an_empty_shard_runs_no_package(self):
        # An empty -run would select every test of the package.
        self.assertEqual(shards.run_patterns([]), [])
        parts, _ = shards.plan([(PKG_A, "TestX")], 3, {})
        for part in parts:
            for _, pattern in shards.run_patterns(part):
                self.assertNotEqual(pattern, "")
                self.assertNotIn("()", pattern)


class TestParseList(unittest.TestCase):
    def test_keeps_runnable_names_and_drops_benchmarks(self):
        out = "TestA\nExampleB\nFuzzC\nBenchmarkD\nok  \texample.com/m/a\t0.015s\n"
        self.assertEqual(shards.parse_list(out, PKG_A), ["TestA", "ExampleB", "FuzzC"])

    def test_a_package_without_tests(self):
        self.assertEqual(shards.parse_list("?   \texample.com/m/a\t[no test files]\n", PKG_A), [])
        # With -cover or -covermode, go test reports the package's coverage
        # instead.
        self.assertEqual(shards.parse_list("\texample.com/m/a\t\tcoverage: 0.0% of statements\n", PKG_A), [])

    def test_an_unexpected_line_fails_instead_of_dropping_a_test(self):
        for out in ("TestA\nsome log line\nok  \texample.com/m/a\t0.015s\n",
                    "\texample.com/m/b\t\tcoverage: 0.0% of statements\n"):
            with self.assertRaises(ValueError, msg=out):
                shards.parse_list(out, PKG_A)


class TestWithoutExec(unittest.TestCase):
    def test_drops_only_the_exec_flag(self):
        for cmd in (
            ["go", "test", "-exec", "sudo -E env PATH=/bin", "-race", "-v"],
            ["go", "test", "-exec=sudo -E env PATH=/bin", "-race", "-v"],
            ["go", "test", "--exec", "sudo", "-race", "-v"],
            ["go", "test", "-race", "-v"],
        ):
            self.assertEqual(shards.without_exec(cmd), ["go", "test", "-race", "-v"], cmd)


class TestRecord(unittest.TestCase):
    def test_reads_top_level_seconds_per_package(self):
        log = (
            "=== RUN   TestSlow\n"
            "--- PASS: TestSlow (12.34s)\n"
            "=== RUN   TestSlow/sub\n"
            "    --- PASS: TestSlow/sub (12.00s)\n"
            "--- PASS: TestQuick (0.20s)\n"
            "--- FAIL: TestBroken (3.00s)\n"
            "ok  \texample.com/m/a\t15.6s\n"
            "Unit Test\tRun unit tests\t2026-12-24T17:25:46.8676874Z --- SKIP: TestOther (1.00s)\n"
            "Unit Test\tRun unit tests\t2026-12-24T17:25:46.8676874Z ok  \texample.com/m/b\t1.1s\n"
        )
        self.assertEqual(shards.record(io.StringIO(log)), {
            PKG_A: {"TestSlow": 12.3, "TestBroken": 3.0},
            PKG_B: {"TestOther": 1.0},
        })

    def test_the_committed_file_has_the_recorded_shape(self):
        with open(SCRIPTS_DIR / "cplane_test_seconds.json", encoding="utf-8") as f:
            weights = json.load(f)
        self.assertTrue(weights)
        for package, tests in weights.items():
            self.assertTrue(package.startswith("github.com/takehaya/vinbero/pkg/cplane"), package)
            for name, secs in tests.items():
                self.assertRegex(name, r"^(Test|Example|Fuzz)\w*$")
                self.assertGreaterEqual(secs, shards.RECORD_MIN_SECONDS)


if __name__ == "__main__":
    unittest.main()
