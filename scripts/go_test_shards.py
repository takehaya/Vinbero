#!/usr/bin/env python3
"""Split the tests of Go packages over CI jobs and run one job's part.

    go_test_shards.py run --shards N --shard I [--weights FILE] \
        --packages PATTERN... -- go test FLAGS...

lists the top-level tests, examples and fuzz targets of every package with
the given go test command and -list, splits the whole list into N parts and
runs part I (0-based) with -run, one package at a time. Every job lists the
same tests from the same commit, so the parts cover the list exactly once;
plan() checks that before anything runs. A shard with nothing to run in a
package does not run that package, because an empty -run selects every test.

The listing uses the same command without -exec, which only says how to
start the test binary: the build flags are the same, so the listing builds
the binary the run then takes from the build cache, and the binary's output
is go test's alone.

FILE maps import path to test name to seconds, as written by

    go_test_shards.py record < go-test-v-output > FILE

It only balances the parts: a test it does not name weighs DEFAULT_SECONDS,
and a stale file never moves a test out of every part.
"""

import argparse
import json
import re
import subprocess
import sys

DEFAULT_SECONDS = 0.1
# A recorded test shorter than this weighs DEFAULT_SECONDS instead, which
# keeps the file to the tests that decide the balance.
RECORD_MIN_SECONDS = 1.0

# go test -list also prints benchmarks, which -run does not run.
_RUNNABLE = re.compile(r"(Test|Example|Fuzz)\w*")
_LISTED = re.compile(r"(Test|Benchmark|Example|Fuzz)\w*")
# A go test -v line, optionally behind the "<job>\t<step>\t<timestamp> " of
# a GitHub Actions log. Subtests are indented and do not match.
_LOG_PREFIX = r"^(?:.*\t)?(?:\d{4}-\d\d-\d\dT\S+Z )?"
_RESULT = re.compile(_LOG_PREFIX + r"--- (?:PASS|FAIL|SKIP): (\w+) \(([\d.]+)s\)")
_PACKAGE_END = re.compile(_LOG_PREFIX + r"(?:ok|FAIL)\s+(\S+)\s+[\d.]+s")


def parse_list(output, package):
    """Return the runnable test names in go test -list output for package.

    Its summary line starts with "ok" or "?", or, for a package without
    tests listed with coverage, with the import path itself.
    """
    names = []
    for line in output.splitlines():
        fields = line.split()
        if not fields or fields[0] in ("ok", "?", package):
            continue
        if not _LISTED.fullmatch(line.strip()):
            raise ValueError(f"unexpected line in go test -list output of {package}: {line!r}")
        if _RUNNABLE.fullmatch(line.strip()):
            names.append(line.strip())
    return names


def plan(tests, shards, weights):
    """Split (package, name) pairs into shards of near equal weight.

    Longest first, each to the lightest shard, ties to the lower index, so
    every job computes the same split from the same list.
    """
    if shards < 1:
        raise ValueError("shards must be at least 1")
    if len(set(tests)) != len(tests):
        raise ValueError("a test is listed twice")

    def weight(test):
        return weights.get(test[0], {}).get(test[1], DEFAULT_SECONDS)

    parts = [[] for _ in range(shards)]
    loads = [0.0] * shards
    for test in sorted(tests, key=lambda t: (-weight(t), t)):
        i = min(range(shards), key=lambda j: (loads[j], j))
        parts[i].append(test)
        loads[i] += weight(test)
    check_partition(tests, parts)
    return parts, loads


def check_partition(tests, parts):
    """Fail unless every test is in exactly one part and parts hold nothing else."""
    seen = {}
    for i, part in enumerate(parts):
        for test in part:
            if test in seen:
                raise AssertionError(f"{test} is in shards {seen[test]} and {i}")
            seen[test] = i
    missing = set(tests) - seen.keys()
    if missing:
        raise AssertionError(f"in no shard: {sorted(missing)}")
    extra = seen.keys() - set(tests)
    if extra:
        raise AssertionError(f"not listed but in a shard: {sorted(extra)}")


def run_patterns(part):
    """Return (package, -run pattern) pairs for one part, in package order."""
    by_package = {}
    for package, name in part:
        by_package.setdefault(package, []).append(name)
    return [(package, "^(" + "|".join(sorted(names)) + ")$")
            for package, names in sorted(by_package.items())]


def record(lines):
    """Read go test -v output and return {package: {test: seconds}}."""
    pending = {}
    weights = {}
    for line in lines:
        result = _RESULT.match(line)
        if result:
            pending[result.group(1)] = round(float(result.group(2)), 1)
            continue
        end = _PACKAGE_END.match(line)
        if end:
            slow = {name: secs for name, secs in pending.items() if secs >= RECORD_MIN_SECONDS}
            if slow:
                weights.setdefault(end.group(1), {}).update(slow)
            pending = {}
    return weights


def go_list(patterns):
    out = subprocess.run(["go", "list", *patterns], check=True, capture_output=True, text=True).stdout
    packages = out.split()
    if not packages:
        raise SystemExit(f"go list {' '.join(patterns)} found no package")
    return packages


def without_exec(command):
    """Return command without its -exec flag and value."""
    out = []
    skip = False
    for arg in command:
        if skip:
            skip = False
        elif arg in ("-exec", "--exec"):
            skip = True
        elif not arg.startswith(("-exec=", "--exec=")):
            out.append(arg)
    return out


def list_tests(command, package):
    proc = subprocess.run([*without_exec(command), "-list", ".", package], capture_output=True, text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(f"listing the tests of {package} failed")
    return [(package, name) for name in parse_list(proc.stdout, package)]


def cmd_run(args):
    if not args.command:
        raise SystemExit("give the go test command after --")
    if not 0 <= args.shard < args.shards:
        raise SystemExit(f"shard {args.shard} is not in 0..{args.shards - 1}")
    weights = {}
    if args.weights:
        with open(args.weights, encoding="utf-8") as f:
            weights = json.load(f)
    tests = []
    for package in go_list(args.packages):
        tests.extend(list_tests(args.command, package))
    parts, loads = plan(tests, args.shards, weights)
    for i, (part, load) in enumerate(zip(parts, loads)):
        mark = " <- this job" if i == args.shard else ""
        print(f"shard {i}: {len(part)} tests, {load:.0f}s recorded{mark}", file=sys.stderr)
    print(f"{len(tests)} tests in {args.shards} shards, each in exactly one", file=sys.stderr)
    status = 0
    for package, pattern in run_patterns(parts[args.shard]):
        print(f"go test {package}: {pattern.count('|') + 1} tests", file=sys.stderr, flush=True)
        if args.dry_run:
            print(f"{package}\t{pattern}")
            continue
        if subprocess.run([*args.command, "-run", pattern, package]).returncode != 0:
            status = 1
    return status


def cmd_record(_args):
    json.dump(record(sys.stdin), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run", help="run one shard of the tests")
    run.add_argument("--shards", type=int, required=True)
    run.add_argument("--shard", type=int, required=True, help="0-based")
    run.add_argument("--weights")
    run.add_argument("--dry-run", action="store_true", help="print each package and -run pattern instead")
    run.add_argument("--packages", nargs="+", required=True)
    run.add_argument("command", nargs=argparse.REMAINDER)
    sub.add_parser("record", help="write test seconds from go test -v output")
    args = parser.parse_args(argv)
    if args.cmd == "run":
        if args.command[:1] == ["--"]:
            args.command = args.command[1:]
        return cmd_run(args)
    return cmd_record(args)


if __name__ == "__main__":
    sys.exit(main())
