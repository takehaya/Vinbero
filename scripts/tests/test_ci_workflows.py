#!/usr/bin/env python3
"""Checks that the CI workflows run when a file they execute changes.

A workflow with path filters runs only for the paths it lists. A script, a
Makefile recipe or a Go package it executes but does not list can be broken
by a pull request that no run checks, and the failure then lands on the next
unrelated pull request. These tests follow what each workflow runs (its run
steps, the root Makefile targets they call and the scripts those call) and
require the filters to match it. What a container build compiles from the
tree is not followed: the interop labs copy the whole module into their
image, and their filters choose the packages on purpose.
"""
from __future__ import annotations

import os
import re
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
WORKFLOWS = ROOT / ".github/workflows"

# A path to a file that is executed or read as a program: shell, Python, the
# shard weights.
_FILE_TOKEN = re.compile(r"[\w.-]+(?:/[\w.-]+)*\.(?:sh|py|json)\b")
_UNITTEST_MODULE = re.compile(r"-m unittest(?:[ \t]+-\S+)*[ \t]+((?:\w+\.)+\w+)")
# make where a command starts: a line, or after ; & | ( then do.
_MAKE_CALL = re.compile(r"(?m)(?:^|[;&|(]|\bthen|\bdo)[ \t]*make((?:[ \t]+[-\w.=/$\"]+)*)")
# A comment at the start of a line or after white space.
_COMMENT = re.compile(r"(?m)(?:^|(?<=\s))#.*$")
_GO_PACKAGE = re.compile(r"(?<![\w/.-])\./((?:pkg|cmd|sdk)/[\w/.-]*?)/?(?:\.\.\.)?(?=[\s'\"]|$)")


def glob_matches(pattern: str, path: str) -> bool:
    """Reports whether a GitHub Actions path filter matches path."""
    out = ""
    i = 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out += "(?:.*/)?"
            i += 3
        elif pattern.startswith("**", i):
            out += ".*"
            i += 2
        elif pattern[i] == "*":
            out += "[^/]*"
            i += 1
        elif pattern[i] == "?":
            out += "[^/]"
            i += 1
        else:
            out += re.escape(pattern[i])
            i += 1
    return re.fullmatch(out, path) is not None


def load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def path_filters(workflow: dict) -> dict[str, list[str]]:
    """The paths: lists of the push and pull_request triggers that have one."""
    # YAML 1.1 reads the bare key "on" as True.
    triggers = workflow.get("on", workflow.get(True)) or {}
    if not isinstance(triggers, dict):
        return {}  # on: push or on: [push, pull_request] filters nothing
    return {event: spec["paths"] for event, spec in triggers.items()
            if isinstance(spec, dict) and "paths" in spec}


def run_scripts(workflow: dict) -> list[tuple[str, str | None]]:
    """Each run step with its working directory: "" for the repository root,
    None for one an expression names."""
    steps = []
    for job in workflow["jobs"].values():
        default = job.get("defaults", {}).get("run", {}).get("working-directory", "")
        for step in job.get("steps", []):
            if "run" not in step:
                continue
            workdir = step.get("working-directory", default).removeprefix("./").rstrip("/")
            steps.append((step["run"], None if "${{" in workdir else workdir))
    return steps


def makefile_rules(text: str) -> dict[str, tuple[list[str], str]]:
    """Maps each Makefile target to its prerequisites and recipe."""
    rules: dict[str, tuple[list[str], str]] = {}
    current: list[str] = []
    for line in text.splitlines():
        if line.startswith("\t"):
            for target in current:
                prereqs, recipe = rules[target]
                rules[target] = (prereqs, recipe + line + "\n")
            continue
        m = re.match(r"^([\w.%/ -]+?)\s*:(?!=)\s*([^#]*)", line)
        if not m or m.group(1).startswith("."):
            current = [] if line.strip() else current
            continue
        current = m.group(1).split()
        for target in current:
            rules.setdefault(target, ([], ""))
            rules[target][0].extend(m.group(2).split())
    return rules


class Coverage:
    """Collects the repository files and Go packages a workflow executes."""

    def __init__(self) -> None:
        self.files: set[str] = set()
        self.packages: set[str] = set()
        self.rules = makefile_rules((ROOT / "Makefile").read_text(encoding="utf-8"))

    def scan(self, text: str, base: Path, workdir: str | None = "") -> None:
        """Scans commands run in workdir (relative to the root; None when an
        expression names it) for the files, packages and targets they run."""
        text = _COMMENT.sub("", text)
        for module in _UNITTEST_MODULE.findall(text):
            self.add_file(module.replace(".", "/") + ".py", ROOT, workdir)
        for token in _FILE_TOKEN.findall(text):
            self.add_file(token, base, workdir)
        for pkg in _GO_PACKAGE.findall(text):
            if (ROOT / pkg).is_dir():
                self.packages.add(pkg.rstrip("/"))
        for args in _MAKE_CALL.findall(text):
            self.add_make(args.split(), workdir)

    def add_file(self, token: str, base: Path, workdir: str | None = "") -> None:
        # "$ROOT/scripts/x.py" leaves "ROOT/scripts/x.py": try the token
        # without its leading parts too.
        parts = token.removeprefix("./").split("/")
        for start in range(len(parts)):
            rel_token = "/".join(parts[start:])
            for candidate in (ROOT / rel_token, base / rel_token):
                if not candidate.is_file():
                    continue
                rel = candidate.resolve().relative_to(ROOT).as_posix()
                if rel not in self.files:
                    self.files.add(rel)
                    # A Python program imports modules rather than naming
                    # paths, and its strings are data (test fixtures).
                    if candidate.suffix == ".sh":
                        self.scan(candidate.read_text(encoding="utf-8", errors="replace"),
                                  candidate.parent, workdir)
                return

    def add_make(self, args: list[str], workdir: str | None = "") -> None:
        if "-C" in args:
            # A Makefile in another directory; a loop variable names none.
            rest = args[args.index("-C") + 1:]
            workdir = rest[0] if rest else None
        if workdir != "":
            # Another directory's Makefile: its directory's filter covers
            # it. Its recipes are not followed.
            if workdir and (ROOT / workdir / "Makefile").is_file():
                self.files.add(f"{workdir}/Makefile")
            return
        self.files.add("Makefile")
        pending = [a for a in args if not a.startswith("-") and "=" not in a]
        seen: set[str] = set()
        while pending:
            target = pending.pop()
            if target in seen or target not in self.rules:
                continue
            seen.add(target)
            prereqs, recipe = self.rules[target]
            pending.extend(prereqs)
            self.scan(recipe, ROOT)


def coverage(workflow: dict) -> Coverage:
    cov = Coverage()
    for script, workdir in run_scripts(workflow):
        cov.scan(script, ROOT / workdir if workdir else ROOT, workdir)
    return cov


def missing(filters: list[str], paths: set[str]) -> list[str]:
    return sorted(p for p in paths if not any(glob_matches(f, p) for f in filters))


def go_source(pkg: str) -> str:
    """A path in pkg that a Go source change touches."""
    return f"{pkg}/x.go"


class TestGlob(unittest.TestCase):
    def test_github_path_filter_semantics(self):
        self.assertTrue(glob_matches("**.go", "pkg/bpf/bpf.go"))
        self.assertTrue(glob_matches("go.*", "go.sum"))
        self.assertTrue(glob_matches("pkg/bpf/*.go", "pkg/bpf/bpf.go"))
        self.assertFalse(glob_matches("pkg/bpf/*.go", "pkg/bpf/sub/x.go"))
        self.assertTrue(glob_matches("sdk/**", "sdk/examples/plugin-end/Makefile"))
        self.assertFalse(glob_matches("scripts/go_test_shards.py", "scripts/stage_sdk.sh"))


class TestFiltersCoverWhatRuns(unittest.TestCase):
    # Files and Go packages a workflow runs that deliberately do not trigger
    # it, with the reason.
    UNFILTERED = {
        # The 6.1 EVPN packet step runs pkg/cplane on an old kernel. The
        # cplane jobs of test.yaml run the same test on the runner kernel for
        # every Go change; only the test's own files start the kernel matrix.
        # It also builds the controller with make, which test.yaml runs for
        # every Makefile change; the target does not depend on the kernel.
        "bpf_load_test.yaml": {"pkg/cplane", "Makefile"},
        # The objects bpf_generate.yaml compares are built from src/; of
        # pkg/bpf only the go:generate line of bpf.go feeds them, and the
        # filter lists that file.
        "bpf_generate.yaml": {"pkg/bpf"},
    }

    def test_each_filtered_workflow_lists_what_it_runs(self):
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            workflow = yaml.safe_load(path.read_text(encoding="utf-8"))
            filters = path_filters(workflow)
            if not filters:
                continue
            cov = coverage(workflow)
            unfiltered = self.UNFILTERED.get(path.name, set())
            needed = cov.files - unfiltered
            packages = cov.packages - unfiltered
            needed |= {go_source(p) for p in packages}
            if packages:
                needed |= {"go.mod", "go.sum"}
            for event, paths in filters.items():
                with self.subTest(workflow=path.name, event=event):
                    self.assertEqual(missing(paths, needed), [],
                                     f"{path.name} runs these but its {event} filter misses them")

    def test_push_and_pull_request_filters_are_equal(self):
        for path in sorted(WORKFLOWS.glob("*.y*ml")):
            filters = path_filters(yaml.safe_load(path.read_text(encoding="utf-8")))
            if {"push", "pull_request"} <= filters.keys():
                with self.subTest(workflow=path.name):
                    self.assertEqual(sorted(filters["push"]), sorted(filters["pull_request"]))

    def test_coverage_follows_make_targets_into_scripts(self):
        cov = Coverage()
        cov.scan("make install-build-tools sdk-archive-verify", ROOT)
        self.assertEqual(_UNITTEST_MODULE.findall("python3 -m unittest -v scripts.tests.x"), ["scripts.tests.x"])
        self.assertEqual(_MAKE_CALL.findall('echo "make sure"\nset -e; make build'), [" build"])
        for f in ("Makefile", "scripts/stage_sdk.sh", "scripts/sdk_archive_verify.sh",
                  "scripts/sdk_docs_verify.py", "scripts/install_build_tools.sh",
                  "scripts/libs/install_utils.sh"):
            self.assertIn(f, cov.files)

    def test_interop_labs_run_for_the_bgp_route_state_they_carry(self):
        # The FRR labs check the route-target bindings (l3vpn-2site-auto,
        # vrf-bgp bind) and the EVPN ESI handling over the wire; the netns
        # matrix of test.yaml does not peer with another implementation.
        filters = path_filters(load("interop-clab.yaml"))
        for event, paths in filters.items():
            for pkg in ("pkg/vrfbgp", "pkg/evpn"):
                with self.subTest(event=event, pkg=pkg):
                    self.assertEqual(missing(paths, {go_source(pkg)}), [])


class TestPagesPublication(unittest.TestCase):
    def test_preview_and_publish_events(self):
        workflow = load("pages.yml")
        triggers = workflow.get("on", workflow.get(True))
        self.assertIs(triggers["workflow_dispatch"]["inputs"]["publish"]["default"], False)
        jobs = workflow["jobs"]
        steps = jobs["build"]["steps"]
        select = next(step for step in steps if step.get("id") == "target")
        self.assertEqual(select["env"]["REQUEST_PUBLISH"], "${{ inputs.publish }}")
        self.assertEqual(jobs["deploy"]["if"],
                         "github.ref == 'refs/heads/main' && needs.build.outputs.publish == 'true'")
        self.assertEqual(jobs["verify"]["needs"], "deploy")
        for event, ref, requested, expected in (
            ("pull_request", "refs/pull/42/merge", "", "false"),
            ("workflow_dispatch", "refs/heads/main", "false", "false"),
            ("workflow_dispatch", "refs/heads/topic", "false", "false"),
            ("workflow_dispatch", "refs/heads/topic", "true", None),
            ("workflow_dispatch", "refs/tags/main", "true", None),
            ("workflow_dispatch", "refs/heads/main", "true", "true"),
            ("push", "refs/heads/main", "", "true"),
            ("push", "refs/heads/topic", "", None),
        ):
            with self.subTest(event=event, ref=ref, requested=requested):
                env = dict(GITHUB_EVENT_NAME=event, GITHUB_REF=ref,
                           REQUEST_PUBLISH=requested, GITHUB_OUTPUT="/dev/stdout")
                result = subprocess.run(["bash", "-ec", select["run"]], env=env, text=True, capture_output=True)
                if expected is None:
                    self.assertNotEqual(result.returncode, 0)
                    self.assertNotIn("publish=true", result.stdout)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), f"publish={expected}")

    def test_recheck_main_immediately_before_deploy(self):
        steps = load("pages.yml")["jobs"]["deploy"]["steps"]
        deploy = next(i for i, step in enumerate(steps) if step.get("id") == "deployment")
        guard = steps[deploy - 1]["run"]
        fake_gh = 'gh() { echo "current"; }\n'
        for sha, passed in (("current", True), ("superseded", False)):
            with self.subTest(sha=sha):
                env = dict(GITHUB_SHA=sha, GITHUB_REPOSITORY="owner/repo")
                result = subprocess.run(["bash", "-ec", fake_gh + guard], env=env, capture_output=True)
                self.assertEqual(result.returncode == 0, passed, result.stderr)


class TestUnitJobBuildsTheObjectsItsTestsRead(unittest.TestCase):
    # A test that reads an example object skips when it is missing, so a
    # fixture the job does not build turns the test off without a failure.
    # "sdk/examples/<x>/plugin.o", and "<x>/plugin.o" joined to the
    # directory elsewhere; <x> must be an example.
    _OBJECT = re.compile(r"(?:^|[\"/])([\w-]+)/[\w-]+\.o\b")

    def test_unit_job_builds_every_example_object_its_packages_read(self):
        workflow = load("test.yaml")
        built = set(re.findall(r"make -C sdk/examples/([\w-]+)",
                               _COMMENT.sub("", "\n".join(s.get("run", "")
                                                           for s in workflow["jobs"]["unit-test"]["steps"]))))
        # The packages the other jobs of test.yaml run.
        elsewhere = ("pkg/cplane/", "sdk/go/cplaneharness/")
        read: dict[str, str] = {}
        for test in sorted(ROOT.glob("**/*_test.go")):
            rel = test.relative_to(ROOT).as_posix()
            if rel.startswith(elsewhere) or not rel.startswith(("pkg/", "cmd/", "sdk/")):
                continue
            for example in self._OBJECT.findall(test.read_text(encoding="utf-8")):
                if (ROOT / "sdk/examples" / example / "Makefile").is_file():
                    read.setdefault(example, rel)
        self.assertTrue(read)
        for example, test in sorted(read.items()):
            with self.subTest(example=example):
                self.assertIn(example, built, f"{test} reads sdk/examples/{example} but the Unit Test job never builds it")


def plugin_dirs() -> list[str]:
    """The SDK_PLUGIN_DIRS of the Makefile."""
    return subprocess.run(["make", "-s", "--no-print-directory", "-C", str(ROOT),
                           "-f", "Makefile", "-f", "-", "print-plugin-dirs"],
                          input="print-plugin-dirs:\n\t@echo $(SDK_PLUGIN_DIRS)\n",
                          check=True, capture_output=True, text=True).stdout.split()


def write_tool(path: Path, body: str) -> None:
    path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR)


class TestSDKArchiveBuildsEveryExample(unittest.TestCase):
    def test_archive_verify_gets_every_positive_plugin_example(self):
        negative = {"plugin-counter-evil", "plugin-slot-evil"}
        examples = {p.parent.name for p in (ROOT / "sdk/examples").glob("*/plugin.c")}
        self.assertEqual(sorted(Path(d).name for d in plugin_dirs()), sorted(examples - negative))
        rules = makefile_rules((ROOT / "Makefile").read_text(encoding="utf-8"))
        self.assertIn("$(SDK_PLUGIN_DIRS)", rules["sdk-archive-verify"][1])

    def test_archive_verify_builds_and_validates_each_example_it_gets(self):
        # The staged tarball with a make that records the build and a CLI
        # that records the validation, so that no compiler is needed.
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            subprocess.run([str(ROOT / "scripts/stage_sdk.sh"), str(tmp / "stage")],
                           check=True, capture_output=True)
            tarball = tmp / "sdk.tar.gz"
            subprocess.run(["tar", "czf", str(tarball), "include", "share"],
                           cwd=tmp / "stage", check=True)
            bindir = tmp / "bin"
            bindir.mkdir()
            log = tmp / "log"
            write_tool(bindir / "make", f'echo "build $(basename "$2")" >> {log}; touch "$2/plugin.o"')
            write_tool(bindir / "vinbero", f'echo "validate $6" >> {log}')
            env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}",
                       VBCTL=str(bindir / "vinbero"))
            dirs = plugin_dirs()
            result = subprocess.run([str(ROOT / "scripts/sdk_archive_verify.sh"), str(tarball), *dirs],
                                    cwd=ROOT, env=env, capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            names = [Path(d).name for d in dirs]
            self.assertEqual(log.read_text().split("\n")[:-1],
                             [f"build {n}" for n in names] + [f"validate {n.replace('-', '_')}" for n in names])

    def test_every_plugin_example_takes_the_shipped_makefile_template(self):
        # sdk_archive_verify.sh builds each example outside the tree with
        # MAKEFILE_PLUGIN pointing at the template in the tarball.
        for makefile in sorted((ROOT / "sdk/examples").glob("*/Makefile")):
            if not (makefile.parent / "plugin.c").is_file():
                continue
            with self.subTest(example=makefile.parent.name):
                text = makefile.read_text(encoding="utf-8")
                self.assertRegex(text, r"(?m)^MAKEFILE_PLUGIN\s*\?=")
                self.assertRegex(text, r"(?m)^include \$\(MAKEFILE_PLUGIN\)")


class TestGenerateProto(unittest.TestCase):
    def test_a_failing_buf_generate_fails_the_script(self):
        with tempfile.TemporaryDirectory() as tmp:
            bindir = Path(tmp) / "bin"
            bindir.mkdir()
            for tool, body in (("buf", "echo 'rate limited' >&2; exit 1"), ("goimports", "cat \"$1\"")):
                exe = bindir / tool
                exe.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
                exe.chmod(exe.stat().st_mode | stat.S_IXUSR)
            work = Path(tmp) / "work"
            (work / "api").mkdir(parents=True)
            env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}")
            result = subprocess.run(["bash", str(ROOT / "scripts/generate-proto.sh")],
                                    cwd=work, env=env, capture_output=True, text=True)
            self.assertNotEqual(result.returncode, 0, result.stderr)
            self.assertIn("rate limited", result.stderr)


if __name__ == "__main__":
    unittest.main()
