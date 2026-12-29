"""Exercise the plugin-counter scripts without privileges, networking or signals."""
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
EXAMPLE = Path("sdk/examples/plugin-counter")

# Namespace handles are ordinary files so the real identity checks still run.
STUBS = r"""
ip() {
    echo "ip $*" >> "$TRACE"
    case "$1 $2" in
        "netns add")
            [[ $3 != "${COLLISION:-}" ]] || return 1
            if [[ $3 == lab-router2 && -n ${SIMULATE:-} ]]; then
                ln -s /proc/self/ns/net "$LAB_ROOT/netns/$3"
            else
                (set -C; : > "$LAB_ROOT/netns/$3")
            fi ;;
        "netns pids")
            if [[ $3 == lab-router2 && -n ${SIMULATE:-} ]]; then echo "${VINBERO_PID:-}"; fi
            if [[ $3 == "${BUSY:-}" ]]; then echo 123; fi
            [[ $3 != "${ERROR:-}" ]] ;;
        "netns exec")
            case "$*" in
                */vinberod*)
                    [[ -n ${SIMULATE:-} ]] || return 1
                    for ((i=0; i<300; i++)); do
                        [[ -f $LAB_ROOT/done ]] && return 0
                        sleep .01
                    done
                    return 1 ;;
                *"ping -6 -c 3 -w 8"*) [[ -z ${DROP_REPLY:-} ]] ;;
                *"stats slot show"*) echo "endpoint 32 count ${PACKETS:-3}" ;;
                *"map show"*) echo "42: percpu_array name plugin_counter_" ;;
                *"map dump"*) echo '"value":' "$((10 * ${PACKETS:-3}))" ;;
                *"plugin aux alloc"*) echo plugin_aux_index=5 ;;
                *"plugin aux get"*) echo owner=plugin:v1:endpoint:32 ;;
                *"plugin aux update"*) [[ -z ${FAIL_UPDATE:-} ]] ;;
                *"plugin aux free"*"--slot 33"*) echo "permission_denied: aux owner mismatch" >&2; return 1 ;;
            esac ;;
    esac
}
make() { :; }
bpftool() { :; }
kill() {
    if [[ -n ${SIMULATE:-} && $1 == "$VINBERO_PID" ]]; then
        : > "$LAB_ROOT/done"
    else
        echo "kill $*" >> "$TRACE"; return 1
    fi
}
pkill() { echo "pkill $*" >> "$TRACE"; return 1; }
readonly -f ip make bpftool kill pkill
"""


class PluginCounter(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.example = self.root / EXAMPLE
        self.example.mkdir(parents=True)
        self.lab = self.root / "vinbero-plugin-counter-lab-"
        self.netns = self.root / "netns"
        self.netns.mkdir()
        (self.root / "README").write_text("Mock lab for test_plugin_counter, removed after each test.")
        common = Path("examples/common")
        shutil.copytree(ROOT / common, self.root / common)
        topology = self.root / common / "topologies/three_router.sh"
        topology.write_text(topology.read_text().replace("\ncheck_root\n", "\n"))
        for path in (ROOT / EXAMPLE).iterdir():
            if path.suffix in {".sh", ".yaml"}:
                (self.example / path.name).write_text(path.read_text().replace("/run/", f"{self.root}/"))

    def script(self, name, success=True, **env):
        trace = self.root / "trace"
        trace.write_text("")
        result = subprocess.run(
            ["bash", "-c", STUBS + f"\nsource ./{name}.sh"], cwd=self.example,
            env={"LAB_ROOT": str(self.root), "TRACE": str(trace), "TOPO_NS_PREFIX": "lab-", **env},
            capture_output=True, text=True, timeout=10,
        )
        self.assertEqual(result.returncode == 0, success, result.stdout + result.stderr)
        commands = trace.read_text()
        self.assertNotIn("kill ", commands)
        self.assertNotIn("link del", commands)
        return commands

    def test_preexisting_last_namespace_aborts_before_first_change(self):
        (self.netns / "lab-host2").touch()
        self.assertFalse(self.script("setup", False))
        self.assertFalse(self.script("teardown"))

    def test_late_collision_never_recorded_or_deleted(self):
        self.script("setup", False, COLLISION="lab-router2")
        cleanup = self.script("teardown")
        self.assertIn("netns del lab-host1", cleanup)
        self.assertIn("netns del lab-router1", cleanup)
        self.assertEqual(cleanup.count("netns del"), 2)

    def test_no_partial_teardown_on_busy_error_wrong_owner_or_replacement(self):
        self.script("setup")
        for env in ({"BUSY": "lab-host2"}, {"ERROR": "lab-host2"}, {"SUDO_UID": "other"}):
            self.assertNotIn("netns del", self.script("teardown", False, **env))
        last = self.netns / "lab-host2"
        last.rename(self.root / "original")
        last.touch()
        self.assertNotIn("netns del", self.script("teardown", False))

    def test_failed_start_does_not_use_another_server_or_reuse_state(self):
        self.script("setup")
        for _ in range(2):
            commands = self.script("test", False)
            self.assertIn("/vinberod -c", commands)
            self.assertNotIn("plugin register", commands)
            self.assertNotIn("route ", commands)
        runs = list(self.lab.glob("test.*"))
        self.assertEqual(len(runs), 2)
        for directory in [self.lab, *runs]:
            config = (directory / "vinbero_config.yaml").read_text()
            self.assertIn(f"state_path: {directory}/state.json", config)
            self.assertIn(f"path: {directory}/pins", config)
            self.assertIn(f"path: {directory}/cplane-plugins", config)
            self.assertIn("lab-rt2rt1", config)
        self.assertEqual(self.script("teardown").count("netns del"), 5)
        self.assertFalse(self.lab.exists())

    def test_cleanup_on_success_and_after_aux_update_failure(self):
        # The mock daemon is a Bash child, so the executable and namespace
        # checks run unchanged. Its stop signal is a file, never a real kill.
        binary = self.root / "out/bin/vinberod"
        binary.parent.mkdir(parents=True)
        binary.symlink_to(shutil.which("bash"))
        self.script("setup", SIMULATE="1")
        for i, overrides in enumerate(({"FAIL_UPDATE": "1"}, {"DROP_REPLY": "1"}, {"PACKETS": "2"}, {})):
            commands = self.script("test", not overrides, SIMULATE="1", **overrides)
            (self.root / "done").rename(self.root / f"stopped-{i}")
            self.assertLess(commands.index("ping -6 -c 3 -W 2"), commands.index("segs fc00:2::32,fc00:3::3"))
            cleanup = commands.split("plugin aux update", 1)[1]
            self.assertLess(cleanup.index("sid delete --trigger-prefix fc00:2::aa/128"),
                            cleanup.index("plugin aux free --map-type endpoint --slot 32 --index 5"))
            self.assertLess(cleanup.index("segs fc00:2::1,fc00:3::3"),
                            cleanup.index("sid delete --trigger-prefix fc00:2::32/128"))
            self.assertLess(cleanup.index("sid delete --trigger-prefix fc00:2::32/128"),
                            cleanup.index("plugin unregister --type endpoint --index 32"))
