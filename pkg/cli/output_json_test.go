package cli

import (
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

// A script selects the paths that are down with up == false, so a false, a 0
// and an empty list are printed like any other value.
func TestJSONPrintsZeroValues(t *testing.T) {
	prober := &rpc[v1.ProberStatusRequest, v1.ProberStatusResponse]{procedure: vinberov1connect.ProberServiceProberStatusProcedure}
	run := vinberoCLI(t, prober)
	checkOutputs(t, run, []outputCase{{[]string{"--json", "prober", "status"}, `{
  "enabled": false,
  "interval_ms": 0,
  "multiplier": 0,
  "paths": []
}
`}})
	prober.resp = &v1.ProberStatusResponse{Enabled: true, Paths: []*v1.ProbePathStatus{{Dst: "fc00::1", Transitions: 1 << 60}}}
	var got map[string]any
	out, _, err := run("--json", "prober", "status")
	if err != nil {
		t.Fatal(err)
	}
	decodeJSON(t, out, &got)
	path := got["paths"].([]any)[0].(map[string]any)
	if up, ok := path["up"].(bool); !ok || up {
		t.Errorf("a path that is down has up = %v, want false:\n%s", path["up"], out)
	}
	wantLines(t, out, `"transitions": 1152921504606846976`)
}

// Lists, nested messages, maps, enums and bytes keep the shape scripts read;
// an unset message or optional field is absent, and an optional field set to
// its zero value is not.
func TestJSONShapes(t *testing.T) {
	for _, tc := range []struct {
		name string
		v    any
		want string
	}{
		{"nil list", []*v1.FdbEntry(nil), "[]\n"},
		{"nil message", (*v1.SidFunction)(nil), "null\n"},
		{"unset optional and message", []*v1.VrfPolicy{{}}, "[\n  {\n    \"deny_action\": \"\"\n  }\n]\n"},
		{"optional set to false", &v1.VrfPolicy{DefaultDeny: proto.Bool(false), DenyAction: "<drop>"},
			"{\n  \"default_deny\": false,\n  \"deny_action\": \"\\u003cdrop\\u003e\"\n}\n"},
		{"nested list", &v1.VrfBgpFamily{RouteTargets: []*v1.VrfBgpRouteTarget{{Rt: "65000:1"}}},
			"{\n  \"route_targets\": [\n    {\n      \"rt\": \"65000:1\",\n      \"direction\": \"\"\n    }\n  ]\n}\n"},
		{"enum", &v1.RouteTargetOp{Kind: v1.RouteTargetOp_KIND_REMOVE},
			"{\n  \"kind\": 2,\n  \"family\": \"\"\n}\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out, err := captureStdout(t, func() error { return printJSON(tc.v) })
			if err != nil || out != tc.want {
				t.Errorf("printed %q (err %v), want %q", out, err, tc.want)
			}
		})
	}
	for raw, want := range map[string]string{"": `"plugin_aux_raw": ""`, "ab": `"plugin_aux_raw": "YWI="`} {
		out, err := captureStdout(t, func() error { return printJSON(&v1.SidFunction{PluginAuxRaw: []byte(raw)}) })
		if err != nil {
			t.Fatal(err)
		}
		wantLines(t, out, want)
	}
	out, err := captureStdout(t, func() error { return printJSON(&v1.SidFunction{}) })
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, `"plugin_aux_raw": ""`)
	if strings.Contains(out, "null") {
		t.Errorf("an empty message prints null:\n%s", out)
	}

	if err := printJSON("text"); err == nil {
		t.Error("printJSON accepted a string")
	}

	families := &v1.VrfBgpBinding{Families: map[string]*v1.VrfBgpFamily{"evpn": {}}}
	out, err = captureStdout(t, func() error { return printJSON(families) })
	if err != nil {
		t.Fatal(err)
	}
	wantLines(t, out, "\"families\": {\n    \"evpn\": {\n      \"route_targets\": []\n    }\n  }")
}
