package resolve_test

import (
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/resolve"
	"github.com/takehaya/vinbero/sdk/go/cplane/routes"
)

func resolveView(t *testing.T, limits routes.Limits) *routes.View {
	t.Helper()
	v, err := routes.NewView(cplane.InputConfig{Version: 1, Codec: cplane.BGPPathCodec}, limits)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func TestNewEngineRejectsMissingInputsAndDerivesLimits(t *testing.T) {
	if _, err := resolve.NewEngine(nil, resolve.Limits{}); err == nil {
		t.Fatal("nil view accepted")
	}
	for name, limits := range map[string]resolve.Limits{
		"negative rules":  {MaxRules: -1},
		"negative work":   {MaxWork: -1},
		"negative issues": {MaxIssues: -1},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := resolve.NewEngine(resolveView(t, routes.Limits{}), limits); err == nil {
				t.Fatalf("limits %+v accepted", limits)
			}
		})
	}
	t.Run("defaults cover the view size", func(t *testing.T) {
		e, err := resolve.NewEngine(resolveView(t, routes.Limits{}), resolve.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		want := max(resolve.DefaultMaxWork, routes.DefaultMaxPaths*resolve.WorkPerPath)
		if got := e.Limits(); got.MaxWork != want || got.MaxRules < 1 || got.MaxIssues < 1 {
			t.Fatalf("got %+v, want work %d and positive rule/issue limits", got, want)
		}
	})
	t.Run("a smaller view keeps the default floor", func(t *testing.T) {
		e, err := resolve.NewEngine(resolveView(t, routes.Limits{MaxPaths: 1024}), resolve.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		want := max(resolve.DefaultMaxWork, 1024*resolve.WorkPerPath)
		if 1024*resolve.WorkPerPath >= resolve.DefaultMaxWork {
			t.Fatal("fixture does not fall below the default work bound")
		}
		if got := e.Limits().MaxWork; got != want {
			t.Fatalf("got work %d, want the default floor %d", got, want)
		}
	})
	t.Run("a larger view raises the work bound", func(t *testing.T) {
		e, err := resolve.NewEngine(resolveView(t, routes.Limits{MaxPaths: 8192}), resolve.Limits{})
		if err != nil {
			t.Fatal(err)
		}
		want := 8192 * resolve.WorkPerPath
		if want <= resolve.DefaultMaxWork {
			t.Fatal("fixture does not exceed the default work bound")
		}
		if got := e.Limits().MaxWork; got != want {
			t.Fatalf("got work %d, want %d", got, want)
		}
	})
	t.Run("explicit limits are preserved", func(t *testing.T) {
		limits := resolve.Limits{MaxRules: 3, MaxWork: 7, MaxIssues: 5}
		e, err := resolve.NewEngine(resolveView(t, routes.Limits{}), limits)
		if err != nil {
			t.Fatal(err)
		}
		if got := e.Limits(); got != limits {
			t.Fatalf("got %+v, want %+v", got, limits)
		}
	})
}

func TestRegisterValidatesRuleShape(t *testing.T) {
	rank := func(name string, get func(underlayRoute) resolve.Value[int]) *resolve.Field[underlayRoute, int] {
		return &resolve.Field[underlayRoute, int]{Name: name, Get: get}
	}
	for name, mutate := range map[string]func(*resolve.Rule[vpnRoute, underlayRoute]){
		"empty name":             func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Name = "" },
		"duplicate name":         func(*resolve.Rule[vpnRoute, underlayRoute]) {},
		"nil left projection":    func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Left.Project = nil },
		"nil right projection":   func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Right.Project = nil },
		"empty left families":    func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Left.Families = nil },
		"empty right families":   func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Right.Families = nil },
		"ungranted right family": func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Right.Families = []string{"ipv4_unicast"} },
		"missing match":          func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Match = resolve.Condition[vpnRoute, underlayRoute]{} },
		"empty condition in an all": func(r *resolve.Rule[vpnRoute, underlayRoute]) {
			r.Match = resolve.All(r.Match, resolve.Condition[vpnRoute, underlayRoute]{})
		},
		"non-unique choice": func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Choose = 0 },
		"rank without a name": func(r *resolve.Rule[vpnRoute, underlayRoute]) {
			r.Rank = rank("", func(underlayRoute) resolve.Value[int] { return resolve.Known(0) })
		},
		"rank without a getter": func(r *resolve.Rule[vpnRoute, underlayRoute]) { r.Rank = rank("rank", nil) },
	} {
		t.Run(name, func(t *testing.T) {
			e, _ := engine(t, routes.Limits{}, resolve.Limits{})
			r := vpnRule()
			if name != "duplicate name" {
				r.Name = "case"
			}
			mutate(&r)
			if _, err := resolve.Register(e, r); err == nil {
				t.Fatal("rule accepted")
			}
		})
	}
	t.Run("rule quota", func(t *testing.T) {
		e, _ := engine(t, routes.Limits{}, resolve.Limits{MaxRules: 1})
		r := vpnRule()
		r.Name = "second"
		if _, err := resolve.Register(e, r); err == nil {
			t.Fatal("rule quota ignored")
		}
	})
	t.Run("nil engine", func(t *testing.T) {
		if _, err := resolve.Register[vpnRoute, underlayRoute](nil, vpnRule()); err == nil {
			t.Fatal("nil engine accepted")
		}
	})
	t.Run("a distinct rule is accepted", func(t *testing.T) {
		e, _ := engine(t, routes.Limits{}, resolve.Limits{})
		r := vpnRule()
		r.Name = "second"
		if _, err := resolve.Register(e, r); err != nil {
			t.Fatal(err)
		}
	})
}
