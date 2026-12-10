package bpf

import (
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/sidhold"
)

// TestProductionSIDInstallsNameTheirIdentity keeps every production install
// of a SID outside this package on the identity-taking create functions.
// CreateSidFunction and CreateSidFunctionWithAuxIndex install under
// sidhold.Anonymous and are kept for tests: production code may not name them
// at all (a call, a method value or a method expression), nor pass
// sidhold.Anonymous itself.
func TestProductionSIDInstallsNameTheirIdentity(t *testing.T) {
	anonymous := map[string]bool{"CreateSidFunction": true, "CreateSidFunctionWithAuxIndex": true}
	fset := token.NewFileSet()
	checked := 0
	for _, root := range []string{"../../pkg", "../../cmd", "../../sdk/go"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				if path == filepath.Join("..", "..", "pkg", "bpf") || path == filepath.Join("..", "..", "pkg", "sidhold") {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			checked++
			ast.Inspect(f, func(n ast.Node) bool {
				sel, ok := n.(*ast.SelectorExpr)
				if !ok {
					return true
				}
				if anonymous[sel.Sel.Name] {
					t.Errorf("%s: %s installs a SID with no identity; use %sAs",
						fset.Position(sel.Pos()), sel.Sel.Name, sel.Sel.Name)
				}
				if pkg, ok := sel.X.(*ast.Ident); ok && pkg.Name == "sidhold" && sel.Sel.Name == "Anonymous" {
					t.Errorf("%s: a production install names no identity (sidhold.Anonymous)", fset.Position(sel.Pos()))
				}
				return true
			})
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 100 {
		t.Fatalf("checked only %d files: the walk is not reaching the source tree", checked)
	}
}

// The identity-taking creates refuse an empty identity before touching any
// map, so no install path can pass one unnoticed (an aliased import of
// sidhold, a zero-valued variable).
func TestCreateSidFunctionAsRefusesNoIdentity(t *testing.T) {
	var m MapOperations
	entry := &SidFunctionEntry{Action: 1, AuxIndex: 1}
	if err := m.CreateSidFunctionAs("fd00::1/128", entry, nil, OwnerRPC, sidhold.Anonymous); !errors.Is(err, ErrNoSIDIdentity) {
		t.Errorf("CreateSidFunctionAs with no identity: %v, want ErrNoSIDIdentity", err)
	}
	if err := m.CreateSidFunctionWithAuxIndexAs("fd00::1/128", entry, "plugin", OwnerRPC, sidhold.Anonymous); !errors.Is(err, ErrNoSIDIdentity) {
		t.Errorf("CreateSidFunctionWithAuxIndexAs with no identity: %v, want ErrNoSIDIdentity", err)
	}
}
