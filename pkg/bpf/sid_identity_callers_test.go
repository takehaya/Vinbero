package bpf

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestProductionSIDInstallsNameTheirIdentity keeps every production install
// of a SID outside this package on the identity-taking create functions.
// CreateSidFunction and CreateSidFunctionWithAuxIndex install under
// sidhold.Anonymous and are kept for tests.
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
				if path == filepath.Join("..", "..", "pkg", "bpf") {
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
				call, ok := n.(*ast.CallExpr)
				if !ok {
					return true
				}
				if sel, ok := call.Fun.(*ast.SelectorExpr); ok && anonymous[sel.Sel.Name] {
					t.Errorf("%s: %s installs a SID with no identity; use %sAs",
						fset.Position(call.Pos()), sel.Sel.Name, sel.Sel.Name)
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
