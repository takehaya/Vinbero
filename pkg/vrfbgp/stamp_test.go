package vrfbgp

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

// TestVRFSavedHasOneStampingSite keeps StampSaved the only production code
// that sets Binding.VRFSaved: an assignment to the field, a composite literal
// naming it, an unkeyed Binding literal (which sets every field, also with
// its type elided inside a slice or map literal), or its address taken
// anywhere else fails the test. Two places
// computing the same fact can disagree (a binding named "global" once got
// one identity at runtime and another after a restart).
func TestVRFSavedHasOneStampingSite(t *testing.T) {
	const field = "VRFSaved"
	fset := token.NewFileSet()
	checked, stamps := 0, 0
	for _, root := range []string{"../../pkg", "../../cmd", "../../sdk/go"} {
		err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			checked++
			for _, decl := range f.Decls {
				inStamp := false
				if fn, ok := decl.(*ast.FuncDecl); ok && fn.Name.Name == "StampSaved" && f.Name.Name == "vrfbgp" {
					inStamp = true
				}
				ast.Inspect(decl, func(n ast.Node) bool {
					var at ast.Node
					switch n := n.(type) {
					case *ast.AssignStmt:
						for _, l := range n.Lhs {
							if sel, ok := l.(*ast.SelectorExpr); ok && sel.Sel.Name == field {
								at = sel
							}
						}
					case *ast.KeyValueExpr:
						if k, ok := n.Key.(*ast.Ident); ok && k.Name == field {
							at = k
						}
					case *ast.CompositeLit:
						if isBindingType(n.Type) && unkeyed(n) {
							at = n
						}
						if lit := elidedUnkeyedBinding(n); lit != nil {
							at = lit
						}
					case *ast.UnaryExpr:
						if sel, ok := n.X.(*ast.SelectorExpr); ok && n.Op == token.AND && sel.Sel.Name == field {
							at = sel
						}
					}
					if at == nil {
						return true
					}
					if inStamp {
						stamps++
					} else {
						t.Errorf("%s: sets %s outside vrfbgp.StampSaved", fset.Position(at.Pos()), field)
					}
					return true
				})
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked < 100 || stamps != 1 {
		t.Fatalf("checked %d files, found %d writes in StampSaved: the walk is not reaching the source tree", checked, stamps)
	}
}

// isBindingType reports a Binding or vrfbgp.Binding type expression.
func isBindingType(e ast.Expr) bool {
	switch e := e.(type) {
	case *ast.Ident:
		return e.Name == "Binding"
	case *ast.SelectorExpr:
		x, ok := e.X.(*ast.Ident)
		return ok && x.Name == "vrfbgp" && e.Sel.Name == "Binding"
	}
	return false
}

// unkeyed reports a composite literal that sets fields by position.
func unkeyed(lit *ast.CompositeLit) bool {
	if len(lit.Elts) == 0 {
		return false
	}
	_, keyed := lit.Elts[0].(*ast.KeyValueExpr)
	return !keyed
}

// elidedUnkeyedBinding returns an unkeyed element literal of a slice, array
// or map literal of Binding (or *Binding) whose type is elided.
func elidedUnkeyedBinding(lit *ast.CompositeLit) *ast.CompositeLit {
	var elem ast.Expr
	switch t := lit.Type.(type) {
	case *ast.ArrayType:
		elem = t.Elt
	case *ast.MapType:
		elem = t.Value
	default:
		return nil
	}
	if star, ok := elem.(*ast.StarExpr); ok {
		elem = star.X
	}
	if !isBindingType(elem) {
		return nil
	}
	for _, e := range lit.Elts {
		if kv, ok := e.(*ast.KeyValueExpr); ok {
			e = kv.Value
		}
		if inner, ok := e.(*ast.CompositeLit); ok && inner.Type == nil && unkeyed(inner) {
			return inner
		}
	}
	return nil
}
