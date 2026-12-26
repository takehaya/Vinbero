package netlinksub

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"
)

// With CAP_NET_ADMIN, SetReceiveBuffer gets a buffer above rmem_max.
func TestSetReceiveBufferPastRmemMax(t *testing.T) {
	if !ForceReceiveBuffer() {
		t.Skip("needs CAP_NET_ADMIN")
	}
	raw, err := os.ReadFile("/proc/sys/net/core/rmem_max")
	if err != nil {
		t.Skip(err)
	}
	rmemMax, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if rmemMax >= 1<<28 {
		t.Skipf("rmem_max %d: a size above it overflows what the kernel takes", rmemMax)
	}
	s, err := nl.Subscribe(unix.NETLINK_ROUTE, unix.RTNLGRP_LINK)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	size := 2 * rmemMax
	if err := SetReceiveBuffer(s, size); err != nil {
		t.Fatal(err)
	}
	got, err := unix.GetsockoptInt(s.GetFd(), unix.SOL_SOCKET, unix.SO_RCVBUF)
	if err != nil {
		t.Fatal(err)
	}
	// The kernel doubles the size asked for (socket(7)).
	if got < 2*size {
		t.Errorf("SO_RCVBUF %d, want at least %d (rmem_max %d)", got, 2*size, rmemMax)
	}
}

// A subscription refused with the forced receive buffer is made again
// without it; without the force allowed it is asked for once, unforced.
func TestSubscribeFallsBackWhenTheForceIsRefused(t *testing.T) {
	probe := ForceReceiveBuffer
	t.Cleanup(func() { ForceReceiveBuffer = probe })
	for _, allowed := range []bool{true, false} {
		ForceReceiveBuffer = func() bool { return allowed }
		var asked []bool
		err := Subscribe(func(force bool) error {
			asked = append(asked, force)
			if force {
				return unix.EPERM
			}
			return nil
		})
		want := []bool{false}
		if allowed {
			want = []bool{true, false}
		}
		if err != nil || !slices.Equal(asked, want) {
			t.Errorf("force allowed %v: asked %v, err %v; want %v, nil", allowed, asked, err, want)
		}
	}
}

// unforcedReceiveBuffer are the files whose subscription still asks for its
// receive buffer without the force. Take a file out once it asks with it.
var unforcedReceiveBuffer = map[string]bool{
	"pkg/netlinkwatch/fdb_watcher.go": true,
}

// Every subscription that asks for a receive buffer asks past rmem_max when
// the process may, and without the force when that is refused: the library's
// options are built in a function that netlinksub.Subscribe calls and set
// ReceiveBufferForceSize to the force it passes, and a socket subscribed by
// hand goes through SetReceiveBuffer.
func TestSubscriptionsForceTheReceiveBuffer(t *testing.T) {
	root := filepath.Join("..", "..")
	fset := token.NewFileSet()
	checked := 0
	for _, dir := range []string{"cmd", "pkg"} {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			rel, _ := filepath.Rel(root, path)
			rel = filepath.ToSlash(rel)
			if unforcedReceiveBuffer[rel] || strings.HasPrefix(rel, "pkg/netlinksub/") {
				return nil
			}
			f, err := parser.ParseFile(fset, path, nil, 0)
			if err != nil {
				return err
			}
			checked++
			checkReceiveBuffers(t, fset, f)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	if checked == 0 {
		t.Fatal("no source file checked")
	}
}

func checkReceiveBuffers(t *testing.T, fset *token.FileSet, f *ast.File) {
	t.Helper()
	// force is the parameter of each function netlinksub.Subscribe calls.
	force := map[*ast.FuncLit]string{}
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok || !isSelector(call.Fun, "netlinksub", "Subscribe") || len(call.Args) != 1 {
			return true
		}
		if fn, ok := call.Args[0].(*ast.FuncLit); ok && len(fn.Type.Params.List) == 1 && len(fn.Type.Params.List[0].Names) == 1 {
			force[fn] = fn.Type.Params.List[0].Names[0].Name
		}
		return true
	})
	var within []*ast.FuncLit
	var visit func(n ast.Node) bool
	visit = func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			if _, ok := force[n]; ok {
				within = append(within, n)
				ast.Inspect(n.Body, visit)
				within = within[:len(within)-1]
				return false
			}
		case *ast.CallExpr:
			if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SetReceiveBufferSize" {
				t.Errorf("%s: SetReceiveBufferSize; use netlinksub.SetReceiveBuffer", fset.Position(n.Pos()))
			}
		case *ast.CompositeLit:
			values := map[string]ast.Expr{}
			for _, e := range n.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					if id, ok := kv.Key.(*ast.Ident); ok {
						values[id.Name] = kv.Value
					}
				}
			}
			if _, ok := values["ReceiveBufferSize"]; !ok {
				return true
			}
			id, ok := values["ReceiveBufferForceSize"].(*ast.Ident)
			if len(within) == 0 || !ok || id.Name != force[within[len(within)-1]] {
				t.Errorf("%s: ReceiveBufferSize without ReceiveBufferForceSize set to the force of netlinksub.Subscribe", fset.Position(n.Pos()))
			}
		}
		return true
	}
	ast.Inspect(f, visit)
}

func isSelector(e ast.Expr, pkg, name string) bool {
	sel, ok := e.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}
