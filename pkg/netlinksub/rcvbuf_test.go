package netlinksub

import (
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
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

// unforcedReceiveBuffer are the files whose subscription still asks for its
// receive buffer without the force. Take a file out once it asks with it.
var unforcedReceiveBuffer = map[string]bool{
	"pkg/netlinkwatch/fdb_watcher.go": true,
}

// Every subscription that asks for a receive buffer asks past rmem_max when
// the process may: the library's options set ReceiveBufferForceSize with
// the size, and a socket subscribed by hand goes through SetReceiveBuffer.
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
			ast.Inspect(f, func(n ast.Node) bool {
				switch n := n.(type) {
				case *ast.CallExpr:
					if sel, ok := n.Fun.(*ast.SelectorExpr); ok && sel.Sel.Name == "SetReceiveBufferSize" {
						t.Errorf("%s: SetReceiveBufferSize; use netlinksub.SetReceiveBuffer", fset.Position(n.Pos()))
					}
				case *ast.CompositeLit:
					keys := map[string]bool{}
					for _, e := range n.Elts {
						if kv, ok := e.(*ast.KeyValueExpr); ok {
							if id, ok := kv.Key.(*ast.Ident); ok {
								keys[id.Name] = true
							}
						}
					}
					if keys["ReceiveBufferSize"] && !keys["ReceiveBufferForceSize"] {
						t.Errorf("%s: ReceiveBufferSize without ReceiveBufferForceSize: netlinksub.ForceReceiveBuffer()", fset.Position(n.Pos()))
					}
				}
				return true
			})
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
