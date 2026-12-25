package bpf

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// tailCallInvariants lists the PROG_ARRAYs that may be the target of only
// one lexical bpf_tail_call site in src/, and the file that must hold it.
// A second site into the same PROG_ARRAY, even in dead code, makes the
// kernel drop the first site's redirected frames without any trace (see the
// repro note in src/dispatch/l2_headend.c).
var tailCallInvariants = []struct {
	progArray string
	wantFile  string // slash path relative to src/
}{
	{"headend_l2_progs", "dispatch/l2_headend.c"},
	{"service_return_progs", "dispatch/service_return.c"},
}

// TestTailCallSingleSiteInvariants enforces the invariants documented on
// try_bd_peer_lookup (src/dispatch/l2_headend.c) and at the top of
// src/dispatch/service_return.c: each of those PROG_ARRAYs may be the
// target of only one lexical bpf_tail_call in src/, in the named file.
func TestTailCallSingleSiteInvariants(t *testing.T) {
	root := filepath.Join("..", "..", "src")
	for _, inv := range tailCallInvariants {
		t.Run(inv.progArray, func(t *testing.T) {
			sites := scanTailCallSites(t, root, inv.progArray)
			if len(sites) == 1 && strings.HasPrefix(sites[0], inv.wantFile+":") {
				return
			}
			t.Fatalf("want exactly one bpf_tail_call into %s, in src/%s; found %d: %v",
				inv.progArray, inv.wantFile, len(sites), sites)
		})
	}
}

// TestTailCallSites exercises the detector on source snippets: calls that
// span lines and calls whose first argument is an expression (such as a
// cast) still count, while commented-out calls and calls into another
// PROG_ARRAY do not.
func TestTailCallSites(t *testing.T) {
	tests := []struct {
		name string
		src  string
		want []int
	}{
		{
			name: "single line",
			src:  "bpf_tail_call(ctx, &headend_l2_progs, mode);\n",
			want: []int{1},
		},
		{
			name: "multi line reports call start",
			src:  "int r;\nr = bpf_tail_call(\n\tctx,\n\t&headend_l2_progs,\n\tmode);\n",
			want: []int{2},
		},
		{
			name: "cast first argument",
			src:  "bpf_tail_call((struct xdp_md *)ctx, &headend_l2_progs, mode);\n",
			want: []int{1},
		},
		{
			name: "line comment",
			src:  "// bpf_tail_call(ctx, &headend_l2_progs, mode);\n",
			want: nil,
		},
		{
			name: "block comment",
			src:  "/*\n bpf_tail_call(ctx, &headend_l2_progs, mode);\n*/\n",
			want: nil,
		},
		{
			name: "other prog array",
			src:  "bpf_tail_call(ctx, &sid_endpoint_progs, action);\n",
			want: nil,
		},
		{
			name: "unterminated quote stops at newline",
			src:  "#if 0\n#error don't\n#endif\nbpf_tail_call(ctx, &headend_l2_progs, mode);\n",
			want: []int{4},
		},
		{
			name: "two sites in one prog array",
			src:  "bpf_tail_call(ctx, &headend_l2_progs, a);\nint x;\nbpf_tail_call((struct xdp_md *)ctx, &headend_l2_progs, b);\n",
			want: []int{1, 3},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := tailCallSites(tt.src, "headend_l2_progs")
			if !slices.Equal(got, tt.want) {
				t.Fatalf("tailCallSites() = %v, want %v", got, tt.want)
			}
		})
	}
}

// scanTailCallSites walks root and returns "file:line" for every
// bpf_tail_call into progArray, with paths relative to root and lines
// pointing at the call's first line.
func scanTailCallSites(t *testing.T, root, progArray string) []string {
	t.Helper()
	var sites []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		if ext := filepath.Ext(path); ext != ".c" && ext != ".h" {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		for _, line := range tailCallSites(string(data), progArray) {
			sites = append(sites, rel+":"+strconv.Itoa(line))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan %s: %v", root, err)
	}
	return sites
}

// tailCallCallStart matches the beginning of a bpf_tail_call invocation.
// The argument list is parsed separately so the call may span lines and its
// first argument may be any expression.
var tailCallCallStart = regexp.MustCompile(`\bbpf_tail_call\s*\(`)

// tailCallSites returns the 1-based line of each bpf_tail_call in src whose
// second argument is &progArray. Comments and literal bodies are blanked
// first, so calls that appear only in a comment do not count.
func tailCallSites(src, progArray string) []int {
	code := stripComments(src)
	var lines []int
	for _, loc := range tailCallCallStart.FindAllStringIndex(code, -1) {
		open := loc[1] - 1 // the opening parenthesis
		if !tailCallTargets(code, open+1, progArray) {
			continue
		}
		lines = append(lines, 1+strings.Count(code[:loc[0]], "\n"))
	}
	return lines
}

// tailCallTargets reports whether the argument list starting at i targets
// &progArray. It skips the first argument with balanced brackets, then reads
// the identifier in the second argument.
func tailCallTargets(code string, i int, progArray string) bool {
	comma := firstTopLevelComma(code, skipSpace(code, i))
	if comma < 0 {
		return false
	}
	i = skipSpace(code, comma+1)
	if i >= len(code) || code[i] != '&' {
		return false
	}
	i = skipSpace(code, i+1)
	start := i
	for i < len(code) && isIdentByte(code[i]) {
		i++
	}
	return code[start:i] == progArray
}

// firstTopLevelComma returns the index of the first comma at bracket depth
// zero, or -1 when the argument list ends first.
func firstTopLevelComma(code string, i int) int {
	depth := 0
	for ; i < len(code); i++ {
		switch code[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			if depth == 0 {
				return -1
			}
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func skipSpace(code string, i int) int {
	for i < len(code) && (code[i] == ' ' || code[i] == '\t' || code[i] == '\n' || code[i] == '\r') {
		i++
	}
	return i
}

func isIdentByte(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z')
}

// stripComments blanks // and /* */ comments and string/char literal bodies,
// keeping newlines so offsets still map to the original line numbers. Literal
// blanking stops at the end of the line: a raw newline cannot appear inside a
// literal, and an unterminated quote (for example the apostrophe in an #error
// line) must not swallow the rest of the file and hide later tail calls.
func stripComments(src string) string {
	var b strings.Builder
	b.Grow(len(src))
	for i := 0; i < len(src); {
		switch {
		case src[i] == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				b.WriteByte(' ')
				i++
			}
		case src[i] == '/' && i+1 < len(src) && src[i+1] == '*':
			b.WriteString("  ")
			i += 2
			for i < len(src) {
				if src[i] == '*' && i+1 < len(src) && src[i+1] == '/' {
					b.WriteString("  ")
					i += 2
					break
				}
				b.WriteByte(blankByte(src[i]))
				i++
			}
		case src[i] == '"' || src[i] == '\'':
			quote := src[i]
			b.WriteByte(' ')
			i++
			for i < len(src) {
				c := src[i]
				if c == '\n' || c == '\r' {
					b.WriteByte(c)
					i++
					break // unterminated literal: never consume the next line
				}
				if c == '\\' && i+1 < len(src) && src[i+1] != '\n' && src[i+1] != '\r' {
					b.WriteString("  ")
					i += 2
					continue
				}
				i++
				if c == quote {
					b.WriteByte(' ')
					break
				}
				b.WriteByte(' ')
			}
		default:
			b.WriteByte(src[i])
			i++
		}
	}
	return b.String()
}

func blankByte(c byte) byte {
	if c == '\n' || c == '\r' {
		return c
	}
	return ' '
}

// bareRedirect matches a bpf_redirect() call (not bpf_redirect_map).
var bareRedirect = regexp.MustCompile(`\bbpf_redirect\s*\(`)

// funcStart matches the first line of a function definition at column 0
// and captures its name.
var funcStart = regexp.MustCompile(`^[A-Za-z_][^;]*?\b([A-Za-z_]\w*)\s*\([^;]*$`)

// blockComment matches a C block comment.
var blockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)

// TestXDPRedirectsGoThroughHelper enforces the invariant documented in
// src/core/xdp_redirect.h: every XDP redirect of the main program goes
// through xdp_redirect_dev (xdp_redirect_dev_frame), so that in native xdp-mode BUM a redirect to a
// device the BUM devmaps send to carries the same devmap egress program as
// the BUM copies. A bare bpf_redirect there would make a whole NAPI poll's
// BUM copies to that device skip the program. Only the helper itself, the
// TC clone encapsulation and the TC send of a redirect XDP handed over (no
// devmap bulk queues in TC) may call it.
func TestXDPRedirectsGoThroughHelper(t *testing.T) {
	root := filepath.Join("..", "..", "src")
	exempt := map[string]string{ // file -> the one function allowed
		"core/xdp_redirect.h": "xdp_redirect_dev_frame",
		"l2vpn/tc_bum.h":      "tc_do_single_pe_encap_impl",
		"l2vpn/tc_prog.c":     "tc_send_handed_redirect",
	}
	var sites []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if ext := filepath.Ext(path); ext != ".c" && ext != ".h" {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		allowed := exempt[filepath.ToSlash(rel)]
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		// Blank block comments out, keeping their newlines.
		src := blockComment.ReplaceAllStringFunc(string(data), func(c string) string {
			return strings.Repeat("\n", strings.Count(c, "\n"))
		})
		fn := ""
		for i, line := range strings.Split(src, "\n") {
			code, _, _ := strings.Cut(line, "//")
			if m := funcStart.FindStringSubmatch(code); m != nil {
				fn = m[1]
			}
			if bareRedirect.MatchString(code) && (allowed == "" || fn != allowed) {
				sites = append(sites, filepath.ToSlash(path)+":"+strconv.Itoa(i+1)+" ("+fn+")")
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(sites) > 0 {
		t.Errorf("bare bpf_redirect in XDP code (use xdp_redirect_dev): %v", sites)
	}
}
