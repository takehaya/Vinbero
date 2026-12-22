package auth

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

const sentinelSecret = "SUPER_SECRET_MD5_KEY_999"

func writeSecretFile(t *testing.T, dir, name, content string, perm os.FileMode) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}
	if err := os.Chmod(p, perm); err != nil {
		t.Fatalf("chmod secret file: %v", err)
	}
	return p
}

func TestParseAuthRef(t *testing.T) {
	valid := []struct {
		raw    string
		scheme string
		target string
	}{
		{"file:/etc/vinbero/md5.key", "file", "/etc/vinbero/md5.key"},
		{"env:BGP_MD5_KEY", "env", "BGP_MD5_KEY"},
		{"env:_KEY_1", "env", "_KEY_1"},
	}
	for _, tc := range valid {
		ref, err := ParseAuthRef(tc.raw)
		if err != nil {
			t.Fatalf("ParseAuthRef(%q): unexpected error: %v", tc.raw, err)
		}
		if ref.Scheme() != tc.scheme || ref.Target() != tc.target || ref.String() != tc.raw {
			t.Fatalf("ParseAuthRef(%q) = (%q, %q, %q)", tc.raw, ref.Scheme(), ref.Target(), ref.String())
		}
	}

	invalid := []string{
		"",
		"raw-secret-password",
		"file:relative/path.key",
		"file:",
		"env:",
		"env:1BAD",
		"env:BAD-NAME",
		"http://example.com/secret",
		"file:/tmp/has\x00nul",
	}
	for _, raw := range invalid {
		if _, err := ParseAuthRef(raw); err == nil {
			t.Errorf("ParseAuthRef(%q): expected error, got nil", raw)
		}
	}
}

func TestResolveFileAndSecurityChecks(t *testing.T) {
	dir := t.TempDir()

	// Valid 0600 file with trailing \n and \r\n.
	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{"lf", sentinelSecret + "\n", sentinelSecret},
		{"crlf", sentinelSecret + "\r\n", sentinelSecret},
		{"raw", sentinelSecret, sentinelSecret},
		{"two_lf", sentinelSecret + "\n\n", sentinelSecret + "\n"},
	} {
		p := writeSecretFile(t, dir, tc.name+".key", tc.content, 0o600)
		sec, err := Resolve(AuthRef("file:" + p))
		if err != nil {
			t.Fatalf("%s: Resolve failed: %v", tc.name, err)
		}
		if got := sec.StringValue(); got != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, got, tc.want)
		}
		// Secret redaction checks.
		if sec.String() != redactedString || fmt.Sprintf("%v", sec) != redactedString || fmt.Sprintf("%#v", sec) != redactedString {
			t.Fatalf("%s: secret leaked via formatting", tc.name)
		}
		rawJSON, err := json.Marshal(sec)
		if err != nil {
			t.Fatalf("json.Marshal(sec): %v", err)
		}
		if strings.Contains(string(rawJSON), sentinelSecret) {
			t.Fatalf("secret leaked in JSON: %s", string(rawJSON))
		}
		backing := sec.Bytes()
		sec.Zero()
		for i, b := range backing {
			if b != 0 {
				t.Fatalf("Zero() did not clear byte %d", i)
			}
		}
	}

	// Reject 0644 (group/other readable).
	p0644 := writeSecretFile(t, dir, "world.key", sentinelSecret, 0o644)
	if _, err := Resolve(AuthRef("file:" + p0644)); err == nil {
		t.Fatal("expected error for 0644 secret file, got nil")
	}

	// Reject 0640 (group readable).
	p0640 := writeSecretFile(t, dir, "group.key", sentinelSecret, 0o640)
	if _, err := Resolve(AuthRef("file:" + p0640)); err == nil {
		t.Fatal("expected error for 0640 secret file, got nil")
	}

	// Reject symlink even when target is 0600.
	pTarget := writeSecretFile(t, dir, "target.key", sentinelSecret, 0o600)
	pLink := filepath.Join(dir, "link.key")
	if err := os.Symlink(pTarget, pLink); err != nil {
		t.Fatalf("symlink: %v", err)
	}
	if _, err := Resolve(AuthRef("file:" + pLink)); err == nil {
		t.Fatal("expected error for symlink secret file, got nil")
	}

	// Reject non-regular file (directory and FIFO).
	if _, err := Resolve(AuthRef("file:" + dir)); err == nil {
		t.Fatal("expected error for directory path, got nil")
	}
	fifo := filepath.Join(dir, "secret.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err == nil {
		if _, err := Resolve(AuthRef("file:" + fifo)); err == nil {
			t.Fatal("expected error for FIFO path, got nil")
		}
	}

	// Reject missing file.
	if _, err := Resolve(AuthRef("file:" + filepath.Join(dir, "missing.key"))); err == nil {
		t.Fatal("expected error for missing file, got nil")
	}

	// Reject empty / newline-only file.
	pEmpty := writeSecretFile(t, dir, "empty.key", "\n", 0o600)
	if _, err := Resolve(AuthRef("file:" + pEmpty)); err == nil {
		t.Fatal("expected error for empty secret file, got nil")
	}

	// Reject oversized MD5 password (>80 bytes).
	pLong := writeSecretFile(t, dir, "long.key", strings.Repeat("a", MaxMD5PasswordLen+1), 0o600)
	if _, err := ResolveMD5(AuthRef("file:" + pLong)); err == nil {
		t.Fatal("expected error for oversized MD5 secret, got nil")
	}

	// Reject intermediate directory symlink.
	realSub := filepath.Join(dir, "real")
	if err := os.Mkdir(realSub, 0o700); err != nil {
		t.Fatalf("mkdir real: %v", err)
	}
	_ = writeSecretFile(t, realSub, "nested.key", sentinelSecret, 0o600)
	symSub := filepath.Join(dir, "symdir")
	if err := os.Symlink(realSub, symSub); err != nil {
		t.Fatalf("symlink dir: %v", err)
	}
	if _, err := Resolve(AuthRef("file:" + filepath.Join(symSub, "nested.key"))); err == nil {
		t.Fatal("expected error for parent directory symlink, got nil")
	}
}

func TestResolveEnv(t *testing.T) {
	t.Setenv("VINBERO_TEST_MD5_KEY", sentinelSecret+"\n")
	sec, err := ResolveMD5(AuthRef("env:VINBERO_TEST_MD5_KEY"))
	if err != nil {
		t.Fatalf("ResolveMD5(env): %v", err)
	}
	defer sec.Zero()
	if sec.StringValue() != sentinelSecret {
		t.Fatalf("got %q, want %q", sec.StringValue(), sentinelSecret)
	}

	if _, err := Resolve(AuthRef("env:VINBERO_DEFINITELY_UNSET_VAR_XYZ")); err == nil {
		t.Fatal("expected error for unset env var, got nil")
	}

	t.Setenv("VINBERO_TEST_EMPTY_KEY", "\n")
	if _, err := Resolve(AuthRef("env:VINBERO_TEST_EMPTY_KEY")); err == nil {
		t.Fatal("expected error for empty env secret, got nil")
	}
}

func TestPeerAuthAndKeychainValidation(t *testing.T) {
	if err := (PeerAuth{Mode: AuthModeNone}).Validate(); err != nil {
		t.Fatalf("none: %v", err)
	}
	if err := (PeerAuth{Mode: AuthModeMD5, MD5PasswordRef: "file:/etc/vinbero/k"}).Validate(); err != nil {
		t.Fatalf("md5: %v", err)
	}
	if err := (PeerAuth{Mode: AuthModeMD5, MD5PasswordRef: "plain-secret"}).Validate(); err == nil {
		t.Fatal("expected error for raw md5 secret")
	}
	if err := (PeerAuth{Mode: AuthModeTCPAO, TcpAoKeychain: "kc1", TcpAoSendID: 1}).Validate(); err != nil {
		t.Fatalf("tcp_ao: %v", err)
	}
	if err := (PeerAuth{Mode: AuthModeTCPAO}).Validate(); err == nil {
		t.Fatal("expected error for tcp_ao without keychain")
	}

	kc := TcpAoKeychainSpec{
		Name: "kc1",
		Keys: []TcpAoKeySpec{
			{SendID: 1, ReceiveID: 1, Algorithm: TcpAoAlgorithmHMACSHA1, MasterKeyRef: "env:K1"},
			{SendID: 2, ReceiveID: 2, Algorithm: TcpAoAlgorithmAES128CMAC, MasterKeyRef: "env:K2"},
		},
	}
	if err := kc.Validate(); err != nil {
		t.Fatalf("valid keychain: %v", err)
	}
	if !kc.HasSendID(2) || kc.HasSendID(3) {
		t.Fatal("HasSendID mismatch")
	}

	dup := TcpAoKeychainSpec{
		Name: "dup",
		Keys: []TcpAoKeySpec{
			{SendID: 1, ReceiveID: 1, Algorithm: TcpAoAlgorithmHMACSHA1, MasterKeyRef: "env:K1"},
			{SendID: 1, ReceiveID: 2, Algorithm: TcpAoAlgorithmHMACSHA1, MasterKeyRef: "env:K2"},
		},
	}
	if err := dup.Validate(); err == nil {
		t.Fatal("expected duplicate send_id error")
	}
}

func BenchmarkAuthRefResolve1000Peers(b *testing.B) {
	dir := b.TempDir()
	refs := make([]AuthRef, 1000)
	for i := range refs {
		p := filepath.Join(dir, fmt.Sprintf("peer-%04d.key", i))
		if err := os.WriteFile(p, []byte("peer-secret-key-0123456789\n"), 0o600); err != nil {
			b.Fatalf("write key %d: %v", i, err)
		}
		refs[i] = AuthRef("file:" + p)
	}

	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		for _, ref := range refs {
			sec, err := ResolveMD5(ref)
			if err != nil {
				b.Fatalf("resolve %s: %v", ref, err)
			}
			sec.Zero()
		}
	}
}
