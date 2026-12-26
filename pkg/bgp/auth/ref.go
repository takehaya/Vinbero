// Package auth implements secret-free authentication references (AuthRef) and
// fail-closed secret loading for BGP transport authentication (TCP-MD5 and
// TCP-AO).
//
// Raw key material must never be serialized to state files, RPC responses, or
// logs. Callers persist only AuthRef URIs ("file:/abs/path" or "env:VAR_NAME")
// and resolve them on demand into a *Secret whose buffer is zeroed immediately
// after handoff via Zero().
package auth

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

const (
	// MaxMD5PasswordLen matches Linux TCP_MD5SIG_MAXKEYLEN (80 bytes).
	MaxMD5PasswordLen = 80
	// MaxTcpAoKeyLen matches Linux TCP_AO_MAXKEYLEN (80 bytes).
	MaxTcpAoKeyLen     = 80
	maxSecretFileBytes = 4096
	redactedString     = "[REDACTED]"
)

type AuthMode string

const (
	AuthModeNone  AuthMode = "none"
	AuthModeMD5   AuthMode = "md5"
	AuthModeTCPAO AuthMode = "tcp_ao"
)

// ParseAuthMode parses an operator-supplied authentication mode string.
// Empty string normalizes to AuthModeNone.
func ParseAuthMode(raw string) (AuthMode, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", string(AuthModeNone):
		return AuthModeNone, nil
	case string(AuthModeMD5):
		return AuthModeMD5, nil
	case string(AuthModeTCPAO), "tcp-ao":
		return AuthModeTCPAO, nil
	default:
		return "", fmt.Errorf("unknown BGP auth mode %q (want none, md5, or tcp_ao)", raw)
	}
}

func (m AuthMode) Validate() error {
	switch m {
	case "", AuthModeNone, AuthModeMD5, AuthModeTCPAO:
		return nil
	default:
		return fmt.Errorf("unknown BGP auth mode %q", m)
	}
}

// Normalized returns AuthModeNone when m is empty, and m otherwise.
func (m AuthMode) Normalized() AuthMode {
	if m == "" {
		return AuthModeNone
	}
	return m
}

// TcpAoAlgorithm identifies the RFC 5926 / Linux TCP-AO MAC algorithm.
type TcpAoAlgorithm string

const (
	TcpAoAlgorithmHMACSHA1      TcpAoAlgorithm = "hmac-sha-1-96"
	TcpAoAlgorithmAES128CMAC    TcpAoAlgorithm = "aes-128-cmac-96"
	TcpAoAlgorithmHMACSHA256_96 TcpAoAlgorithm = "hmac-sha-256-96"
	TcpAoAlgorithmHMACSHA256128 TcpAoAlgorithm = "hmac-sha-256-128"
)

// ParseTcpAoAlgorithm parses a TCP-AO algorithm name, accepting common hyphen
// and underscore spellings.
func ParseTcpAoAlgorithm(raw string) (TcpAoAlgorithm, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "hmac-sha-1-96", "hmac-sha1-96", "hmac_sha1_96", "hmac_sha_1_96":
		return TcpAoAlgorithmHMACSHA1, nil
	case "aes-128-cmac-96", "aes_128_cmac_96":
		return TcpAoAlgorithmAES128CMAC, nil
	case "hmac-sha-256-96", "hmac-sha256-96", "hmac_sha256_96", "hmac_sha_256_96":
		return TcpAoAlgorithmHMACSHA256_96, nil
	case "hmac-sha-256-128", "hmac-sha256-128", "hmac_sha256_128", "hmac_sha_256_128":
		return TcpAoAlgorithmHMACSHA256128, nil
	default:
		return "", fmt.Errorf("unsupported TCP-AO algorithm %q (want hmac-sha-1-96, aes-128-cmac-96, hmac-sha-256-96, or hmac-sha-256-128)", raw)
	}
}

func (a TcpAoAlgorithm) Validate() error {
	_, err := ParseTcpAoAlgorithm(string(a))
	return err
}

// AuthRef is a typed URI referencing a secret stored outside Vinbero state:
// either "file:/absolute/path" or "env:ENV_VAR_NAME". Its String() returns only
// the URI reference and never resolved secret bytes.
type AuthRef string

// ParseAuthRef validates and returns an AuthRef. Inline raw passwords are
// rejected; only "file:/abs/path" and "env:VAR_NAME" are accepted.
func ParseAuthRef(raw string) (AuthRef, error) {
	ref := AuthRef(raw)
	if err := ref.Validate(); err != nil {
		return "", err
	}
	return ref, nil
}

func (r AuthRef) IsEmpty() bool {
	return string(r) == ""
}

// Scheme returns "file", "env", or "" if unrecognized.
func (r AuthRef) Scheme() string {
	s := string(r)
	if strings.HasPrefix(s, "file:") {
		return "file"
	}
	if strings.HasPrefix(s, "env:") {
		return "env"
	}
	return ""
}

// Target returns the path (for file:) or variable name (for env:).
func (r AuthRef) Target() string {
	s := string(r)
	if p, ok := strings.CutPrefix(s, "file:"); ok {
		return p
	}
	if v, ok := strings.CutPrefix(s, "env:"); ok {
		return v
	}
	return ""
}

func (r AuthRef) String() string {
	return string(r)
}

func (r AuthRef) Validate() error {
	s := string(r)
	if s == "" {
		return errors.New("auth ref must not be empty")
	}
	if strings.ContainsRune(s, 0) {
		return errors.New("auth ref must not contain NUL bytes")
	}
	if path, ok := strings.CutPrefix(s, "file:"); ok {
		if path == "" || !filepath.IsAbs(path) {
			return fmt.Errorf("auth ref %q: file path must be absolute", s)
		}
		return nil
	}
	if name, ok := strings.CutPrefix(s, "env:"); ok {
		if !isValidEnvName(name) {
			return fmt.Errorf("auth ref %q: invalid environment variable name %q", s, name)
		}
		return nil
	}
	return errors.New("auth ref must use scheme \"file:/path\" or \"env:VAR_NAME\" (raw secrets are not permitted)")
}

func isValidEnvName(name string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if !isLetter && !isDigit {
			return false
		}
	}
	return true
}

// Secret holds resolved key bytes with redaction guards on String, GoString,
// MarshalText, and MarshalJSON so raw secrets cannot leak through formatting,
// JSON encoding, or structured logs. Always call Zero() via defer immediately
// after handing the bytes off to the kernel / GoBGP.
type Secret struct {
	raw []byte
}

// Bytes returns the underlying secret byte slice. Callers must not retain it
// past Zero().
func (s *Secret) Bytes() []byte {
	if s == nil {
		return nil
	}
	return s.raw
}

// StringValue returns the secret as a Go string for APIs that require string
// parameters (e.g. GoBGP PeerConf.AuthPassword). Never log or return this value.
func (s *Secret) StringValue() string {
	if s == nil {
		return ""
	}
	return string(s.raw)
}

// Zero overwrites the backing buffer in place and clears the reference.
func (s *Secret) Zero() {
	if s == nil {
		return
	}
	clear(s.raw)
	s.raw = nil
}

func (s *Secret) String() string { return redactedString }

func (s *Secret) GoString() string { return redactedString }

func (s *Secret) MarshalText() ([]byte, error) { return []byte(redactedString), nil }

func (s *Secret) MarshalJSON() ([]byte, error) { return []byte(`"` + redactedString + `"`), nil }

type PeerAuth struct {
	Mode           AuthMode
	MD5PasswordRef AuthRef
	TcpAoKeychain  string
	TcpAoSendID    uint8
}

func (a PeerAuth) IsConfigured() bool {
	m := a.Mode.Normalized()
	return m == AuthModeMD5 || m == AuthModeTCPAO
}

// Validate checks internal consistency of PeerAuth without reading external secrets.
// A send ID without TCP-AO is accepted for compatibility. The session warns
// and ignores it. It neither enables TCP-AO nor selects a key from a group.
func (a PeerAuth) Validate() error {
	mode := a.Mode.Normalized()
	switch mode {
	case AuthModeNone:
		if !a.MD5PasswordRef.IsEmpty() {
			return errors.New("md5_password_ref cannot be set when auth mode is none")
		}
		if a.TcpAoKeychain != "" {
			return errors.New("tcp_ao_keychain cannot be set when auth mode is none")
		}
		return nil
	case AuthModeMD5:
		if a.TcpAoKeychain != "" {
			return errors.New("tcp_ao_keychain cannot be set when auth mode is md5")
		}
		if err := a.MD5PasswordRef.Validate(); err != nil {
			return fmt.Errorf("md5_password_ref: %w", err)
		}
		return nil
	case AuthModeTCPAO:
		if !a.MD5PasswordRef.IsEmpty() {
			return errors.New("md5_password_ref cannot be set when auth mode is tcp_ao")
		}
		if strings.TrimSpace(a.TcpAoKeychain) == "" {
			return errors.New("tcp_ao_keychain is required when auth mode is tcp_ao")
		}
		return nil
	default:
		return fmt.Errorf("unknown BGP auth mode %q", a.Mode)
	}
}

// ValidateMemberGroupAuth checks that a peer's own authentication settings do
// not conflict with its PeerGroup's authentication settings when GoBGP merges
// them via OverwriteNeighborConfigWithPeerGroup.
func ValidateMemberGroupAuth(memberLabel string, memberAuth, groupAuth PeerAuth) error {
	mMode := memberAuth.Mode.Normalized()
	gMode := groupAuth.Mode.Normalized()
	if mMode == AuthModeNone || gMode == AuthModeNone {
		return nil
	}
	if mMode != gMode {
		return fmt.Errorf("member %s uses %s auth which conflicts with peer group %s auth",
			memberLabel, mMode, gMode)
	}
	if mMode == AuthModeTCPAO && memberAuth.TcpAoSendID == 0 && groupAuth.TcpAoSendID != 0 {
		return fmt.Errorf("member %s uses tcp_ao send_id=0 on keychain %q which conflicts with peer group send_id=%d on keychain %q",
			memberLabel, memberAuth.TcpAoKeychain, groupAuth.TcpAoSendID, groupAuth.TcpAoKeychain)
	}
	return nil
}

type TcpAoKeySpec struct {
	SendID            uint8
	ReceiveID         uint8
	Algorithm         TcpAoAlgorithm
	MasterKeyRef      AuthRef
	ExcludeTCPOptions bool
}

func (k TcpAoKeySpec) Validate() error {
	if err := k.Algorithm.Validate(); err != nil {
		return err
	}
	if err := k.MasterKeyRef.Validate(); err != nil {
		return fmt.Errorf("master_key_ref: %w", err)
	}
	return nil
}

type TcpAoKeychainSpec struct {
	Name string
	Keys []TcpAoKeySpec
}

// Validate enforces keychain naming, key uniqueness (both SendID and ReceiveID
// must be unique within a keychain, matching GoBGP/Linux TCP-AO rules), and
// valid algorithm/AuthRef entries.
func (kc TcpAoKeychainSpec) Validate() error {
	if strings.TrimSpace(kc.Name) == "" {
		return errors.New("tcp-ao keychain name is required")
	}
	if len(kc.Keys) == 0 {
		return fmt.Errorf("tcp-ao keychain %q must contain at least one key", kc.Name)
	}
	sendIDs := make(map[uint8]struct{}, len(kc.Keys))
	recvIDs := make(map[uint8]struct{}, len(kc.Keys))
	for i, k := range kc.Keys {
		if err := k.Validate(); err != nil {
			return fmt.Errorf("tcp-ao keychain %q key[%d]: %w", kc.Name, i, err)
		}
		if _, dup := sendIDs[k.SendID]; dup {
			return fmt.Errorf("tcp-ao keychain %q: duplicate send_id %d", kc.Name, k.SendID)
		}
		if _, dup := recvIDs[k.ReceiveID]; dup {
			return fmt.Errorf("tcp-ao keychain %q: duplicate receive_id %d", kc.Name, k.ReceiveID)
		}
		sendIDs[k.SendID] = struct{}{}
		recvIDs[k.ReceiveID] = struct{}{}
	}
	return nil
}

func (kc TcpAoKeychainSpec) HasSendID(sendID uint8) bool {
	for _, k := range kc.Keys {
		if k.SendID == sendID {
			return true
		}
	}
	return false
}

// Resolve loads the secret referenced by ref and returns it wrapped in a
// *Secret. Callers must call sec.Zero() immediately after use.
//
// For file: references, Resolve verifies via os.Lstat (and re-checks on the
// opened descriptor with O_NOFOLLOW) that the target is a regular file (not a
// symlink), has no group or other permission bits (mode & 0o077 == 0), and is
// owned by root (uid 0) or the current effective UID.
//
// A single trailing "\r\n" or "\n" is trimmed; empty values are rejected.
func Resolve(ref AuthRef) (*Secret, error) {
	if err := ref.Validate(); err != nil {
		return nil, err
	}
	switch ref.Scheme() {
	case "file":
		return resolveFile(ref.Target())
	case "env":
		return resolveEnv(ref.Target())
	default:
		return nil, fmt.Errorf("unsupported auth ref scheme in %q", ref.String())
	}
}

// ResolveMD5 resolves a TCP-MD5 password reference and enforces Linux's
// 80-byte maximum key length.
func ResolveMD5(ref AuthRef) (*Secret, error) {
	sec, err := Resolve(ref)
	if err != nil {
		return nil, err
	}
	if len(sec.raw) > MaxMD5PasswordLen {
		n := len(sec.raw)
		sec.Zero()
		return nil, fmt.Errorf("auth ref %s: TCP-MD5 password length %d exceeds maximum %d bytes", ref.String(), n, MaxMD5PasswordLen)
	}
	return sec, nil
}

// ResolveTcpAoKey resolves a TCP-AO master key reference and enforces Linux's
// 80-byte maximum key length.
func ResolveTcpAoKey(ref AuthRef) (*Secret, error) {
	sec, err := Resolve(ref)
	if err != nil {
		return nil, err
	}
	if len(sec.raw) > MaxTcpAoKeyLen {
		n := len(sec.raw)
		sec.Zero()
		return nil, fmt.Errorf("auth ref %s: TCP-AO master key length %d exceeds maximum %d bytes", ref.String(), n, MaxTcpAoKeyLen)
	}
	return sec, nil
}

func resolveEnv(name string) (*Secret, error) {
	val, ok := os.LookupEnv(name)
	if !ok {
		return nil, fmt.Errorf("auth ref env:%s: environment variable is not set", name)
	}
	raw := trimSingleTrailingNewline([]byte(val))
	if len(raw) == 0 {
		clear(raw)
		return nil, fmt.Errorf("auth ref env:%s: secret value is empty", name)
	}
	return &Secret{raw: raw}, nil
}

func resolveFile(path string) (*Secret, error) {
	cleanPath := filepath.Clean(path)
	fd, err := unix.Openat2(unix.AT_FDCWD, cleanPath, &unix.OpenHow{
		Flags:   unix.O_RDONLY | unix.O_NONBLOCK | unix.O_CLOEXEC,
		Resolve: unix.RESOLVE_NO_SYMLINKS,
	})
	if err != nil {
		if errors.Is(err, unix.ELOOP) {
			return nil, fmt.Errorf("auth ref file:%s: symlinks are not allowed: %w", path, err)
		}
		return nil, fmt.Errorf("auth ref file:%s: open: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), cleanPath)
	defer func() { _ = f.Close() }()

	ffi, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("auth ref file:%s: fstat: %w", path, err)
	}
	if err := checkSecretFileInfo(path, ffi); err != nil {
		return nil, err
	}
	return readSecretFromFile(path, f)
}

func checkSecretFileInfo(path string, fi os.FileInfo) error {
	mode := fi.Mode()
	if mode&os.ModeSymlink != 0 {
		return fmt.Errorf("auth ref file:%s: symlinks are not allowed", path)
	}
	if !mode.IsRegular() {
		return fmt.Errorf("auth ref file:%s: must be a regular file", path)
	}
	if perm := mode.Perm(); perm&0o077 != 0 {
		return fmt.Errorf("auth ref file:%s: insecure permissions %#04o (group/other bits must be 0, e.g. 0600)", path, perm)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("auth ref file:%s: unable to verify file ownership", path)
	}
	euid := os.Geteuid()
	if st.Uid != 0 && int(st.Uid) != euid {
		return fmt.Errorf("auth ref file:%s: owned by uid %d (must be root or effective uid %d)", path, st.Uid, euid)
	}
	return nil
}

func readSecretFromFile(path string, f *os.File) (*Secret, error) {
	var stackBuf [256]byte
	buf := stackBuf[:]
	n, err := readAllBounded(f, &buf, maxSecretFileBytes)
	defer clear(buf)
	if err != nil {
		return nil, fmt.Errorf("auth ref file:%s: %w", path, err)
	}
	trimmed := trimSingleTrailingNewline(buf[:n])
	if len(trimmed) == 0 {
		return nil, fmt.Errorf("auth ref file:%s: secret value is empty", path)
	}
	out := make([]byte, len(trimmed))
	copy(out, trimmed)
	return &Secret{raw: out}, nil
}

func readAllBounded(r io.Reader, buf *[]byte, limit int) (int, error) {
	total := 0
	for {
		if total == len(*buf) {
			if total > limit {
				return 0, fmt.Errorf("secret file exceeds maximum size of %d bytes", limit)
			}
			nextCap := min(len(*buf)*2, limit+1)
			grown := make([]byte, nextCap)
			copy(grown, (*buf)[:total])
			clear(*buf)
			*buf = grown
		}
		n, err := r.Read((*buf)[total:])
		total += n
		if total > limit {
			return 0, fmt.Errorf("secret file exceeds maximum size of %d bytes", limit)
		}
		if errors.Is(err, io.EOF) {
			return total, nil
		}
		if err != nil {
			return 0, err
		}
	}
}

func trimSingleTrailingNewline(b []byte) []byte {
	if bytes.HasSuffix(b, []byte("\r\n")) {
		return b[:len(b)-2]
	}
	if bytes.HasSuffix(b, []byte("\n")) {
		return b[:len(b)-1]
	}
	return b
}
