package gobgp

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/auth"
	"github.com/takehaya/vinbero/pkg/netresource"
)

func TestPeerOps_CRUD_SoftUpdate_EnableDisable_Reset(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	port1, port2 := freePort(t), freePort(t)
	s1 := NewSession(zap.NewNop())
	s2 := NewSession(zap.NewNop())
	if err := s1.Start(ctx, bgp.GlobalConfig{LocalASN: 65101, RouterID: "192.0.2.1", ListenPort: port1, DeferListen: true}); err != nil {
		t.Fatalf("s1.Start: %v", err)
	}
	defer func() { _ = s1.Stop(context.Background()) }()
	if err := s2.Start(ctx, bgp.GlobalConfig{LocalASN: 65102, RouterID: "192.0.2.2", ListenPort: port2, DeferListen: true}); err != nil {
		t.Fatalf("s2.Start: %v", err)
	}
	defer func() { _ = s2.Stop(context.Background()) }()

	p1 := bgp.PeerConfig{
		Neighbor:        "127.0.0.1",
		PeerASN:         65102,
		Description:     "initial-desc",
		RemotePort:      uint16(port2),
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 1,
		Families:        []bgp.Family{bgp.FamilyIPv6Unicast},
	}
	p2 := bgp.PeerConfig{
		Neighbor:        "127.0.0.1",
		PeerASN:         65101,
		Description:     "passive-peer",
		Passive:         true,
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		ConnectRetrySec: 1,
		Families:        []bgp.Family{bgp.FamilyIPv6Unicast},
	}
	if err := s2.AddPeer(ctx, p2); err != nil {
		t.Fatalf("s2.AddPeer: %v", err)
	}
	if err := s2.StartListening(ctx); err != nil {
		t.Fatalf("s2.StartListening: %v", err)
	}
	if err := s1.AddPeer(ctx, p1); err != nil {
		t.Fatalf("s1.AddPeer: %v", err)
	}
	if err := s1.StartListening(ctx); err != nil {
		t.Fatalf("s1.StartListening: %v", err)
	}

	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)

	before, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("s1.GetPeer: %v", err)
	}
	if before.Description != "initial-desc" || before.Flops != 0 {
		t.Fatalf("before = %+v", before)
	}
	if before.BfdEnabled || before.BfdState != nil {
		t.Fatalf("non-BFD peer should have BfdEnabled=false and BfdState=nil, got enabled=%v state=%+v", before.BfdEnabled, before.BfdState)
	}
	if before.AdminDown || before.AdminState != "up" {
		t.Fatalf("expected active peer AdminDown=false AdminState=up, got down=%v state=%q", before.AdminDown, before.AdminState)
	}

	// Description-only UpdatePeer must be hitless (NeedsSoftResetIn=false, no flop).
	p1.Description = "updated-desc"
	res, err := s1.UpdatePeer(ctx, p1, false)
	if err != nil {
		t.Fatalf("s1.UpdatePeer: %v", err)
	}
	if res.NeedsSoftResetIn {
		t.Fatal("description-only UpdatePeer returned NeedsSoftResetIn=true")
	}
	after, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("s1.GetPeer after update: %v", err)
	}
	if after.Description != "updated-desc" || after.SessionState != "established" || after.Flops != before.Flops {
		t.Fatalf("after soft update: state=%s desc=%q flops=%d (before=%d)", after.SessionState, after.Description, after.Flops, before.Flops)
	}

	// Soft reset in/out/both succeeds on established session.
	for _, dir := range []bgp.ResetDirection{bgp.ResetSoftIn, bgp.ResetSoftOut, bgp.ResetSoftBoth} {
		if err := s1.ResetPeer(ctx, "127.0.0.1", dir, ""); err != nil {
			t.Fatalf("ResetPeer(dir=%d): %v", dir, err)
		}
	}

	// DisablePeer tears down session; EnablePeer brings it back.
	if err := s1.DisablePeer(ctx, "127.0.0.1", "maintenance"); err != nil {
		t.Fatalf("DisablePeer: %v", err)
	}
	waitPeerState(t, s1, "127.0.0.1", "idle", 5*time.Second)
	disabledSt, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("GetPeer while disabled: %v", err)
	}
	if !disabledSt.AdminDown || disabledSt.AdminState != "down" {
		t.Fatalf("disabled peer expected AdminDown=true AdminState=down, got down=%v state=%q", disabledSt.AdminDown, disabledSt.AdminState)
	}
	if err := s1.EnablePeer(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("EnablePeer: %v", err)
	}
	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)
	enabledSt, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("GetPeer after enable: %v", err)
	}
	if enabledSt.AdminDown || enabledSt.AdminState != "up" {
		t.Fatalf("re-enabled peer expected AdminDown=false AdminState=up, got down=%v state=%q", enabledSt.AdminDown, enabledSt.AdminState)
	}

	// Peer added with AdminDown=true transitions to AdminDown=false once enabled.
	if err := s1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:  "198.51.100.250",
		PeerASN:   65199,
		AdminDown: true,
		Families:  []bgp.Family{bgp.FamilyIPv6Unicast},
	}); err != nil {
		t.Fatalf("AddPeer admin-down: %v", err)
	}
	stDown, err := s1.GetPeer(ctx, "198.51.100.250")
	if err != nil {
		t.Fatalf("GetPeer admin-down: %v", err)
	}
	if !stDown.AdminDown || stDown.AdminState != "down" {
		t.Fatalf("initially admin-down peer got down=%v state=%q", stDown.AdminDown, stDown.AdminState)
	}
	if err := s1.EnablePeer(ctx, "198.51.100.250"); err != nil {
		t.Fatalf("EnablePeer admin-down: %v", err)
	}
	stUp, err := s1.GetPeer(ctx, "198.51.100.250")
	if err != nil {
		t.Fatalf("GetPeer after enabling admin-down peer: %v", err)
	}
	if stUp.AdminDown || stUp.AdminState != "up" {
		t.Fatalf("enabled initially-down peer expected AdminDown=false AdminState=up, got down=%v state=%q", stUp.AdminDown, stUp.AdminState)
	}
	if err := s1.DeletePeer(ctx, "198.51.100.250"); err != nil {
		t.Fatalf("DeletePeer admin-down: %v", err)
	}

	// Non-canonical IPv6 lookup/lifecycle + omitted Families with AddPathsReceive=true.
	if err := s1.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "2001:0db8::0002",
		PeerASN:         65198,
		AddPathsReceive: true,
	}); err != nil {
		t.Fatalf("AddPeer noncanonical IPv6: %v", err)
	}
	stV6, err := s1.GetPeer(ctx, "2001:0db8::0002")
	if err != nil {
		t.Fatalf("GetPeer noncanonical IPv6: %v", err)
	}
	if !stV6.AddPathsReceive {
		t.Fatalf("omitted Families with AddPathsReceive=true got AddPathsReceive=false (families=%v)", stV6.Families)
	}
	if err := s1.DisablePeer(ctx, "2001:0db8::0002", ""); err != nil {
		t.Fatalf("DisablePeer noncanonical IPv6: %v", err)
	}
	if err := s1.EnablePeer(ctx, "2001:0db8::0002"); err != nil {
		t.Fatalf("EnablePeer noncanonical IPv6: %v", err)
	}
	if err := s1.DeletePeer(ctx, "2001:0db8::0002"); err != nil {
		t.Fatalf("DeletePeer noncanonical IPv6: %v", err)
	}

	// PeerStatuses returns full slice without error.
	all, err := s1.PeerStatuses(ctx)
	if err != nil || len(all) != 1 {
		t.Fatalf("PeerStatuses = (%d, %v), want 1", len(all), err)
	}

	// DeletePeer removes neighbor cleanly.
	if err := s1.DeletePeer(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("DeletePeer: %v", err)
	}
	if _, err := s1.GetPeer(ctx, "127.0.0.1"); !errors.Is(err, bgp.ErrPeerNotFound) {
		t.Fatalf("GetPeer after delete: err=%v, want ErrPeerNotFound", err)
	}

	// Peer added with AdminDown=true, enabled via EnablePeer, then updated
	// (description-only, AdminDown=false) must stay established with zero flops.
	p1Down := p1
	p1Down.AdminDown = true
	p1Down.Description = "started-down"
	if err := s1.AddPeer(ctx, p1Down); err != nil {
		t.Fatalf("s1.AddPeer(AdminDown=true): %v", err)
	}
	if err := s1.EnablePeer(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("s1.EnablePeer: %v", err)
	}
	waitPeerState(t, s1, "127.0.0.1", "established", 10*time.Second)
	preUpd, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("GetPeer before hitless update: %v", err)
	}
	p1Up := p1Down
	p1Up.AdminDown = false
	p1Up.Description = "enabled-updated-desc"
	if _, err := s1.UpdatePeer(ctx, p1Up, false); err != nil {
		t.Fatalf("UpdatePeer after EnablePeer: %v", err)
	}
	postUpd, err := s1.GetPeer(ctx, "127.0.0.1")
	if err != nil {
		t.Fatalf("GetPeer after hitless update: %v", err)
	}
	if postUpd.SessionState != "established" || postUpd.Flops != preUpd.Flops || postUpd.AdminDown {
		t.Fatalf("description-only UpdatePeer after EnablePeer bounced session: state=%s flops=%d (before=%d) adminDown=%v",
			postUpd.SessionState, postUpd.Flops, preUpd.Flops, postUpd.AdminDown)
	}
	if err := s1.DeletePeer(ctx, "127.0.0.1"); err != nil {
		t.Fatalf("DeletePeer final: %v", err)
	}
}

func TestAuth_ProbeTCPMD5AndTCPAO(t *testing.T) {
	if err := ProbeTCPMD5(); err != nil {
		if !errors.Is(err, bgp.ErrTCPMD5Unsupported) {
			t.Fatalf("ProbeTCPMD5 returned unexpected error type: %v", err)
		}
		t.Logf("ProbeTCPMD5 unsupported on this kernel: %v", err)
	} else {
		t.Log("ProbeTCPMD5: supported")
	}

	if err := ProbeTCPAO(); err != nil {
		if !errors.Is(err, bgp.ErrTCPAOUnsupported) {
			t.Fatalf("ProbeTCPAO returned unexpected error type: %v", err)
		}
		t.Logf("ProbeTCPAO unsupported on this kernel (expected ErrTCPAOUnsupported): %v", err)
	} else {
		t.Log("ProbeTCPAO: supported")
	}
}

func TestTcpAo_KeychainLifecycle(t *testing.T) {
	ctx := context.Background()
	s := NewSession(zap.NewNop())
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65110, RouterID: "192.0.2.10", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = s.Stop(ctx) }()

	dir := t.TempDir()
	k1 := filepath.Join(dir, "k1.key")
	k2 := filepath.Join(dir, "k2.key")
	if err := os.WriteFile(k1, []byte("ao-master-key-one\n"), 0o600); err != nil {
		t.Fatalf("write k1: %v", err)
	}
	if err := os.WriteFile(k2, []byte("ao-master-key-two\n"), 0o600); err != nil {
		t.Fatalf("write k2: %v", err)
	}

	kc1 := auth.TcpAoKeychainSpec{
		Name: "kc-test",
		Keys: []auth.TcpAoKeySpec{
			{SendID: 1, ReceiveID: 1, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: auth.AuthRef("file:" + k1)},
		},
	}

	err := s.PutTcpAoKeychain(ctx, kc1)
	if err != nil {
		if errors.Is(err, bgp.ErrTCPAOUnsupported) {
			t.Logf("kernel lacks CONFIG_TCP_AO; PutTcpAoKeychain cleanly returned ErrTCPAOUnsupported: %v", err)
			return
		}
		t.Fatalf("PutTcpAoKeychain initial: %v", err)
	}

	// Hitless rotation step 1: add key 2 alongside key 1.
	kcBoth := auth.TcpAoKeychainSpec{
		Name: "kc-test",
		Keys: []auth.TcpAoKeySpec{
			{SendID: 1, ReceiveID: 1, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: auth.AuthRef("file:" + k1)},
			{SendID: 2, ReceiveID: 2, Algorithm: auth.TcpAoAlgorithmAES128CMAC, MasterKeyRef: auth.AuthRef("file:" + k2)},
		},
	}
	if err := s.PutTcpAoKeychain(ctx, kcBoth); err != nil {
		t.Fatalf("PutTcpAoKeychain add key 2: %v", err)
	}
	list, err := s.ListTcpAoKeychains(ctx)
	if err != nil || len(list) != 1 || len(list[0].Keys) != 2 {
		t.Fatalf("ListTcpAoKeychains = (%+v, %v), want 1 keychain with 2 keys", list, err)
	}

	// Hitless rotation step 2: retire key 1.
	kc2 := auth.TcpAoKeychainSpec{
		Name: "kc-test",
		Keys: []auth.TcpAoKeySpec{
			{SendID: 2, ReceiveID: 2, Algorithm: auth.TcpAoAlgorithmAES128CMAC, MasterKeyRef: auth.AuthRef("file:" + k2)},
		},
	}
	if err := s.PutTcpAoKeychain(ctx, kc2); err != nil {
		t.Fatalf("PutTcpAoKeychain retire key 1: %v", err)
	}
	if err := s.DeleteTcpAoKeychain(ctx, "kc-test"); err != nil {
		t.Fatalf("DeleteTcpAoKeychain: %v", err)
	}
}

func TestBfd_ConfigConversion(t *testing.T) {
	apiCfg, err := bfdConfigToAPI(&bgp.BfdPeerConfig{
		Enabled:    true,
		MinTxMs:    100,
		MinRxMs:    150,
		Multiplier: 3,
		Multihop:   true,
	})
	if err != nil {
		t.Fatalf("bfdConfigToAPI: %v", err)
	}
	if apiCfg.DesiredMinimumTxInterval != 100_000 || apiCfg.RequiredMinimumReceive != 150_000 || apiCfg.DetectionMultiplier != 3 || !apiCfg.Multihop {
		t.Fatalf("unexpected apiCfg: %+v", apiCfg)
	}
	rt := bfdConfigFromAPI(apiCfg)
	if rt == nil || rt.MinTxMs != 100 || rt.MinRxMs != 150 || rt.Multiplier != 3 || !rt.Multihop {
		t.Fatalf("round-trip mismatch: %+v", rt)
	}
	if _, err := bfdConfigToAPI(&bgp.BfdPeerConfig{Enabled: true, MinTxMs: maxBfdIntervalMs + 1}); err == nil {
		t.Fatal("expected overflow error for huge min_tx_ms")
	}
}

func waitPeerState(t *testing.T, s *Session, neighbor, want string, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		st, err := s.GetPeer(context.Background(), neighbor)
		if err == nil && st.SessionState == want {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	st, err := s.GetPeer(context.Background(), neighbor)
	t.Fatalf("peer %s did not reach state %q within %s (last=%q err=%v)", neighbor, want, timeout, st.SessionState, err)
}

// --- Privileged Linux netns Live Test (TCP-MD5, TCP-AO, Soft Update, BFD, State Restore) ---

type liveHelperCmd struct {
	Op              string                     `json:"op"`
	ASN             uint32                     `json:"asn,omitempty"`
	RouterID        string                     `json:"router_id,omitempty"`
	ListenPort      int32                      `json:"listen_port,omitempty"`
	DeferListen     bool                       `json:"defer_listen,omitempty"`
	Peer            *bgp.PeerConfig            `json:"peer,omitempty"`
	PeerGroup       *bgp.PeerGroupConfig       `json:"peer_group,omitempty"`
	DynamicNeighbor *bgp.DynamicNeighborConfig `json:"dynamic_neighbor,omitempty"`
	Policy          *bgp.RoutePolicy           `json:"policy,omitempty"`
	DoSoftResetIn   bool                       `json:"do_soft_reset_in,omitempty"`
	Neighbor        string                     `json:"neighbor,omitempty"`
	Keychain        *auth.TcpAoKeychainSpec    `json:"keychain,omitempty"`
	StatePath       string                     `json:"state_path,omitempty"`
	Family          bgp.Family                 `json:"family,omitempty"`
	Prefix          string                     `json:"prefix,omitempty"`
	NextHop         string                     `json:"next_hop,omitempty"`
	VPN             *bgp.VPNRoute              `json:"vpn,omitempty"`
	LogMessage      string                     `json:"log_message,omitempty"`
}

type liveHelperResp struct {
	Err              string             `json:"err,omitempty"`
	PeerStatus       *bgp.PeerStatus    `json:"peer_status,omitempty"`
	PeerStatuses     []bgp.PeerStatus   `json:"peer_statuses,omitempty"`
	NeedsSoftResetIn bool               `json:"needs_soft_reset_in,omitempty"`
	BfdPeers         []bgp.BfdPeerState `json:"bfd_peers,omitempty"`
	RestoredCount    int                `json:"restored_count,omitempty"`
	UnicastRoutes    []bgp.UnicastRoute `json:"unicast_routes,omitempty"`
	VPNRoutes        []bgp.VPNRoute     `json:"vpn_routes,omitempty"`
	LoggedPeers      []string           `json:"logged_peers,omitempty"`
}

// helperWarnLogs keeps the Session's warnings in the helper process so that
// the "logged_peers" op can report which peers a log message named.
var helperWarnLogs *observer.ObservedLogs

// newLiveHelperLogger logs the helper's Session to stderr, which
// startNetnsSpeaker keeps and prints when the test fails, and keeps its
// warnings in helperWarnLogs.
func newLiveHelperLogger() *zap.Logger {
	enc := zapcore.NewJSONEncoder(zap.NewDevelopmentEncoderConfig())
	stderr := zapcore.NewCore(enc, zapcore.Lock(os.Stderr), zapcore.DebugLevel)
	warnCore, logs := observer.New(zapcore.WarnLevel)
	helperWarnLogs = logs
	// The observer comes first, so that a warning is visible to
	// "logged_peers" by the time it shows in the kept stderr.
	return zap.New(zapcore.NewTee(warnCore, stderr))
}

// loggedPeers returns the "peer" field (or else the "peer_group" field) of
// each warning the helper's Session logged with msg, in order.
func loggedPeers(msg string) []string {
	if helperWarnLogs == nil {
		return nil
	}
	var peers []string
	for _, e := range helperWarnLogs.FilterMessage(msg).All() {
		if p, ok := e.ContextMap()["peer"].(string); ok {
			peers = append(peers, p)
		} else if g, ok := e.ContextMap()["peer_group"].(string); ok {
			peers = append(peers, g)
		}
	}
	return peers
}

// TestLivePeerHelperProcess runs inside an isolated Linux netns spawned by
// TestLivePeerAuthAndBFD. When run directly by `go test`, it returns at once.
func TestLivePeerHelperProcess(t *testing.T) {
	if os.Getenv("VINBERO_LIVE_PEER_HELPER") != "1" {
		return
	}
	sess := NewSession(newLiveHelperLogger())
	defer func() { _ = sess.Stop(context.Background()) }()

	enc := json.NewEncoder(os.Stdout)
	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		var cmd liveHelperCmd
		if err := json.Unmarshal(scanner.Bytes(), &cmd); err != nil {
			_ = enc.Encode(liveHelperResp{Err: err.Error()})
			continue
		}
		resp := handleLiveHelperCmd(sess, cmd)
		_ = enc.Encode(resp)
		if cmd.Op == "quit" {
			return
		}
	}
}

func handleLiveHelperCmd(sess *Session, cmd liveHelperCmd) liveHelperResp {
	ctx := context.Background()
	switch cmd.Op {
	case "start":
		err := sess.Start(ctx, bgp.GlobalConfig{
			LocalASN:    cmd.ASN,
			RouterID:    cmd.RouterID,
			ListenPort:  cmd.ListenPort,
			DeferListen: cmd.DeferListen,
		})
		return helperErrResp(err)
	case "put_keychain":
		return helperErrResp(sess.PutTcpAoKeychain(ctx, *cmd.Keychain))
	case "add_peer":
		return helperErrResp(sess.AddPeer(ctx, *cmd.Peer))
	case "update_peer":
		res, err := sess.UpdatePeer(ctx, *cmd.Peer, cmd.DoSoftResetIn)
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		return liveHelperResp{NeedsSoftResetIn: res.NeedsSoftResetIn}
	case "delete_peer":
		return helperErrResp(sess.DeletePeer(ctx, cmd.Neighbor))
	case "reset_peer":
		return helperErrResp(sess.ResetPeer(ctx, cmd.Neighbor, bgp.ResetSoftOut, ""))
	case "start_listening":
		return helperErrResp(sess.StartListening(ctx))
	case "get_peer":
		st, err := sess.GetPeer(ctx, cmd.Neighbor)
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		return liveHelperResp{PeerStatus: &st}
	case "list_bfd":
		list, err := sess.ListBfdPeers(ctx)
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		return liveHelperResp{BfdPeers: list}
	case "metrics_bfd":
		peers, err := sess.Peers(ctx)
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		for _, p := range peers {
			if p.Bfd != nil {
				return liveHelperResp{BfdPeers: []bgp.BfdPeerState{*p.Bfd}}
			}
		}
		return liveHelperResp{Err: "missing BFD state"}
	case "restore_runtime_peers":
		resMgr, err := netresource.NewResourceManager(cmd.StatePath, zap.NewNop())
		if err != nil {
			return liveHelperResp{Err: err.Error()}
		}
		saved := resMgr.RuntimeBgpPeers()
		for _, rec := range saved {
			pc := managedRecordToPeerConfig(rec)
			if err := sess.AddPeer(ctx, pc); err != nil {
				return liveHelperResp{Err: err.Error()}
			}
		}
		return liveHelperResp{RestoredCount: len(saved)}
	case "logged_peers":
		return liveHelperResp{LoggedPeers: loggedPeers(cmd.LogMessage)}
	case "quit":
		_ = sess.Stop(ctx)
		return liveHelperResp{}
	default:
		return handleExtendedLiveHelperCmd(ctx, sess, cmd)
	}
}

func helperErrResp(err error) liveHelperResp {
	if err != nil {
		return liveHelperResp{Err: err.Error()}
	}
	return liveHelperResp{}
}

func managedRecordToPeerConfig(rec netresource.ManagedBgpPeer) bgp.PeerConfig {
	fams := make([]bgp.Family, len(rec.Families))
	for i, f := range rec.Families {
		fams[i] = bgp.Family(f)
	}
	pc := bgp.PeerConfig{
		Neighbor:        rec.Neighbor,
		PeerASN:         rec.PeerASN,
		Description:     rec.Description,
		LocalAddress:    rec.LocalAddress,
		RemotePort:      rec.RemotePort,
		HoldTimeSec:     rec.HoldTimeSec,
		KeepaliveSec:    rec.KeepaliveSec,
		ConnectRetrySec: rec.ConnectRetrySec,
		Families:        fams,
		Passive:         rec.Passive,
		AddPathsReceive: rec.AddPathsReceive,
		EbgpMultihop:    rec.EbgpMultihop,
		AdminDown:       rec.AdminDown,
	}
	if rec.Auth != nil {
		pc.Auth = auth.PeerAuth{
			Mode:           auth.AuthMode(rec.Auth.Mode),
			MD5PasswordRef: auth.AuthRef(rec.Auth.MD5PasswordRef),
			TcpAoKeychain:  rec.Auth.TcpAoKeychain,
			TcpAoSendID:    rec.Auth.TcpAoSendID,
		}
	}
	if rec.Bfd != nil && rec.Bfd.Enabled {
		pc.Bfd = &bgp.BfdPeerConfig{
			Enabled:    true,
			MinTxMs:    rec.Bfd.MinTxMs,
			MinRxMs:    rec.Bfd.MinRxMs,
			Multiplier: rec.Bfd.Multiplier,
			Multihop:   rec.Bfd.Multihop,
		}
	}
	return pc
}

type netnsSpeaker struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout *bufio.Scanner
}

// helperStderrKeep bounds how much of a helper's stderr (the GoBGP and
// Session logs) is kept to print when a test fails.
const helperStderrKeep = 256 << 10

// tailBuffer keeps the last max bytes written to it.
type tailBuffer struct {
	mu        sync.Mutex
	max       int
	buf       []byte
	truncated bool
}

func (b *tailBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	if over := len(b.buf) - b.max; over > 0 {
		b.buf = append(b.buf[:0], b.buf[over:]...)
		b.truncated = true
	}
	return len(p), nil
}

func (b *tailBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.truncated {
		return "...(earlier output dropped)\n" + string(b.buf)
	}
	return string(b.buf)
}

func startNetnsSpeaker(t *testing.T, ns string) *netnsSpeaker {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatalf("os.Executable: %v", err)
	}
	cmd := exec.Command("ip", "netns", "exec", ns, exe, "-test.run=^TestLivePeerHelperProcess$")
	cmd.Env = append(os.Environ(), "VINBERO_LIVE_PEER_HELPER=1")
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatalf("stdin pipe: %v", err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatalf("stdout pipe: %v", err)
	}
	stderr := &tailBuffer{max: helperStderrKeep}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		t.Fatalf("start helper in %s: %v", ns, err)
	}
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	sp := &netnsSpeaker{cmd: cmd, stdin: stdin, stdout: sc}
	t.Cleanup(func() {
		sp.close()
		if t.Failed() {
			t.Logf("log of helper pid %d in netns %s:\n%s", cmd.Process.Pid, ns, stderr.String())
		}
	})
	return sp
}

func (s *netnsSpeaker) call(t *testing.T, cmd liveHelperCmd) liveHelperResp {
	t.Helper()
	b, err := json.Marshal(cmd)
	if err != nil {
		t.Fatalf("marshal helper cmd: %v", err)
	}
	if _, err := s.stdin.Write(append(b, '\n')); err != nil {
		t.Fatalf("write helper cmd %s: %v", cmd.Op, err)
	}
	for s.stdout.Scan() {
		line := strings.TrimSpace(s.stdout.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var resp liveHelperResp
		if err := json.Unmarshal([]byte(line), &resp); err != nil {
			continue
		}
		return resp
	}
	t.Fatalf("helper EOF during %s (scan err=%v)", cmd.Op, s.stdout.Err())
	return liveHelperResp{}
}

func (s *netnsSpeaker) mustCall(t *testing.T, cmd liveHelperCmd) liveHelperResp {
	t.Helper()
	resp := s.call(t, cmd)
	if resp.Err != "" {
		t.Fatalf("helper op %s failed: %s", cmd.Op, resp.Err)
	}
	return resp
}

func (s *netnsSpeaker) close() {
	if s.cmd == nil {
		return
	}
	_, _ = s.stdin.Write([]byte("{\"op\":\"quit\"}\n"))
	_ = s.stdin.Close()
	done := make(chan struct{}, 1)
	go func() {
		_ = s.cmd.Wait()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		_ = s.cmd.Process.Kill()
		<-done
	}
	s.cmd = nil
}

func runIP(t *testing.T, args ...string) {
	t.Helper()
	out, err := exec.Command("ip", args...).CombinedOutput()
	if err != nil {
		t.Fatalf("ip %v failed: %v (%s)", args, err, string(out))
	}
}

func waitHelperPeerState(t *testing.T, sp *netnsSpeaker, neighbor, want string, timeout time.Duration) bgp.PeerStatus {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last bgp.PeerStatus
	for time.Now().Before(deadline) {
		resp := sp.call(t, liveHelperCmd{Op: "get_peer", Neighbor: neighbor})
		if resp.Err == "" && resp.PeerStatus != nil {
			last = *resp.PeerStatus
			if last.SessionState == want {
				return last
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatalf("peer %s did not reach %q within %s (last=%q)", neighbor, want, timeout, last.SessionState)
	return last
}

func waitHelperBfdState(t *testing.T, sp *netnsSpeaker, neighbor, want string, timeout time.Duration) bgp.BfdPeerState {
	t.Helper()
	deadline := time.Now().Add(timeout)
	var last string
	for time.Now().Before(deadline) {
		resp := sp.mustCall(t, liveHelperCmd{Op: "list_bfd"})
		for _, b := range resp.BfdPeers {
			if b.Neighbor == neighbor {
				last = b.SessionState
				if b.SessionState == want {
					return b
				}
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("BFD peer %s did not reach %q within %s (last=%q)", neighbor, want, timeout, last)
	return bgp.BfdPeerState{}
}

func TestLivePeerAuthAndBFD(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("requires root / CAP_NET_ADMIN for Linux netns live test")
	}

	suffix := fmt.Sprintf("%d", os.Getpid())
	ns1 := "vb-b1-ns1-" + suffix
	ns2 := "vb-b1-ns2-" + suffix
	veth1 := "vb1a-" + suffix
	veth2 := "vb1b-" + suffix
	if len(veth1) > 15 {
		veth1 = fmt.Sprintf("vb1a%d", os.Getpid()%100000)
		veth2 = fmt.Sprintf("vb1b%d", os.Getpid()%100000)
	}

	runIP(t, "netns", "add", ns1)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns1).Run() })
	runIP(t, "netns", "add", ns2)
	t.Cleanup(func() { _ = exec.Command("ip", "netns", "del", ns2).Run() })

	runIP(t, "link", "add", veth1, "type", "veth", "peer", "name", veth2)
	runIP(t, "link", "set", veth1, "netns", ns1)
	runIP(t, "link", "set", veth2, "netns", ns2)
	runIP(t, "-n", ns1, "link", "set", "lo", "up")
	runIP(t, "-n", ns2, "link", "set", "lo", "up")
	runIP(t, "-n", ns1, "addr", "add", "10.200.1.1/30", "dev", veth1)
	runIP(t, "-n", ns2, "addr", "add", "10.200.1.2/30", "dev", veth2)
	runIP(t, "-n", ns1, "link", "set", veth1, "up")
	runIP(t, "-n", ns2, "link", "set", veth2, "up")

	dir := t.TempDir()
	md5Good := filepath.Join(dir, "md5-good.key")
	md5Wrong := filepath.Join(dir, "md5-wrong.key")
	if err := os.WriteFile(md5Good, []byte("live-md5-secret-pass\n"), 0o600); err != nil {
		t.Fatalf("write md5Good: %v", err)
	}
	if err := os.WriteFile(md5Wrong, []byte("different-md5-secret\n"), 0o600); err != nil {
		t.Fatalf("write md5Wrong: %v", err)
	}

	// 1a. TCP-MD5 mismatch must NOT reach ESTABLISHED.
	t.Run("TCPMD5_MismatchStaysDown", func(t *testing.T) {
		if err := ProbeTCPMD5(); err != nil {
			t.Skipf("kernel lacks TCP-MD5: %v", err)
		}
		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65201, RouterID: "10.200.1.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65202, RouterID: "10.200.1.2", ListenPort: 179, DeferListen: true})

		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			Neighbor: "10.200.1.1", PeerASN: 65201, LocalAddress: "10.200.1.2", Passive: true,
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth: auth.PeerAuth{Mode: auth.AuthModeMD5, MD5PasswordRef: auth.AuthRef("file:" + md5Good)},
		}})
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})

		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &bgp.PeerConfig{
			Neighbor: "10.200.1.2", PeerASN: 65202, LocalAddress: "10.200.1.1",
			HoldTimeSec: 30, KeepaliveSec: 10, ConnectRetrySec: 1, Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth: auth.PeerAuth{Mode: auth.AuthModeMD5, MD5PasswordRef: auth.AuthRef("file:" + md5Wrong)},
		}})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})

		time.Sleep(1500 * time.Millisecond)
		st := sp1.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.200.1.2"}).PeerStatus
		if st.SessionState == "established" {
			t.Fatal("mismatched TCP-MD5 keys unexpectedly reached ESTABLISHED")
		}
		sp1.close()
		sp2.close()
	})

	// 1b. TCP-MD5 match -> ESTABLISHED + UpdatePeer soft description update + BFD UP -> veth down <= 500ms + runtime_bgp_peers restore.
	t.Run("TCPMD5_Match_SoftUpdate_BFD_And_Restore", func(t *testing.T) {
		if err := ProbeTCPMD5(); err != nil {
			t.Skipf("kernel lacks TCP-MD5: %v", err)
		}
		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65201, RouterID: "10.200.1.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65202, RouterID: "10.200.1.2", ListenPort: 179, DeferListen: true})

		bfdCfg := &bgp.BfdPeerConfig{Enabled: true, MinTxMs: 100, MinRxMs: 100, Multiplier: 3}
		peer1 := bgp.PeerConfig{
			Neighbor: "10.200.1.2", PeerASN: 65202, Description: "before-soft-update",
			LocalAddress: "10.200.1.1", HoldTimeSec: 90, KeepaliveSec: 30, ConnectRetrySec: 1,
			Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth:     auth.PeerAuth{Mode: auth.AuthModeMD5, MD5PasswordRef: auth.AuthRef("file:" + md5Good)},
			Bfd:      bfdCfg,
		}
		peer2 := bgp.PeerConfig{
			Neighbor: "10.200.1.1", PeerASN: 65201, LocalAddress: "10.200.1.2", Passive: true,
			HoldTimeSec: 90, KeepaliveSec: 30, ConnectRetrySec: 1,
			Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth:     auth.PeerAuth{Mode: auth.AuthModeMD5, MD5PasswordRef: auth.AuthRef("file:" + md5Good)},
			Bfd:      bfdCfg,
		}

		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &peer2})
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})
		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &peer1})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})

		est := waitHelperPeerState(t, sp1, "10.200.1.2", "established", 10*time.Second)
		if est.AuthMode != auth.AuthModeMD5 || !est.AuthConfigured {
			t.Fatalf("expected MD5 auth status, got %+v", est)
		}

		// 2. Soft description update must not reset or drop the session.
		peer1.Description = "after-soft-update"
		updResp := sp1.mustCall(t, liveHelperCmd{Op: "update_peer", Peer: &peer1})
		if updResp.NeedsSoftResetIn {
			t.Fatal("description-only update returned NeedsSoftResetIn=true")
		}
		afterUpd := sp1.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.200.1.2"}).PeerStatus
		if afterUpd.SessionState != "established" || afterUpd.Flops != est.Flops || afterUpd.Description != "after-soft-update" {
			t.Fatalf("soft update disturbed session: before=%+v after=%+v", est, afterUpd)
		}

		// 3. Wait for GoBGP lazy 1s BFD listener bind and BFD UP on both sides.
		waitHelperBfdState(t, sp1, "10.200.1.2", "up", 8*time.Second)
		waitHelperBfdState(t, sp2, "10.200.1.1", "up", 5*time.Second)

		before := sp1.mustCall(t, liveHelperCmd{Op: "metrics_bfd"}).BfdPeers[0]
		if before.SessionState != "up" {
			t.Fatalf("BFD before failure: %+v", before)
		}
		// Tear down the veth link and measure BGP teardown latency (HoldTime is 90s; BFD must drop BGP in <= 500ms).
		downStart := time.Now()
		runIP(t, "-n", ns2, "link", "set", veth2, "down")
		deadline := downStart.Add(500 * time.Millisecond)
		dropped := false
		var elapsed time.Duration
		for time.Now().Before(deadline) {
			st := sp1.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.200.1.2"}).PeerStatus
			if st.SessionState != "established" {
				elapsed = time.Since(downStart)
				dropped = true
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if !dropped {
			st := sp1.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.200.1.2"}).PeerStatus
			t.Fatalf("BFD did not tear down BGP session within 500ms (state=%s)", st.SessionState)
		}
		t.Logf("BFD detected veth link-down and tore down BGP in %s (threshold <= 500ms)", elapsed)

		after := sp1.mustCall(t, liveHelperCmd{Op: "metrics_bfd"}).BfdPeers[0]
		if after.SessionState == "up" || after.FailureTransitions <= before.FailureTransitions {
			t.Fatalf("BFD transition: %+v -> %+v", before, after)
		}
		// Bring link back up for runtime_bgp_peers restore test.
		runIP(t, "-n", ns2, "link", "set", veth2, "up")
		sp1.close()

		// 4. Persist runtime_bgp_peers to state.json and restore in a fresh speaker process in ns1.
		statePath := filepath.Join(dir, "state.json")
		resMgr, err := netresource.NewResourceManager(statePath, zap.NewNop())
		if err != nil {
			t.Fatalf("NewResourceManager: %v", err)
		}
		if err := resMgr.SaveRuntimeBgpPeers([]netresource.ManagedBgpPeer{{
			Neighbor: "10.200.1.2", PeerASN: 65202, Description: "restored-peer",
			LocalAddress: "10.200.1.1", HoldTimeSec: 90, KeepaliveSec: 30, ConnectRetrySec: 1,
			Families: []string{"ipv4_unicast"},
			Auth:     &netresource.ManagedBgpPeerAuth{Mode: "md5", MD5PasswordRef: "file:" + md5Good},
			Bfd:      &netresource.ManagedBgpPeerBfd{Enabled: true, MinTxMs: 100, MinRxMs: 100, Multiplier: 3},
		}}); err != nil {
			t.Fatalf("SaveRuntimeBgpPeers: %v", err)
		}

		sp1Restarted := startNetnsSpeaker(t, ns1)
		sp1Restarted.mustCall(t, liveHelperCmd{Op: "start", ASN: 65201, RouterID: "10.200.1.1", ListenPort: 179, DeferListen: true})
		restoreResp := sp1Restarted.mustCall(t, liveHelperCmd{Op: "restore_runtime_peers", StatePath: statePath})
		if restoreResp.RestoredCount != 1 {
			t.Fatalf("RestoredCount = %d, want 1", restoreResp.RestoredCount)
		}
		sp1Restarted.mustCall(t, liveHelperCmd{Op: "start_listening"})

		restoredStatus := waitHelperPeerState(t, sp1Restarted, "10.200.1.2", "established", 10*time.Second)
		if restoredStatus.Description != "restored-peer" {
			t.Fatalf("restored peer description = %q, want restored-peer", restoredStatus.Description)
		}
		sp1Restarted.close()
		sp2.close()
	})

	// 1c. TCP-AO hitless key rotation (when kernel supports CONFIG_TCP_AO; otherwise verify ProbeTCPAO fails closed).
	t.Run("TCPAO_Or_ProbeFailClosed", func(t *testing.T) {
		if err := ProbeTCPAO(); err != nil {
			if !errors.Is(err, bgp.ErrTCPAOUnsupported) {
				t.Fatalf("ProbeTCPAO returned unexpected error: %v", err)
			}
			t.Logf("kernel lacks CONFIG_TCP_AO; verified ProbeTCPAO returns ErrTCPAOUnsupported: %v", err)
			return
		}
		aoKey1 := filepath.Join(dir, "ao1.key")
		aoKey2 := filepath.Join(dir, "ao2.key")
		if err := os.WriteFile(aoKey1, []byte("tcp-ao-key-one-secret\n"), 0o600); err != nil {
			t.Fatalf("write aoKey1: %v", err)
		}
		if err := os.WriteFile(aoKey2, []byte("tcp-ao-key-two-secret\n"), 0o600); err != nil {
			t.Fatalf("write aoKey2: %v", err)
		}

		sp1 := startNetnsSpeaker(t, ns1)
		sp2 := startNetnsSpeaker(t, ns2)
		sp1.mustCall(t, liveHelperCmd{Op: "start", ASN: 65201, RouterID: "10.200.1.1", ListenPort: 179, DeferListen: true})
		sp2.mustCall(t, liveHelperCmd{Op: "start", ASN: 65202, RouterID: "10.200.1.2", ListenPort: 179, DeferListen: true})

		kc1 := &auth.TcpAoKeychainSpec{
			Name: "kc-live",
			Keys: []auth.TcpAoKeySpec{
				{SendID: 1, ReceiveID: 1, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: auth.AuthRef("file:" + aoKey1)},
			},
		}
		sp1.mustCall(t, liveHelperCmd{Op: "put_keychain", Keychain: kc1})
		sp2.mustCall(t, liveHelperCmd{Op: "put_keychain", Keychain: kc1})

		peer1 := bgp.PeerConfig{
			Neighbor: "10.200.1.2", PeerASN: 65202, LocalAddress: "10.200.1.1",
			HoldTimeSec: 6, KeepaliveSec: 1, ConnectRetrySec: 1,
			Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth:     auth.PeerAuth{Mode: auth.AuthModeTCPAO, TcpAoKeychain: "kc-live", TcpAoSendID: 1},
		}
		peer2 := bgp.PeerConfig{
			Neighbor: "10.200.1.1", PeerASN: 65201, LocalAddress: "10.200.1.2", Passive: true,
			HoldTimeSec: 6, KeepaliveSec: 1, ConnectRetrySec: 1,
			Families: []bgp.Family{bgp.FamilyIPv4Unicast},
			Auth:     auth.PeerAuth{Mode: auth.AuthModeTCPAO, TcpAoKeychain: "kc-live", TcpAoSendID: 1},
		}
		sp2.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &peer2})
		sp2.mustCall(t, liveHelperCmd{Op: "start_listening"})
		sp1.mustCall(t, liveHelperCmd{Op: "add_peer", Peer: &peer1})
		sp1.mustCall(t, liveHelperCmd{Op: "start_listening"})

		est := waitHelperPeerState(t, sp1, "10.200.1.2", "established", 10*time.Second)
		est2 := waitHelperPeerState(t, sp2, "10.200.1.1", "established", 5*time.Second)

		// Hitless rotation: add key 2 to both speakers, switch send_id to 2,
		// remove key 1 completely so only key 2 remains in kernel TCP-AO state,
		// and exchange live bidirectional BGP traffic + keepalives with zero flaps.
		kcBoth := &auth.TcpAoKeychainSpec{
			Name: "kc-live",
			Keys: []auth.TcpAoKeySpec{
				{SendID: 1, ReceiveID: 1, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: auth.AuthRef("file:" + aoKey1)},
				{SendID: 2, ReceiveID: 2, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: auth.AuthRef("file:" + aoKey2)},
			},
		}
		sp1.mustCall(t, liveHelperCmd{Op: "put_keychain", Keychain: kcBoth})
		sp2.mustCall(t, liveHelperCmd{Op: "put_keychain", Keychain: kcBoth})

		peer1.Auth.TcpAoSendID = 2
		peer2.Auth.TcpAoSendID = 2
		sp1.mustCall(t, liveHelperCmd{Op: "update_peer", Peer: &peer1})
		sp2.mustCall(t, liveHelperCmd{Op: "update_peer", Peer: &peer2})

		// Retire key 1 from both speakers so any traffic still signed by key 1 would fail TCP-AO verification.
		kcOnly2 := &auth.TcpAoKeychainSpec{
			Name: "kc-live",
			Keys: []auth.TcpAoKeySpec{
				{SendID: 2, ReceiveID: 2, Algorithm: auth.TcpAoAlgorithmHMACSHA1, MasterKeyRef: auth.AuthRef("file:" + aoKey2)},
			},
		}
		sp1.mustCall(t, liveHelperCmd{Op: "put_keychain", Keychain: kcOnly2})
		sp2.mustCall(t, liveHelperCmd{Op: "put_keychain", Keychain: kcOnly2})

		// Force immediate bidirectional BGP messages and survive >2 keepalive intervals with key 1 gone.
		sp1.mustCall(t, liveHelperCmd{Op: "reset_peer", Neighbor: "10.200.1.2"})
		sp2.mustCall(t, liveHelperCmd{Op: "reset_peer", Neighbor: "10.200.1.1"})
		time.Sleep(2500 * time.Millisecond)

		afterRot := sp1.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.200.1.2"}).PeerStatus
		afterRot2 := sp2.mustCall(t, liveHelperCmd{Op: "get_peer", Neighbor: "10.200.1.1"}).PeerStatus
		if afterRot.SessionState != "established" || afterRot.Flops != est.Flops || afterRot.TcpAoSendID != 2 {
			t.Fatalf("TCP-AO rotation disturbed sp1 session: before=%+v after=%+v", est, afterRot)
		}
		if afterRot2.SessionState != "established" || afterRot2.Flops != est2.Flops || afterRot2.TcpAoSendID != 2 {
			t.Fatalf("TCP-AO rotation disturbed sp2 session: before=%+v after=%+v", est2, afterRot2)
		}
		t.Logf("TCP-AO hitless key rotation verified with key 1 retired (send_id 1 -> 2, sp1 flops=%d, sp2 flops=%d)", afterRot.Flops, afterRot2.Flops)
		sp1.close()
		sp2.close()
	})
}

func TestPeerOps_GracefulRestartDefaultedFamily(t *testing.T) {
	ctx := context.Background()
	s := NewSession(zap.NewNop())
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65110, RouterID: "198.51.100.110", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = s.Stop(context.Background()) }()

	if err := s.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        "2001:db8::2",
		PeerASN:         65111,
		AddPathsReceive: true,
		GracefulRestart: &bgp.GracefulRestart{
			RestartTimeSec: 120,
			Families:       []bgp.Family{bgp.FamilyIPv6Unicast},
		},
	}); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	peer, err := s.lookupAPIPeer(ctx, s.bgpServer(), "2001:db8::2")
	if err != nil {
		t.Fatalf("lookupAPIPeer: %v", err)
	}
	if peer == nil || len(peer.GetAfiSafis()) != 1 {
		t.Fatalf("unexpected afiSafis: %+v", peer.GetAfiSafis())
	}
	if !peer.GetAfiSafis()[0].GetMpGracefulRestart().GetConfig().GetEnabled() {
		t.Fatalf("expected MpGracefulRestart enabled on defaulted ipv6_unicast family, got %+v", peer.GetAfiSafis()[0])
	}
}

func TestPeerOps_AdminStateRapidTransition(t *testing.T) {
	ctx := context.Background()
	s := NewSession(zap.NewNop())
	if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65112, RouterID: "198.51.100.112", ListenPort: -1}); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer func() { _ = s.Stop(context.Background()) }()

	pc := bgp.PeerConfig{
		Neighbor: "::ffff:198.51.100.200",
		PeerASN:  65113,
		Families: []bgp.Family{bgp.FamilyIPv4Unicast},
	}
	if err := s.AddPeer(ctx, pc); err != nil {
		t.Fatalf("AddPeer: %v", err)
	}
	for i := range 5 {
		if err := s.DisablePeer(ctx, "198.51.100.200", "rapid"); err != nil {
			t.Fatalf("iter %d DisablePeer: %v", i, err)
		}
		pc.AdminDown = false
		if _, err := s.UpdatePeer(ctx, pc, false); err != nil {
			t.Fatalf("iter %d UpdatePeer(AdminDown=false): %v", i, err)
		}
		st, err := s.GetPeer(ctx, "198.51.100.200")
		if err != nil {
			t.Fatalf("iter %d GetPeer after enable: %v", i, err)
		}
		if st.AdminDown || st.AdminState != "up" {
			t.Fatalf("iter %d after Disable->Update(AdminDown=false): got AdminDown=%v AdminState=%q", i, st.AdminDown, st.AdminState)
		}

		if err := s.EnablePeer(ctx, "::ffff:198.51.100.200"); err != nil {
			t.Fatalf("iter %d EnablePeer: %v", i, err)
		}
		pc.AdminDown = true
		if _, err := s.UpdatePeer(ctx, pc, false); err != nil {
			t.Fatalf("iter %d UpdatePeer(AdminDown=true): %v", i, err)
		}
		st, err = s.GetPeer(ctx, "198.51.100.200")
		if err != nil {
			t.Fatalf("iter %d GetPeer after disable: %v", i, err)
		}
		if !st.AdminDown || st.AdminState != "down" {
			t.Fatalf("iter %d after Enable->Update(AdminDown=true): got AdminDown=%v AdminState=%q", i, st.AdminDown, st.AdminState)
		}
	}
}

func TestIgnoredTCPAOSendIDWarns(t *testing.T) {
	ctx := context.Background()
	core, logs := observer.New(zap.WarnLevel)
	s := NewSession(zap.New(core))
	startTestSession(t, s)
	p := bgp.PeerConfig{Neighbor: "192.0.2.5", PeerASN: 65001, Auth: auth.PeerAuth{TcpAoSendID: 17}}
	if err := s.AddBootPeer(ctx, p); err != nil {
		t.Fatal(err)
	}
	p.Auth.TcpAoSendID = 0
	if _, err := s.UpdatePeer(ctx, p, false); err != nil {
		t.Fatal(err)
	}
	p.Auth.TcpAoSendID = 17
	if _, err := s.UpdatePeer(ctx, p, false); err != nil {
		t.Fatal(err)
	}
	pg := bgp.PeerGroupConfig{Name: "leaves", PeerASN: 65002, Auth: p.Auth}
	if err := s.PutPeerGroup(ctx, pg); err != nil {
		t.Fatal(err)
	}
	if got := logs.FilterMessageSnippet("tcp_ao_send_id").Len(); got != 3 {
		t.Errorf("got %d warnings, want one each for boot, update and group", got)
	}
	if err := ProbeTCPMD5(); err != nil {
		return
	}
	t.Setenv("PEER_MD5", "test-password")
	pg.Auth.Mode = auth.AuthModeMD5
	pg.Auth.MD5PasswordRef = "env:PEER_MD5"
	if err := s.PutPeerGroup(ctx, pg); err != nil {
		t.Fatal(err)
	}
	if got := logs.FilterMessageSnippet("tcp_ao_send_id").Len(); got != 4 {
		t.Errorf("got %d warnings, want one more for MD5", got)
	}
}
