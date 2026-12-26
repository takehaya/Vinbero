package gobgp

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"reflect"
	"strconv"
	"testing"
	"time"

	"github.com/osrg/gobgp/v4/pkg/apiutil"
	gobgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

func mpCaps(fs ...gobgppkt.Family) []gobgppkt.ParameterCapabilityInterface {
	out := make([]gobgppkt.ParameterCapabilityInterface, 0, len(fs))
	for _, f := range fs {
		out = append(out, gobgppkt.NewCapMultiProtocol(f))
	}
	return out
}

func enheCap(fs ...gobgppkt.Family) gobgppkt.ParameterCapabilityInterface {
	tuples := make([]*gobgppkt.CapExtendedNexthopTuple, 0, len(fs))
	for _, f := range fs {
		tuples = append(tuples, gobgppkt.NewCapExtendedNexthopTuple(f, gobgppkt.AFI_IP6))
	}
	return gobgppkt.NewCapExtendedNexthop(tuples)
}

func TestMissingExtendedNexthopFamilies(t *testing.T) {
	v4, v6 := netip.MustParseAddr("192.0.2.2"), netip.MustParseAddr("2001:db8::2")
	local := append(mpCaps(gobgppkt.RF_IPv4_UC, gobgppkt.RF_IPv4_VPN, gobgppkt.RF_IPv6_VPN),
		enheCap(gobgppkt.RF_IPv4_UC, gobgppkt.RF_IPv4_VPN))
	cases := []struct {
		name   string
		addr   netip.Addr
		remote []gobgppkt.ParameterCapabilityInterface
		want   []string
	}{
		{"vpnv4 without the capability over IPv4", v4,
			mpCaps(gobgppkt.RF_IPv4_VPN, gobgppkt.RF_IPv6_VPN), []string{"vpnv4"}},
		{"vpnv4 without the capability over IPv6", v6,
			mpCaps(gobgppkt.RF_IPv4_VPN, gobgppkt.RF_IPv6_VPN), []string{"vpnv4"}},
		{"vpnv4 with the capability", v6,
			append(mpCaps(gobgppkt.RF_IPv4_VPN), enheCap(gobgppkt.RF_IPv4_VPN)), nil},
		{"a tuple for another family does not count", v4,
			append(mpCaps(gobgppkt.RF_IPv4_VPN), enheCap(gobgppkt.RF_IPv4_UC)), []string{"vpnv4"}},
		{"a tuple with an IPv4 next hop does not count", v4,
			append(mpCaps(gobgppkt.RF_IPv4_VPN), gobgppkt.NewCapExtendedNexthop([]*gobgppkt.CapExtendedNexthopTuple{
				gobgppkt.NewCapExtendedNexthopTuple(gobgppkt.RF_IPv4_VPN, gobgppkt.AFI_IP),
			})), []string{"vpnv4"}},
		{"ipv4_unicast over IPv4 keeps an IPv4 next hop", v4,
			mpCaps(gobgppkt.RF_IPv4_UC), nil},
		{"ipv4_unicast over IPv6", v6,
			mpCaps(gobgppkt.RF_IPv4_UC), []string{"ipv4_unicast"}},
		{"ipv4_unicast over an IPv4-mapped address", netip.MustParseAddr("::ffff:192.0.2.2"),
			mpCaps(gobgppkt.RF_IPv4_UC), nil},
		{"a family the peer did not negotiate", v6,
			mpCaps(gobgppkt.RF_IPv6_VPN), nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := missingExtendedNexthopFamilies(apiutil.Peer{State: apiutil.PeerState{
				NeighborAddress: tc.addr, LocalCap: local, RemoteCap: tc.remote,
			}})
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("missingExtendedNexthopFamilies = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestWarnMissingExtendedNexthopOnlyAtEstablished(t *testing.T) {
	core, logs := observer.New(zapcore.WarnLevel)
	s := NewSession(zap.New(core))
	peer := apiutil.Peer{State: apiutil.PeerState{
		NeighborAddress: netip.MustParseAddr("192.0.2.2"),
		LocalCap:        mpCaps(gobgppkt.RF_IPv4_VPN),
		RemoteCap:       mpCaps(gobgppkt.RF_IPv4_VPN),
	}}
	for _, st := range []gobgppkt.FSMState{gobgppkt.BGP_FSM_OPENSENT, gobgppkt.BGP_FSM_OPENCONFIRM, gobgppkt.BGP_FSM_IDLE} {
		p := peer
		p.State.SessionState = st
		s.warnMissingExtendedNexthop(&apiutil.WatchEventMessage_PeerEvent{Type: apiutil.PEER_EVENT_STATE, Peer: p})
	}
	p := peer
	p.State.SessionState = gobgppkt.BGP_FSM_ESTABLISHED
	s.warnMissingExtendedNexthop(&apiutil.WatchEventMessage_PeerEvent{Type: apiutil.PEER_EVENT_INIT, Peer: p})
	if n := logs.Len(); n != 0 {
		t.Fatalf("warned %d times before Established", n)
	}
	s.warnMissingExtendedNexthop(&apiutil.WatchEventMessage_PeerEvent{Type: apiutil.PEER_EVENT_STATE, Peer: p})
	if n := logs.Len(); n != 1 {
		t.Fatalf("warned %d times at Established, want 1", n)
	}
}

// openRawSpeaker connects to port as AS 65102 with the given capabilities and
// answers the OPEN with a KEEPALIVE. It returns once the session is up or
// fails the test; the connection closes at the end of the test.
func openRawSpeaker(t *testing.T, s *Session, port int32, caps []gobgppkt.ParameterCapabilityInterface) {
	t.Helper()
	var conn net.Conn
	var err error
	for range 50 {
		conn, err = net.Dial("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	open, err := gobgppkt.NewBGPOpenMessage(gobgppkt.AS_TRANS, 30, netip.MustParseAddr("192.0.2.2"),
		[]gobgppkt.OptionParameterInterface{gobgppkt.NewOptionParameterCapability(
			append(caps, gobgppkt.NewCapFourOctetASNumber(65102)))})
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range []*gobgppkt.BGPMessage{open, gobgppkt.NewBGPKeepAliveMessage()} {
		b, err := m.Serialize()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := conn.Write(b); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	// Drain what the session sends so that it never blocks on the socket.
	go func() {
		hdr := make([]byte, gobgppkt.BGP_HEADER_LENGTH)
		for {
			if _, err := io.ReadFull(conn, hdr); err != nil {
				return
			}
			l := int(binary.BigEndian.Uint16(hdr[16:18]))
			if _, err := io.CopyN(io.Discard, conn, int64(l-gobgppkt.BGP_HEADER_LENGTH)); err != nil {
				return
			}
		}
	}()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		st, err := s.GetPeer(context.Background(), "127.0.0.1")
		if err == nil && st.SessionState == "established" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("session did not reach Established")
}

// A VPNv4 peer whose OPEN lacks the Extended Next Hop Encoding capability gets
// no VPNv4 route with an IPv6 next hop (RFC 8950 section 4). The session warns
// once when it comes up, naming the peer and the family.
func TestSessionWarnsWhenPeerLacksExtendedNexthop(t *testing.T) {
	for _, withENHE := range []bool{false, true} {
		t.Run("capability="+strconv.FormatBool(withENHE), func(t *testing.T) {
			ctx := context.Background()
			core, logs := observer.New(zapcore.WarnLevel)
			s := NewSession(zap.New(core))
			port := policyFreePort(t)
			if err := s.Start(ctx, bgp.GlobalConfig{LocalASN: 65101, RouterID: "192.0.2.1", ListenPort: port, DeferListen: true}); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Stop(context.Background()) })
			if err := s.AddPeer(ctx, bgp.PeerConfig{
				Neighbor: "127.0.0.1", PeerASN: 65102, Passive: true, HoldTimeSec: 30, KeepaliveSec: 10,
				Families: []bgp.Family{bgp.FamilyVPNv4, bgp.FamilyVPNv6},
			}); err != nil {
				t.Fatal(err)
			}
			if err := s.StartListening(ctx); err != nil {
				t.Fatal(err)
			}
			caps := mpCaps(gobgppkt.RF_IPv4_VPN, gobgppkt.RF_IPv6_VPN)
			if withENHE {
				caps = append(caps, enheCap(gobgppkt.RF_IPv4_VPN))
			}
			openRawSpeaker(t, s, port, caps)

			want := 1
			if withENHE {
				want = 0
			}
			msg := "Extended Next Hop Encoding capability"
			deadline := time.Now().Add(5 * time.Second)
			for logs.FilterMessageSnippet(msg).Len() < want && time.Now().Before(deadline) {
				time.Sleep(20 * time.Millisecond)
			}
			// The callback runs on GoBGP's goroutine; give a second line, which
			// must not come, time to arrive.
			time.Sleep(200 * time.Millisecond)
			got := logs.FilterMessageSnippet(msg).All()
			if len(got) != want {
				t.Fatalf("warnings = %d, want %d: %v", len(got), want, got)
			}
			if want == 0 {
				return
			}
			fields := got[0].ContextMap()
			if fields["peer"] != "127.0.0.1" || !reflect.DeepEqual(fields["families"], []interface{}{"vpnv4"}) {
				t.Fatalf("warning fields = %v, want peer 127.0.0.1 and families [vpnv4]", fields)
			}
		})
	}
}
