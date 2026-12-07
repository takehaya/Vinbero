//go:build bench

// Command rq1relay is the third arm of RQ1: a BGP speaker that runs outside the
// forwarding node and pushes what it learns in over RPC.
//
// The other two arms bound the question from either side. One has the speaker
// inside the process that owns the table, so a learned route becomes data plane
// state without crossing anything. The other skips the protocol entirely and
// measures the crossing on its own. This one is the combination a deployment
// actually ships when the speaker is a separate daemon: the protocol runs, and
// then its result crosses a process boundary.
//
// The speaker is Vinbero's own session package, the same one the in-process arm
// uses, so the two differ in where the speaker runs rather than in what it is.
// The translation from a VPN route to a headend entry is done here because that
// is the point of the design: the forwarding node exposes a table, and whoever
// holds the speaker decides what goes in it.
//
// With -sink=map the same process writes the daemon's headend_v4_map itself,
// through the daemon's map file descriptors, skipping the RPC and everything
// behind it. That bounds the reflection cost from below for a speaker outside
// the daemon. -batch and -batch-window group route events into one RPC or
// one batch map update.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/takehaya/vinbero/bench/rq1/daemonmap"

	"connectrpc.com/connect"
	"go.uber.org/zap"
	"golang.org/x/net/http2"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bgp/gobgp"
)

func main() {
	fs := flag.NewFlagSet("rq1relay", flag.ExitOnError)
	neighbor := fs.String("neighbor", "", "address of the churn source")
	localASN := fs.Uint("local-asn", 65100, "our AS number")
	peerASN := fs.Uint("peer-asn", 65100, "the neighbor's AS number")
	routerID := fs.String("router-id", "10.255.0.1", "our BGP router id")
	listenPort := fs.Int("listen-port", 179, "TCP port to bind; -1 disables the listener")
	passive := fs.Bool("passive", true, "wait for the neighbor to dial in")
	rpcAddr := fs.String("rpc", "127.0.0.1:18081", "address of the forwarding node's RPC")
	encapSrc := fs.String("encap-src", "fd00:100::", "outer source address written into the entry")
	hold := fs.Duration("hold", 0, "how long to stay up; 0 waits for a signal")
	sink := fs.String("sink", "rpc", "rpc: Headendv4Create/Delete; map: write the daemon's headend_v4_map directly")
	daemonPID := fs.Int("daemon-pid", 0, "vinberod pid whose map is written (-sink=map)")
	batchMax := fs.Int("batch", 1, "route events per write, 1..65536; queued events are taken without waiting")
	batchWindow := fs.Duration("batch-window", 0, "keep collecting a batch this long after its first event (0: take only what is queued)")
	queueDepth := fs.Int("queue", 256, "route events that may wait for the writer")
	overflow := fs.String("on-overflow", "fail", "fail: a full queue ends the run; block: hold the speaker's callback until there is room")
	_ = fs.Parse(os.Args[1:])

	if *neighbor == "" {
		fatal("rq1relay needs -neighbor")
	}
	if *batchMax < 1 || *batchMax > 65536 || *batchWindow < 0 || *batchWindow > time.Second || *queueDepth < 1 || *queueDepth > 1<<20 {
		fatal("invalid -batch, -batch-window or -queue")
	}
	if *overflow != "fail" && *overflow != "block" {
		fatal("-on-overflow must be fail or block")
	}
	stats := &sinkStats{Sink: *sink, BatchMax: *batchMax, WindowNS: batchWindow.Nanoseconds()}
	defer func() { fmt.Fprintln(os.Stderr, "relay_stats", stats.json()) }()

	ctx := context.Background()
	var apply func(context.Context, []bgp.RouteEvent) error
	switch *sink {
	case "rpc":
		apply = rpcApply(dialDaemon(ctx, *rpcAddr), *encapSrc, stats)
	case "map":
		if *daemonPID <= 0 {
			fatal("-sink=map needs -daemon-pid")
		}
		maps, err := daemonmap.Open(*daemonPID, "headend_v4_map")
		if err != nil {
			fatal("open the daemon's map: %v", err)
		}
		defer maps.Close()
		m, err := newMapSink(maps["headend_v4_map"], *encapSrc, stats)
		if err != nil {
			fatal("%v", err)
		}
		apply = m.apply
	default:
		fatal("-sink must be rpc or map")
	}

	session := gobgp.NewSession(zap.NewNop())
	if err := session.Start(ctx, bgp.GlobalConfig{
		LocalASN:   uint32(*localASN),
		RouterID:   *routerID,
		ListenPort: int32(*listenPort),
	}); err != nil {
		fatal("start speaker: %v", err)
	}
	defer func() { _ = session.Stop(ctx) }()

	worker := newRelayWorker(ctx, *queueDepth, batchOptions{max: *batchMax, window: *batchWindow}, *overflow == "block", apply)
	defer worker.close()
	cancel, err := session.Subscribe(bgp.FamilyVPNv4, worker.submit)
	if err != nil {
		fatal("subscribe: %v", err)
	}
	defer cancel()

	if err := session.AddPeer(ctx, bgp.PeerConfig{
		Neighbor:        *neighbor,
		PeerASN:         uint32(*peerASN),
		HoldTimeSec:     30,
		KeepaliveSec:    10,
		Families:        []bgp.Family{bgp.FamilyVPNv4},
		Passive:         *passive,
		ConnectRetrySec: 2,
	}); err != nil {
		fatal("add peer: %v", err)
	}

	fmt.Fprintln(os.Stderr, "ready")

	var elapsed <-chan time.Time
	if *hold > 0 {
		timer := time.NewTimer(*hold)
		defer timer.Stop()
		elapsed = timer.C
	}
	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sig)
	select {
	case err := <-worker.failed:
		fmt.Fprintln(os.Stderr, "relay_stats", stats.json())
		fatal("reflection failed: %v", err)
	case <-elapsed:
	case <-sig:
	}
}

// dialDaemon connects to the forwarding node's RPC and checks that it
// answers. Establishing the connection before any route can arrive keeps the
// first update from paying for the handshake; a speaker that has been up for
// a while would have a warm session too.
func dialDaemon(ctx context.Context, addr string) vinberov1connect.Headendv4ServiceClient {
	client := vinberov1connect.NewHeadendv4ServiceClient(
		&http.Client{
			Transport: &http2.Transport{
				AllowHTTP: true,
				DialTLSContext: func(ctx context.Context, network, a string, _ *tls.Config) (net.Conn, error) {
					var d net.Dialer
					return d.DialContext(ctx, network, a)
				},
			},
		},
		"http://"+addr,
	)
	if _, err := client.Headendv4List(ctx, connect.NewRequest(&v1.Headendv4ListRequest{})); err != nil {
		fatal("reach the forwarding node: %v", err)
	}
	return client
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "rq1relay: "+format+"\n", args...)
	os.Exit(1)
}
