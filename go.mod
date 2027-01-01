module github.com/takehaya/vinbero

go 1.26.0

require (
	connectrpc.com/connect v1.18.1
	github.com/cilium/ebpf v0.20.0
	github.com/containernetworking/cni v1.3.0
	github.com/gaissmai/bart v0.26.1
	github.com/google/gopacket v1.1.19
	github.com/google/uuid v1.6.0
	github.com/mcuadros/go-defaults v1.2.0
	github.com/osrg/gobgp/v4 v4.12.0
	github.com/pkg/errors v0.9.1
	github.com/prometheus/client_golang v1.23.2
	github.com/prometheus/client_model v0.6.2
	github.com/tetratelabs/wazero v1.12.0
	github.com/urfave/cli/v2 v2.27.7
	github.com/vishvananda/netlink v1.3.1
	github.com/vishvananda/netns v0.0.5
	go.uber.org/zap v1.27.1
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	google.golang.org/grpc v1.83.2
	google.golang.org/protobuf v1.36.11
	gopkg.in/yaml.v3 v3.0.1
)

require (
	github.com/beorn7/perks v1.0.1 // indirect
	github.com/cespare/xxhash/v2 v2.3.0 // indirect
	github.com/cpuguy83/go-md2man/v2 v2.0.7 // indirect
	github.com/dgryski/go-farm v0.0.0-20240924180020-3414d57e47da // indirect
	github.com/eapache/channels v1.1.0 // indirect
	github.com/eapache/queue v1.1.0 // indirect
	github.com/fsnotify/fsnotify v1.9.0 // indirect
	github.com/go-viper/mapstructure/v2 v2.4.0 // indirect
	github.com/k-sone/critbitgo v1.4.0 // indirect
	github.com/kylelemons/godebug v1.1.0 // indirect
	github.com/munnerz/goautoneg v0.0.0-20191010083416-a7dc8b61c822 // indirect
	github.com/pelletier/go-toml/v2 v2.2.3 // indirect
	github.com/prometheus/common v0.66.1 // indirect
	github.com/prometheus/procfs v0.16.1 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/sagikazarmark/locafero v0.7.0 // indirect
	github.com/segmentio/fasthash v1.0.3 // indirect
	github.com/sourcegraph/conc v0.3.0 // indirect
	github.com/spf13/afero v1.12.0 // indirect
	github.com/spf13/cast v1.7.1 // indirect
	github.com/spf13/pflag v1.0.6 // indirect
	github.com/spf13/viper v1.20.1 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	github.com/xrash/smetrics v0.0.0-20240521201337-686a1a2994c1 // indirect
	go.uber.org/multierr v1.10.0 // indirect
	go.yaml.in/yaml/v2 v2.4.2 // indirect
	golang.org/x/text v0.45.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
)

// The gobgp fork, tag v4.12.1-mup-draft01.3.g463bc5ff, is osrg/gobgp at 463bc5ff
// (v4.12.0 plus 78 commits) plus:
//   - draft-mpmz-bess-mup-safi-01 T1ST framing (a source-less T1ST route has
//     no source length octet; -03 framing is still accepted and sent on
//     unchanged), and ISD routes with a padded prefix;
//   - plugin-defined opaque families with a route-key framing hook;
//   - BgpServer.StartListening, which opens the BGP listeners after the
//     neighbors are configured;
//   - graceful restart: a connection collision is not a restart of the peer,
//     neighbors of a dynamic range and of a peer group take part in our own
//     restart, and each peer only within its restart window;
//   - session handling: OpenConfirm timers from the current OPEN, socket and
//     OPEN kept together through a collision, Cease on removal before
//     Established;
//   - withdrawals: those in an UPDATE that hits the prefix limit reach the
//     RIB, skipped ones do not become an End-of-RIB, queued path IDs
//     survive an inbound soft reset, and best path changes are matched by
//     the installed ID;
//   - BGP-LS NLRI kept as received, one TLV per SRv6 End.X SID, SR Policy
//     segment lists with unsupported types kept opaque, and tunnel sub-TLV
//     lengths encoded without shared writes;
//   - EVPN MAC paths listed by route target and MAC, and MAC mobility that
//     compares the ESI as RFC 7432 defines it and rechecks the owner before
//     it restores or withdraws a local MAC (two MAC routes with ESI 0 from
//     different PEs both stay, as in upstream);
//   - EVPN MAC mobility scoped to the bridge domain's route targets,
//     including guarded restoration and sequence checks after import policy,
//   - local path checks by UUID, conditional restoration on a local segment
//     and MAC Mobility sequence reuse on a shared nonzero ESI;
//   - policies match and remove only transitive extended communities;
//   - literal MRT directories, and RPKI clients that stop when deleted.
// Go does not apply these replacements to the guest modules, which carry their
// own. If these land in upstream gobgp the replace directive can be dropped.
replace github.com/osrg/gobgp/v4 => github.com/takehaya/gobgp/v4 v4.12.1-mup-draft01.3.g463bc5ff
