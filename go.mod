module github.com/takehaya/vinbero

go 1.25.5

require (
	connectrpc.com/connect v1.18.1
	github.com/cilium/ebpf v0.20.0
	github.com/containernetworking/cni v1.3.0
	github.com/gaissmai/bart v0.26.1
	github.com/google/gopacket v1.1.19
	github.com/google/uuid v1.6.0
	github.com/mcuadros/go-defaults v1.2.0
	github.com/osrg/gobgp/v4 v4.11.0
	github.com/pkg/errors v0.9.1
	github.com/prometheus/client_golang v1.23.2
	github.com/prometheus/client_model v0.6.2
	github.com/tetratelabs/wazero v1.12.0
	github.com/urfave/cli/v2 v2.27.7
	github.com/vishvananda/netlink v1.3.1
	github.com/vishvananda/netns v0.0.5
	go.uber.org/zap v1.27.1
	golang.org/x/net v0.58.0
	golang.org/x/sys v0.47.0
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
	github.com/orcaman/concurrent-map/v2 v2.0.1 // indirect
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
	golang.org/x/text v0.41.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20260526163538-3dc84a4a5aaa // indirect
)

// gobgp fork carries, on top of the upstream v4.11.0 release:
//   - the draft-mpmz-bess-mup-safi-01 T1ST framing patch. Some peers only
//     accept draft-01 framing (source-less T1ST routes must omit the
//     trailing SourceAddressLength octet; -03 framing is still accepted on
//     decode, and a received -03 route is sent on unchanged);
//   - FSM fixes taken from upstream master and the OpenConfirm hold timer
//     fix;
//   - the plugin-defined opaque family and route-key framing hook;
//   - BgpServer.StartListening, which opens the BGP listeners after the
//     neighbors are configured, so vinberod can refuse connections until
//     its neighbors are added;
//   - a connection collision no longer counts as a restart of the peer, which
//     made the graceful-restart helper drop the peer's stale routes;
//   - a neighbor of a dynamic range takes part in our own graceful restart
//     when its peer group does; a peer takes part only within its restart
//     window after the start (Hold Time, Restart Time and Long-Lived Stale
//     Time) and in families whose routes have not gone to a session yet; a
//     peer that is shut down is not waited for;
//   - canonical MUP ISD encoding, preservation of non-transitive extended
//     communities on removal of a route target, literal MRT directories
//     and opaque SR Policy lists for unsupported segment types;
//   - OPEN connection cleanup, locking during collision resolution and
//     Cease on peer removal before Established;
//   - withdrawal of stale routes after a Router ID change, EVPN MAC index
//     cleanup and single-active decoding, and race-free tunnel sub-TLV encoding;
//   - a peer's withdrawals still reach the RIB when the same UPDATE hits the
//     prefix limit, and a deleted RPKI server stops reconnecting at once;
//   - readers keep a consistent peer configuration while a session goes down.
// If these land in upstream gobgp the replace directive can be dropped.
replace github.com/osrg/gobgp/v4 => github.com/takehaya/gobgp/v4 v4.11.0-mup-draft01.4.0.20261228022328-60970eb4f939
