package cli

import (
	"net/http"

	"connectrpc.com/connect"
	"github.com/takehaya/vinbero/api/vinbero/v1/vinberov1connect"
)

type Clients struct {
	Sid       vinberov1connect.SidFunctionServiceClient
	Hv4       vinberov1connect.Headendv4ServiceClient
	Hv6       vinberov1connect.Headendv6ServiceClient
	Hl2       vinberov1connect.HeadendL2ServiceClient
	Peer      vinberov1connect.BdPeerServiceClient
	Locator   vinberov1connect.LocatorServiceClient
	VrfBgp    vinberov1connect.VrfBgpServiceClient
	BgpRoute  vinberov1connect.BgpRouteServiceClient
	BgpPeer   vinberov1connect.BgpPeerServiceClient
	BgpPolicy vinberov1connect.BgpPolicyServiceClient
	Fdb       vinberov1connect.FdbServiceClient
	VlanTbl   vinberov1connect.VlanTableServiceClient
	Stats     vinberov1connect.StatsServiceClient
	Plugin    vinberov1connect.PluginServiceClient
	Es        vinberov1connect.EthernetSegmentServiceClient
	SrPolicy  vinberov1connect.SrPolicyServiceClient
	Mup       vinberov1connect.MupServiceClient
	Vrf       vinberov1connect.VrfServiceClient
	HGroup    vinberov1connect.HeadendGroupServiceClient
	Prober    vinberov1connect.ProberServiceClient
	Device    vinberov1connect.DeviceServiceClient
}

func NewClients(serverURL string) *Clients {
	httpClient := http.DefaultClient
	opts := []connect.ClientOption{}

	return &Clients{
		Sid:       vinberov1connect.NewSidFunctionServiceClient(httpClient, serverURL, opts...),
		Hv4:       vinberov1connect.NewHeadendv4ServiceClient(httpClient, serverURL, opts...),
		Hv6:       vinberov1connect.NewHeadendv6ServiceClient(httpClient, serverURL, opts...),
		Hl2:       vinberov1connect.NewHeadendL2ServiceClient(httpClient, serverURL, opts...),
		Peer:      vinberov1connect.NewBdPeerServiceClient(httpClient, serverURL, opts...),
		Locator:   vinberov1connect.NewLocatorServiceClient(httpClient, serverURL, opts...),
		VrfBgp:    vinberov1connect.NewVrfBgpServiceClient(httpClient, serverURL, opts...),
		BgpRoute:  vinberov1connect.NewBgpRouteServiceClient(httpClient, serverURL, opts...),
		BgpPeer:   vinberov1connect.NewBgpPeerServiceClient(httpClient, serverURL, opts...),
		BgpPolicy: vinberov1connect.NewBgpPolicyServiceClient(httpClient, serverURL, opts...),
		Fdb:       vinberov1connect.NewFdbServiceClient(httpClient, serverURL, opts...),
		VlanTbl:   vinberov1connect.NewVlanTableServiceClient(httpClient, serverURL, opts...),
		Stats:     vinberov1connect.NewStatsServiceClient(httpClient, serverURL, opts...),
		Plugin:    vinberov1connect.NewPluginServiceClient(httpClient, serverURL, opts...),
		Es:        vinberov1connect.NewEthernetSegmentServiceClient(httpClient, serverURL, opts...),
		SrPolicy:  vinberov1connect.NewSrPolicyServiceClient(httpClient, serverURL, opts...),
		Mup:       vinberov1connect.NewMupServiceClient(httpClient, serverURL, opts...),
		Vrf:       vinberov1connect.NewVrfServiceClient(httpClient, serverURL, opts...),
		HGroup:    vinberov1connect.NewHeadendGroupServiceClient(httpClient, serverURL, opts...),
		Prober:    vinberov1connect.NewProberServiceClient(httpClient, serverURL, opts...),
		Device:    vinberov1connect.NewDeviceServiceClient(httpClient, serverURL, opts...),
	}
}
