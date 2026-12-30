package gobgppath

import (
	"bytes"
	"fmt"

	"github.com/osrg/gobgp/v4/pkg/packet/bgp"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// Go ignores a dependency's replace directives. An external plugin can
// therefore have the host's SDK and codec name but a different packet
// library. Fail during module initialization, before processing any routes.
func init() {
	if err := checkPacketCodec(DecodePacket); err != nil {
		panic(fmt.Sprintf("gobgppath: incompatible GoBGP for %s (%v). Copy the host's GoBGP replace directive into the plugin's go.mod and rebuild", cplane.BGPPathCodec, err))
	}
}

func checkPacketCodec(decode func(*cplane.BGPPath) (*Path, error)) error {
	// Draft-01 T1ST ends at the endpoint when there is no source address.
	packet := &cplane.BGPPath{
		Codec: cplane.BGPPathCodec,
		AFI:   bgp.RF_MUP_IPv4.Afi(), SAFI: bgp.RF_MUP_IPv4.Safi(),
		NLRI: []byte{
			1, 0, 3, 23, 0, 0, 0xfd, 0xe9, 0, 0, 0, 1,
			32, 10, 1, 0, 1, 0, 0, 1, 0, 9, 32, 172, 16, 0, 1,
		},
		Attributes: [][]byte{{
			0xc0, 16, 24,
			6, 4, 0, 3, 5, 0xdc, 0, 0, // EVPN Layer 2 P and B
			6, 9, 0, 3, 0, 0, 0, 0, // EVPN multicast IGMP and MLD
			3, 11, 0x40, 0, 0, 0, 0, 100, // Color CO
		}},
	}
	path, err := decode(packet)
	if err != nil {
		return err
	}
	nlri, err := path.NLRI.Serialize()
	if err != nil || !bytes.Equal(nlri, packet.NLRI) {
		return fmt.Errorf("MUP draft-01 T1ST did not round-trip")
	}
	attr, err := path.Attributes[0].Serialize()
	if err != nil || !bytes.Equal(attr, packet.Attributes[0]) {
		return fmt.Errorf("EVPN or Color flags did not round-trip")
	}
	return nil
}
