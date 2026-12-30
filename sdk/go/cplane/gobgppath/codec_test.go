package gobgppath

import (
	"bytes"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

func TestPacketCodecRejectsLossyDecoders(t *testing.T) {
	for name, offset := range map[string]int{"Layer 2": 6, "Multicast": 14, "Color": 21, "T1ST": -1} {
		t.Run(name, func(t *testing.T) {
			err := checkPacketCodec(func(p *cplane.BGPPath) (*Path, error) {
				// Simulate a packet library that requires a source length
				// octet or discards flag bits during decoding.
				changed := *p
				if offset < 0 {
					changed.NLRI = append(bytes.Clone(p.NLRI), 0)
					changed.NLRI[3]++
				} else {
					changed.Attributes = [][]byte{bytes.Clone(p.Attributes[0])}
					changed.Attributes[0][offset] = 0
				}
				return DecodePacket(&changed)
			})
			if err == nil {
				t.Fatal("accepted a codec that changed the wire representation")
			}
		})
	}
}
