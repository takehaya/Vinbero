package cplane_test

import (
	"errors"
	"strings"
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"google.golang.org/protobuf/proto"
)

// A zero MaxChunkBytes means the documented 32 KiB host buffer: an entry
// beneath it goes whole and one above it is refused.
func TestDefaultChunkLimitIs32KiB(t *testing.T) {
	fits := cplane.HeadendEntry{TriggerPrefix: strings.Repeat("a", 20<<10)}
	if err := (&cplane.Client{Host: &recordingHost{}}).ApplyHeadendV4([]cplane.HeadendEntry{fits}); err != nil {
		t.Fatalf("20 KiB entry: %v", err)
	}
	tooBig := cplane.HeadendEntry{TriggerPrefix: strings.Repeat("a", 33<<10)}
	if err := (&cplane.Client{Host: &recordingHost{}}).ApplyHeadendV4([]cplane.HeadendEntry{tooBig}); !errors.Is(err, cplane.ErrEntryTooLarge) {
		t.Fatalf("33 KiB entry: %v, want ErrEntryTooLarge", err)
	}
}

func TestApplyErrorText(t *testing.T) {
	for _, tc := range []struct {
		err  *cplane.ApplyError
		want string
	}{
		{&cplane.ApplyError{Stage: "put", Status: cplane.StatusDenied}, "cplane: put failed with status 2"},
		{&cplane.ApplyError{Stage: "commit", Status: cplane.StatusInternal}, "cplane: commit failed with status 3"},
	} {
		if got := tc.err.Error(); got != tc.want {
			t.Fatalf("Error() = %q, want %q", got, tc.want)
		}
	}
}

func TestApplyWithoutHostFailsBeforeAnythingIsSent(t *testing.T) {
	client := &cplane.Client{}
	for _, tc := range []struct {
		name string
		call func() error
	}{
		{"headend v4", func() error { return client.ApplyHeadendV4(nil) }},
		{"headend v6", func() error { return client.ApplyHeadendV6(nil) }},
		{"advertise", func() error { return client.ApplyAdvertise(nil) }},
		{"local SIDs", func() error { return client.ApplyLocalSIDs(nil) }},
		{"composition", func() error { return client.ApplyComposition(cplane.Composition{Revision: 1}) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.call(); !errors.Is(err, cplane.ErrNoHost) {
				t.Fatalf("err = %v, want ErrNoHost", err)
			}
		})
	}
}

// chunkSize returns the encoded size of the one-entry set used below.
func chunkSize(t *testing.T, entry cplane.HeadendEntry) int {
	t.Helper()
	rec := &recordingHost{}
	if err := (&cplane.Client{Host: rec}).ApplyHeadendV4([]cplane.HeadendEntry{entry}); err != nil {
		t.Fatal(err)
	}
	if len(rec.chunks) != 1 {
		t.Fatalf("one entry produced %d chunks", len(rec.chunks))
	}
	return len(rec.chunks[0])
}

// An entry exactly at the limit fits; one byte more is refused. Two entries
// also fit in one chunk exactly at twice the limit and split one byte below
// it, because a chunk is only flushed when the next entry would exceed it.
func TestChunkBoundaryIsStrictlyAboveTheLimit(t *testing.T) {
	entry := cplane.HeadendEntry{TriggerPrefix: "10.0.0.0/24", Segments: []string{"fd00::1"}, SrcAddr: "fd00::2"}
	size := chunkSize(t, entry)
	for _, tc := range []struct {
		name   string
		limit  int
		count  int
		chunks int
		err    error
	}{
		{"single entry at the limit", size, 1, 1, nil},
		{"single entry one byte over", size - 1, 1, 0, cplane.ErrEntryTooLarge},
		{"two entries at twice the limit", 2 * size, 2, 1, nil},
		{"two entries one byte under twice the limit", 2*size - 1, 2, 2, nil},
		{"two entries at one entry per chunk", size, 2, 2, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingHost{}
			client := &cplane.Client{Host: rec, MaxChunkBytes: tc.limit}
			entries := make([]cplane.HeadendEntry, tc.count)
			for i := range entries {
				entries[i] = entry
			}
			err := client.ApplyHeadendV4(entries)
			if tc.err != nil {
				if !errors.Is(err, tc.err) {
					t.Fatalf("err = %v, want %v", err, tc.err)
				}
				if rec.commits != 0 || rec.aborts != 1 {
					t.Fatalf("failed set: %d commits, %d aborts", rec.commits, rec.aborts)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(rec.chunks) != tc.chunks || rec.commits != 1 || rec.aborts != 0 {
				t.Fatalf("%d chunks, %d commits, %d aborts; want %d chunks and one commit", len(rec.chunks), rec.commits, rec.aborts, tc.chunks)
			}
			for _, chunk := range rec.chunks {
				if len(chunk) > tc.limit {
					t.Fatalf("chunk is %d bytes, limit %d", len(chunk), tc.limit)
				}
			}
		})
	}
}

type putDeniedAfterHost struct {
	*recordingHost
	allowed, calls int
}

func (h *putDeniedAfterHost) Put(gen uint64, data []byte) cplane.Status {
	h.calls++
	if h.calls > h.allowed {
		return cplane.StatusDenied
	}
	return h.recordingHost.Put(gen, data)
}

// A failed Put, whether while flushing a full chunk or on the last one,
// abandons the whole transaction: no commit, and the staged declaration is
// closed with Abort.
func TestPutFailureAbortsTheTransaction(t *testing.T) {
	entry := cplane.HeadendEntry{TriggerPrefix: "10.0.0.0/24", Segments: []string{"fd00::1"}}
	size := chunkSize(t, entry)
	for _, tc := range []struct {
		name             string
		allowed, calls   int
		recorded, aborts int
	}{
		{"flushing a chunk before the set ends", 0, 1, 0, 1},
		{"the final chunk", 1, 2, 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rec := &recordingHost{}
			host := &putDeniedAfterHost{recordingHost: rec, allowed: tc.allowed}
			client := &cplane.Client{Host: host, MaxChunkBytes: size}
			err := client.ApplyHeadendV4([]cplane.HeadendEntry{entry, entry})
			var applyErr *cplane.ApplyError
			if !errors.As(err, &applyErr) || applyErr.Stage != "put" || applyErr.Status != cplane.StatusDenied {
				t.Fatalf("err = %v, want a put ApplyError with status Denied", err)
			}
			if host.calls != tc.calls || rec.commits != 0 || rec.aborts != tc.aborts || len(rec.chunks) != tc.recorded {
				t.Fatalf("%d puts, %d commits, %d aborts, %d recorded chunks", host.calls, rec.commits, rec.aborts, len(rec.chunks))
			}
		})
	}
}

// An opaque NLRI rides on an advertised route only for a host that reports
// FeatureOpaqueFamilies; routes before the gated one are still checked.
func TestOpaqueAdvertisementNeedsAndUsesTheHostFeature(t *testing.T) {
	routes := []cplane.AdvertisedRoute{
		{Family: "vpnv4", Prefix: "10.0.0.0/24", NextHop: "fd00::1", VRF: "vpn-a"},
		{Family: "slice_session_v4", VRF: "vpn-a", NextHop: "fd00::1", OpaqueNLRI: []byte{0x05, 1, 2, 3, 4}},
	}
	rec := &recordingHost{}
	plain := &cplane.Client{Host: featureRecordingHost{rec, cplane.FeatureScopedBGPMetadata}}
	if err := plain.ApplyAdvertise(routes); !errors.Is(err, cplane.ErrNoOpaqueFamilies) {
		t.Fatalf("err = %v, want ErrNoOpaqueFamilies", err)
	}
	if rec.begins != 0 {
		t.Fatal("refused set reached the host")
	}

	rec = &recordingHost{}
	client := &cplane.Client{Host: featureRecordingHost{rec, cplane.FeatureOpaqueFamilies}}
	if err := client.ApplyAdvertise(routes); err != nil {
		t.Fatal(err)
	}
	if len(rec.chunks) != 1 {
		t.Fatalf("%d chunks", len(rec.chunks))
	}
	var chunk v1.PluginApplyChunk
	if err := proto.Unmarshal(rec.chunks[0], &chunk); err != nil {
		t.Fatal(err)
	}
	want := &v1.PluginApplyChunk{AdvertisedRoutes: []*v1.PluginAdvertisedRoute{
		{Family: "vpnv4", Prefix: "10.0.0.0/24", NextHop: "fd00::1", Vrf: "vpn-a"},
		{Family: "slice_session_v4", NextHop: "fd00::1", Vrf: "vpn-a", OpaqueNlri: []byte{0x05, 1, 2, 3, 4}},
	}}
	if !proto.Equal(&chunk, want) {
		t.Fatalf("chunk = %v, want %v", &chunk, want)
	}
}

func TestSRPolicyFeatureAndWire(t *testing.T) {
	h := &recordingHost{}
	c := cplane.Client{Host: featureRecordingHost{h, cplane.FeatureLocalSIDCSID}}
	if err := c.ApplySRPolicies(nil); !errors.Is(err, cplane.ErrNoSRPolicy) || h.begins != 0 {
		t.Fatalf("old host: %v, begins %d", err, h.begins)
	}
	c.Host = featureRecordingHost{h, cplane.FeatureSRPolicy}
	e := cplane.SRPolicyCandidate{Color: 11, Endpoint: "2001:db8::1", Preference: 90, Segments: []string{"fd00::1", "fd00::2"}}
	if err := c.ApplySRPolicies([]cplane.SRPolicyCandidate{e}); err != nil {
		t.Fatal(err)
	}
	var chunk v1.PluginApplyChunk
	if h.kind != 7 || len(h.chunks) != 1 || proto.Unmarshal(h.chunks[0], &chunk) != nil || len(chunk.SrPolicies) != 1 {
		t.Fatal(h)
	}
	got := chunk.SrPolicies[0]
	if got.Endpoint != e.Endpoint || got.Preference != 90 || got.Color != 11 || len(got.Lists) != 1 || got.Lists[0].Segments[1] != "fd00::2" {
		t.Fatal(got)
	}
	e.Lists = []cplane.SegmentList{{Weight: 1, Segments: e.Segments}, {Weight: 3, Segments: []string{"fd00::3"}}}
	e.Segments = nil
	if err := c.ApplySRPolicies([]cplane.SRPolicyCandidate{e}); err != nil {
		t.Fatal(err)
	}
	if err := proto.Unmarshal(h.chunks[len(h.chunks)-1], &chunk); err != nil {
		t.Fatal(err)
	}
	if ls := chunk.SrPolicies[0].Lists; len(ls) != 2 || ls[0].Weight != 1 || ls[1].Weight != 3 {
		t.Fatal(ls)
	}
}

func TestPublishFeatureAndWire(t *testing.T) {
	h := &recordingHost{}
	c := cplane.Client{Host: featureRecordingHost{h, cplane.FeatureObservation}}
	if err := c.Publish(nil); !errors.Is(err, cplane.ErrNoPublish) || h.begins != 0 {
		t.Fatal(err)
	}
	c.Host = featureRecordingHost{h, cplane.FeaturePublish}
	if err := c.Publish([]cplane.Publication{{Key: []byte{0xff}, Value: []byte{0}}}); err != nil {
		t.Fatal(err)
	}
	var chunk v1.PluginApplyChunk
	if h.kind != 9 || len(h.chunks) != 1 || proto.Unmarshal(h.chunks[0], &chunk) != nil || len(chunk.Publications) != 1 || string(chunk.Publications[0].Key) != "\xff" || string(chunk.Publications[0].Value) != "\x00" {
		t.Fatal(h)
	}
}
