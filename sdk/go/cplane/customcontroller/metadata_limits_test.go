package customcontroller

import (
	"fmt"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/sdk/go/cplane"
)

// metadataSender advertises with the metadata given in its routing object.
func metadataSender(metadata string) string {
	return `{"schema_version":1,"routing":{"prefix":"10.1.0.0/16","next_hop":"2001:db8::1"` + metadata + `}}`
}

// numbered joins n copies of format, numbered from 2 on.
func numbered(n int, format string) string {
	items := make([]string, n)
	for i := range items {
		items[i] = fmt.Sprintf(format, i+2)
	}
	return strings.Join(items, ",")
}

// The host refuses an advertisement whose metadata repeats a value or goes
// past its limits, and it would refuse it on every declaration, so such a
// sender without a headend is refused when it is registered.
func TestAdvertisedMetadataTheHostRefusesIsRefused(t *testing.T) {
	for _, tc := range []struct{ name, metadata, want string }{
		{"duplicate large community", `,"large_communities":["65000:1:1","65000:1:1"]`, "duplicate large community 65000:1:1"},
		{"too many large communities", `,"large_communities":[` + numbered(33, `"65000:1:%d"`) + `]`, "33 large communities, limit 32"},
		{"duplicate sub-sub-TLV type", `,"prefix_sid_sub_sub_tlvs":[{"type":7,"value_hex":"01"},{"type":7,"value_hex":"02"}]`,
			"duplicate Prefix-SID Sub-Sub-TLV type 7"},
		{"too many sub-sub-TLVs", `,"prefix_sid_sub_sub_tlvs":[` + numbered(17, `{"type":%d,"value_hex":""}`) + `]`, "17 Prefix-SID Sub-Sub-TLVs, limit 16"},
		{"sub-sub-TLV value too long", `,"prefix_sid_sub_sub_tlvs":[{"type":7,"value_hex":"` + strings.Repeat("00", 257) + `"}]`,
			"value length 257 exceeds limit 256"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := metadataSender(tc.metadata)
			host := &recordingHost{}
			g := senderGrants
			g.Capabilities = []string{"local_sid", "advertise"}
			_, err := New([]byte(data), g, &cplane.Client{Host: host}, nil)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("New: %v, want an error containing %q", err, tc.want)
			}
			if len(host.calls) != 0 {
				t.Fatalf("declared %d kinds before refusing", len(host.calls))
			}
		})
	}
	// The limits themselves are accepted.
	data := metadataSender(`,"large_communities":[` + numbered(32, `"65000:1:%d"`) + `],"prefix_sid_sub_sub_tlvs":[{"type":7,"value_hex":"` + strings.Repeat("00", 256) + `"}]`)
	if _, err := New([]byte(data), senderGrants, &cplane.Client{Host: &recordingHost{}}, nil); err != nil {
		t.Fatalf("metadata at the limits: %v", err)
	}
}

// A configuration passed as typed values goes through the same check.
func TestTypedAdvertisedMetadataTheHostRefusesIsRefused(t *testing.T) {
	config := Config{ReceiveNone: true, Behavior: 0x8001, Locator: "main", Slot: 33, Prefix: "10.1.0.0/16", VRF: "vpn-a", NextHop: "2001:db8::1",
		LargeCommunities: []cplane.LargeCommunity{{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 1}, {GlobalAdmin: 65000, LocalData1: 1, LocalData2: 1}}}
	if _, err := NewWithConfig(config, &cplane.Client{Host: &recordingHost{}}, nil); err == nil || !strings.Contains(err.Error(), "duplicate large community") {
		t.Fatalf("NewWithConfig: %v, want a duplicate large community refusal", err)
	}
	config.ReceiveNone = false
	c, err := NewWithConfig(config, &cplane.Client{Host: &recordingHost{}}, nil)
	if err != nil || c.config.advertises() {
		t.Fatalf("NewWithConfig: %v, want only the headend and local SID", err)
	}
}

// A configuration that advertises nothing does not use its metadata keys.
// It worked before they were checked, so it still starts, and says that
// they are ignored.
func TestReceiverMetadataKeysAreIgnoredWithAWarning(t *testing.T) {
	data := `{"schema_version":1,"routing":{"large_communities":["65000:1:1","65000:1:1"],"prefix_sid_sub_sub_tlvs":[{"type":1,"value_hex":"zz"}]}}`
	var warnings []string
	log := func(level cplane.LogLevel, msg string) {
		if level == cplane.LogWarn {
			warnings = append(warnings, msg)
		}
	}
	if _, err := New([]byte(data), senderGrants, &cplane.Client{Host: &recordingHost{}}, log); err != nil {
		t.Fatalf("receive-only configuration with metadata keys: %v", err)
	}
	if len(warnings) != 1 || !strings.Contains(warnings[0], "routing.prefix_sid_sub_sub_tlvs and routing.large_communities") {
		t.Fatalf("warnings = %q, want one naming both metadata keys", warnings)
	}
}

func TestHeadendSurvivesInvalidAdvertisedMetadata(t *testing.T) {
	for _, tc := range []struct {
		name           string
		caps           []string
		metadata, want string
	}{
		{"no grant", []string{"headend", "local_sid"}, `,"large_communities":["invalid"]`, "large_communities"},
		{"no SID", []string{"headend", "advertise"}, `,"large_communities":["invalid"]`, "large_communities"},
		{"duplicate", senderGrants.Capabilities, `,"large_communities":["65000:1:1","65000:1:1"]`, "duplicate large community"},
		{"bad hex", senderGrants.Capabilities, `,"prefix_sid_sub_sub_tlvs":[{"type":7,"value_hex":"zz"}]`, "invalid hex"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := senderGrants
			g.Capabilities = tc.caps
			h := &recordingHost{}
			var warnings []string
			log := func(level cplane.LogLevel, msg string) {
				if level == cplane.LogWarn {
					warnings = append(warnings, msg)
				}
			}
			c, err := New([]byte(metadataSender(tc.metadata)), g, &cplane.Client{Host: h}, log)
			if err != nil {
				t.Fatal(err)
			}
			c.Update([]cplane.Event{
				{Kind: cplane.EventLocalSID, LocalSID: cplane.LocalSIDAllocated{Name: "self", SID: "fd00::1"}},
				{Kind: cplane.EventRoute, Route: cplane.Route{Family: "vpnv4", Prefix: "10.2.0.0/24", SRv6SID: "fd00:2::1", EndpointBehavior: 0x8001}},
				{Kind: cplane.EventEndOfReplay, ReplaySource: cplane.BGPSource},
			})
			c.Tick(1)
			var headend bool
			for _, call := range h.calls {
				if call.kind == cplane.Advertise && len(call.data) > 0 {
					t.Fatal("advertised despite unusable metadata")
				}
				if call.kind == cplane.HeadendV4 && len(call.data) > 0 {
					headend = true
				}
			}
			if !headend || len(warnings) != 1 || !strings.Contains(warnings[0], tc.want) {
				t.Fatalf("calls %v, warnings %v", h.calls, warnings)
			}
		})
	}
}

type withdrawalHost struct {
	recordingHost
	attempts int
}

func (h *withdrawalHost) Commit(id uint64) cplane.Status {
	if h.calls[id-1].kind == cplane.Advertise {
		h.attempts++
		if h.attempts == 1 {
			return cplane.StatusInternal
		}
	}
	return cplane.StatusOK
}

func TestSIDEventPreservesWithdrawal(t *testing.T) {
	h := &withdrawalHost{}
	data := metadataSender(`,"large_communities":["65000:1:1","65000:1:1"]`)
	c, err := New([]byte(data), senderGrants, &cplane.Client{Host: h}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c.Update([]cplane.Event{{Kind: cplane.EventLocalSID, LocalSID: cplane.LocalSIDAllocated{Name: localSIDName, SID: "fd00::1"}}})
	c.Tick(1)
	if h.attempts != 2 {
		t.Fatalf("withdrawal attempts = %d, want a retry after the SID event", h.attempts)
	}
}
