package cli

import (
	"testing"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

func TestResolveLocatorBehavior_ReplaceCSID(t *testing.T) {
	for _, in := range []string{"replace_csid", "replace-csid", "REPLACE_CSID", "LOCATOR_BEHAVIOR_MODE_REPLACE_CSID"} {
		got, err := resolveLocatorBehavior(in)
		if err != nil {
			t.Fatalf("resolveLocatorBehavior(%q): %v", in, err)
		}
		if got != v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_REPLACE_CSID {
			t.Errorf("resolveLocatorBehavior(%q) = %v, want REPLACE_CSID", in, got)
		}
	}
	if got := formatLocatorBehavior(v1.LocatorBehaviorMode_LOCATOR_BEHAVIOR_MODE_REPLACE_CSID); got != "REPLACE_CSID" {
		t.Errorf("formatLocatorBehavior(REPLACE_CSID) = %q, want REPLACE_CSID", got)
	}
}

func TestParseSegmentMetaFlag(t *testing.T) {
	got, err := parseSegmentMetaFlag("0x0065:48/16/16/48,,105:48/0/16/0")
	if err != nil {
		t.Fatalf("parseSegmentMetaFlag: %v", err)
	}
	if len(got) != 3 {
		t.Fatalf("len = %d, want 3", len(got))
	}
	if got[0].EndpointBehavior != 0x0065 || got[0].BlockLen != 48 || got[0].NodeLen != 16 || got[0].FuncLen != 16 || got[0].ArgLen != 48 {
		t.Errorf("meta[0] = %+v", got[0])
	}
	if got[1].EndpointBehavior != 0 || got[1].BlockLen != 0 {
		t.Errorf("meta[1] = %+v, want zero", got[1])
	}
	if got[2].EndpointBehavior != 105 || got[2].BlockLen != 48 || got[2].NodeLen != 0 || got[2].FuncLen != 16 || got[2].ArgLen != 0 {
		t.Errorf("meta[2] = %+v", got[2])
	}

	if got, err := parseSegmentMetaFlag(""); err != nil || got != nil {
		t.Fatalf("empty parseSegmentMetaFlag = (%v, %v), want (nil, nil)", got, err)
	}
	for _, bad := range []string{"0x0065", "0x0065:48/16/16", "0x10000:48/16/16/0", "0x0065:300/16/16/0"} {
		if _, err := parseSegmentMetaFlag(bad); err == nil {
			t.Errorf("parseSegmentMetaFlag(%q) succeeded, want error", bad)
		}
	}
}
