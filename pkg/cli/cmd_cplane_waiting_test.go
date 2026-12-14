package cli

import (
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
)

// The draining local SIDs of an unrestored plugin are listed under it, each
// with the earliest it can end, or with what ends it when nothing else does.
func TestPrintWaitingDrains(t *testing.T) {
	out, err := captureStdout(t, func() error {
		return printUnrestoredCplanePlugins([]*v1.UnrestoredCplanePlugin{{
			Name: "broken",
			WaitingDrains: []*v1.WaitingLocalSID{
				{Name: "self", Sid: "fd00:1:1:1::", Phase: "draining", NotBefore: timestamppb.New(time.Unix(1000, 0))},
				{Name: "held", Sid: "fd00:1:1:2::", Phase: "held"},
			},
		}})
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"Draining local SIDs of those plugins:",
		"fd00:1:1:1::", "not before " + time.Unix(1000, 0).Local().Format(time.RFC3339),
		"fd00:1:1:2::", "no end time known",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("output lacks %q:\n%s", want, out)
		}
	}
	out, err = captureStdout(t, func() error {
		return printUnrestoredCplanePlugins([]*v1.UnrestoredCplanePlugin{{Name: "broken"}})
	})
	if err != nil || strings.Contains(out, "Draining") {
		t.Fatalf("a plugin without drains listed some: %q %v", out, err)
	}
}
