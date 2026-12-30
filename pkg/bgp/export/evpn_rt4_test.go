package export

import (
	"errors"
	"net/netip"
	"slices"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

// The FDB pass runs even after the segment and its last bridge are gone.
func TestRT4WithdrawalRetry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		newRD string
	}{
		{"delete", ""},
		{"replace RD", "65000:201"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e, adv, _ := newTestEVPNExporter(t)
			if err := e.EnableES(testESI, "65000:200", testLocalPE); err != nil {
				t.Fatal(err)
			}
			adv.esWithdrawErr = errors.New("withdraw failed")
			if tc.newRD == "" {
				e.DisableES(testESI)
			} else if err := e.EnableES(testESI, tc.newRD, testLocalPE); err != nil {
				t.Fatal(err)
			}
			if got := e.PendingRT4Withdrawals(); got != 1 {
				t.Fatalf("pending withdrawals = %d, want 1", got)
			}
			core, logs := observer.New(zap.InfoLevel)
			e.logger = zap.New(core)
			adv.esWithdrawErr = nil
			e.WithdrawGoneMACs()
			want := bgp.EVPNESKey{RD: "65000:200", ESI: testESI}
			if !slices.Equal(adv.withdrawnES, []bgp.EVPNESKey{want}) {
				t.Fatalf("after one pass: %v, want successful withdrawal of %v", adv.esOps, want)
			}
			e.WithdrawGoneMACs()
			if len(adv.withdrawnES) != 1 || e.PendingRT4Withdrawals() != 0 || logs.Len() != 1 {
				t.Errorf("want one completed retry, got operations %v, logs %v", adv.esOps, logs.All())
			}
			if rd, ok := e.RDForESI(testESI); rd != tc.newRD || ok != (tc.newRD != "") {
				t.Errorf("RD after retry = %q, %v, want %q", rd, ok, tc.newRD)
			}
		})
	}
}

func TestRT4WithdrawalRecreate(t *testing.T) {
	for _, failPush := range []bool{false, true} {
		e, adv, _ := newTestEVPNExporter(t)
		core, logs := observer.New(zap.WarnLevel)
		e.logger = zap.New(core)
		if err := e.EnableES(testESI, "70000:1", testLocalPE); err != nil {
			t.Fatal(err)
		}
		adv.esWithdrawErr = errors.New("withdraw failed")
		e.DisableES(testESI)
		e.WithdrawGoneMACs()
		e.WithdrawGoneMACs()
		if len(adv.esOps) != 4 || logs.Len() != 1 {
			t.Errorf("operations %v, warnings %d, want three attempts and one warning", adv.esOps, logs.Len())
		}
		adv.esWithdrawErr = nil
		if failPush {
			adv.pushErr = errors.New("push failed")
		}
		// Another address and another spelling of the RD share the session key.
		if err := e.EnableES(testESI, "1.4464:1", netip.MustParseAddr("fd00:101::").As16()); !errors.Is(err, adv.pushErr) {
			t.Fatal(err)
		}
		e.WithdrawGoneMACs()
		e.WithdrawGoneMACs()
		if e.PendingRT4Withdrawals() != 0 {
			t.Errorf("still pending after re-creation and two passes: %v", adv.esOps)
		}
		if failPush {
			if len(adv.withdrawnES) != 1 || adv.withdrawnES[0].RD != "70000:1" {
				t.Errorf("failed re-creation lost the withdrawal: %v", adv.esOps)
			}
		} else if len(adv.withdrawnES) != 0 {
			t.Errorf("late withdrawal of the new RT4: %v", adv.esOps)
		}
	}
}

func TestRT4WithdrawalTeardown(t *testing.T) {
	for _, how := range []string{"delete", "close", "detach"} {
		t.Run(how, func(t *testing.T) {
			e, adv, _ := newTestEVPNExporter(t)
			adv.esWithdrawErr = errors.New("withdraw failed")
			for _, rd := range []string{"65000:200", "65000:201", "65000:202"} {
				if err := e.EnableES(testESI, rd, testLocalPE); err != nil {
					t.Fatal(err)
				}
			}
			if got := e.PendingRT4Withdrawals(); got != 2 {
				t.Fatalf("pending withdrawals = %d, want both old RDs", got)
			}
			adv.esWithdrawErr = nil
			switch how {
			case "delete":
				e.DisableES(testESI)
			case "close":
				e.Close()
			case "detach":
				e.Detach()
			}
			var got []string
			for _, key := range adv.withdrawnES {
				got = append(got, key.RD)
			}
			slices.Sort(got)
			want := []string{"65000:200", "65000:201", "65000:202"}
			if how == "detach" {
				want = nil
			}
			if !slices.Equal(got, want) {
				t.Errorf("withdrew %v, want %v", got, want)
			}
			e.WithdrawGoneMACs()
			if len(adv.withdrawnES) != len(got) || e.PendingRT4Withdrawals() != 0 {
				t.Errorf("late withdrawal after %s: %v", how, adv.esOps)
			}
		})
	}
}

func TestRT4WithdrawalCloseWhileUnavailable(t *testing.T) {
	e, adv, _ := newTestEVPNExporter(t)
	if err := e.EnableES(testESI, "65000:200", testLocalPE); err != nil {
		t.Fatal(err)
	}
	adv.esWithdrawErr = bgp.ErrSessionNotStarted
	e.Close()
	adv.esWithdrawErr = nil
	e.WithdrawGoneMACs()
	want := []string{"push fd00:100::", "withdraw 65000:200", "withdraw 65000:200"}
	if !slices.Equal(adv.esOps, want) || e.PendingRT4Withdrawals() != 0 || len(adv.withdrawnES) != 0 {
		t.Errorf("want a final retry at close and no later withdrawal, got %v", adv.esOps)
	}
}
