package demux

import (
	"slices"
	"testing"
	"time"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"github.com/takehaya/vinbero/pkg/bgp"
)

type steppedRIB struct {
	*fakeSource
	step func(string)
}

func (r *steppedRIB) ListRoutes(f bgp.Family, h bgp.RouteHandler) error {
	r.step("before list")
	for _, ev := range r.rib[f] {
		h(ev)
		r.step(ev.VPN.Prefix)
	}
	return nil
}

func unicastEvent(f bgp.Family) bgp.RouteEvent {
	ev := peerEvent(f, "192.0.2.1")
	ev.Unicast = &bgp.UnicastRoute{Prefix: "10.0.0.0/24"}
	if f == bgp.FamilyIPv6Unicast {
		ev.Unicast.Prefix = "2001:db8::/64"
	}
	return ev
}

// Hold the replay on either side of each row and inside the scope. Both
// unicast withdrawals must finish there. A VPN withdrawal admitted at the
// same point must follow the snapshot, even if its row hasn't arrived yet.
func TestUnicastDuringVPNReplay(t *testing.T) {
	first := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	last := vpnEvent("65000:1", "10.0.1.0/24", 0x0013)
	for _, at := range []string{"enter", "before list", first.VPN.Prefix, last.VPN.Prefix, "exit"} {
		t.Run(at, func(t *testing.T) {
			held, resume := make(chan struct{}), make(chan struct{})
			step := func(where string) {
				if at == where {
					close(held)
					<-resume
				}
			}
			src := &steppedRIB{&fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{bgp.FamilyVPNv4: {first, last}}}, step}
			d := New(src, src, nil)
			admitted := make(chan struct{})
			if _, err := d.RegisterBuiltin("monitor", []bgp.Family{bgp.FamilyVPNv4}, func(bgp.RouteEvent) { close(admitted) }); err != nil {
				t.Fatal(err)
			}
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			v4, v6 := unicastEvent(bgp.FamilyIPv4Unicast), unicastEvent(bgp.FamilyIPv6Unicast)
			src.emit(v4)
			src.emit(v6)
			replayed := make(chan error, 1)
			go func() {
				replayed <- d.ReplayBuiltinScoped("applier", []bgp.Family{bgp.FamilyVPNv4}, func(deliver func() error) error {
					step("enter")
					err := deliver()
					step("exit")
					return err
				})
			}()
			<-held
			done := make(chan struct{})
			go func() {
				v4.IsWithdraw, v6.IsWithdraw = true, true
				src.emit(v4)
				src.emit(v6)
				close(done)
			}()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				close(resume)
				err := <-replayed
				<-done
				t.Fatalf("unicast stalled behind VPN replay (replay error %v)", err)
			}
			withdrawn := make(chan struct{})
			go func() {
				src.emit(vpnWithdraw(last.VPN.RD, last.VPN.Prefix))
				close(withdrawn)
			}()
			<-admitted
			if d.consumers[1].view.mu.TryLock() {
				d.consumers[1].view.mu.Unlock()
				t.Error("VPN view unlocked inside the replay scope")
			}
			close(resume)
			if err := <-replayed; err != nil {
				t.Fatal(err)
			}
			<-withdrawn
			var vpn, uni []string
			for _, ev := range got.got {
				op := "+"
				if ev.IsWithdraw {
					op = "-"
				}
				if ev.VPN != nil {
					vpn = append(vpn, op+ev.VPN.Prefix)
				} else {
					uni = append(uni, op+ev.Unicast.Prefix)
				}
			}
			if !slices.Equal(vpn, []string{"+10.0.0.0/24", "+10.0.1.0/24", "-10.0.1.0/24"}) ||
				!slices.Equal(uni, []string{"+10.0.0.0/24", "+2001:db8::/64", "-10.0.0.0/24", "-2001:db8::/64"}) {
				t.Fatalf("VPN %v, unicast %v", vpn, uni)
			}
		})
	}
}

// Registration, replay, retraction and rollback must all use the same
// history. A live withdrawal while the claim is held must empty it.
func TestUnicastReplayClaimRollback(t *testing.T) {
	for _, late := range []bool{false, true} {
		t.Run(map[bool]string{true: "late registration", false: "mixed replay"}[late], func(t *testing.T) {
			ev := unicastEvent(bgp.FamilyIPv6Unicast)
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{ev.Family: {ev}}}
			d := New(src, src, nil)
			if late {
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
			}
			defer d.Stop()
			var got collector
			if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
				t.Fatal(err)
			}
			if !late {
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				families := []bgp.Family{bgp.FamilyVPNv4, ev.Family}
				err := d.ReplayBuiltinScoped("applier", families, func(deliver func() error) error {
					v := d.consumers[0].viewFor(ev.Family)
					if v.mu.TryLock() {
						v.mu.Unlock()
						t.Error("mixed replay left the unicast view open")
					}
					return deliver()
				})
				if err != nil {
					t.Fatal(err)
				}
			}
			d.SetDelegation("operator", func(e bgp.RouteEvent) bool { return e.Family == ev.Family })
			d.RetractClaimedFromBuiltins()
			src.emit(withdrawal(ev))
			d.SetDelegation("operator", nil)
			d.RefreshBuiltinClaims()
			if got.len() != 2 || got.got[0].IsWithdraw || !got.got[1].IsWithdraw {
				t.Fatalf("want one advertisement and one retraction, got %+v", got.got)
			}
		})
	}
}

// A unicast route that is still announced must return when the claim on it is
// rolled back: the peer does not send it again.
func TestUnicastRefreshRedelivers(t *testing.T) {
	ev := unicastEvent(bgp.FamilyIPv6Unicast)
	src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{ev.Family: {ev}}}
	d := New(src, src, nil)
	var got collector
	if _, err := d.RegisterBuiltin("applier", nil, got.handle); err != nil {
		t.Fatal(err)
	}
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	defer d.Stop()
	src.emit(ev)
	d.SetDelegation("operator", func(e bgp.RouteEvent) bool { return e.Family == ev.Family })
	d.RetractClaimedFromBuiltins()
	d.SetDelegation("operator", nil)
	d.RefreshBuiltinClaims()
	if got.len() != 3 || got.got[0].IsWithdraw || !got.got[1].IsWithdraw || got.got[2].IsWithdraw {
		t.Fatalf("want advertisement, retraction, advertisement, got %+v", got.got)
	}
}

// The two views of a consumer progress independently, but its handler must
// never run twice at once. Hold it in a call from one view and deliver a
// route through the other.
func TestBuiltinHandlerSerialAcrossViews(t *testing.T) {
	vpn := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	uni := unicastEvent(bgp.FamilyIPv6Unicast)
	for _, order := range [][2]bgp.Family{{vpn.Family, uni.Family}, {uni.Family, vpn.Family}} {
		t.Run(string(order[0])+" first", func(t *testing.T) {
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{vpn.Family: {vpn}}}
			d := New(src, src, nil)
			entered, resume := make(chan bgp.Family, 2), make(chan struct{})
			if _, err := d.RegisterBuiltin("applier", nil, func(ev bgp.RouteEvent) {
				entered <- ev.Family
				<-resume
			}); err != nil {
				t.Fatal(err)
			}
			if err := d.Start(); err != nil {
				t.Fatal(err)
			}
			defer d.Stop()
			done := make(chan error, 2)
			deliver := func(f bgp.Family) {
				if f == uni.Family {
					src.emit(uni)
					done <- nil
					return
				}
				done <- d.ReplayBuiltin("applier", []bgp.Family{f})
			}
			go deliver(order[0])
			if f := <-entered; f != order[0] {
				t.Fatalf("handler got %s, want %s", f, order[0])
			}
			go deliver(order[1])
			// The second delivery holds its own view from just before it
			// calls the handler until the handler returns.
			second := d.consumers[0].viewFor(order[1])
			for second.mu.TryLock() {
				second.mu.Unlock()
				time.Sleep(time.Millisecond)
			}
			select {
			case f := <-entered:
				t.Errorf("handler entered for %s during its call for %s", f, order[0])
				entered <- f
			case <-time.After(100 * time.Millisecond):
			}
			close(resume)
			for range order {
				if err := <-done; err != nil {
					t.Error(err)
				}
			}
			if f := <-entered; f != order[1] {
				t.Errorf("handler got %s second, want %s", f, order[1])
			}
		})
	}
}

// A callback can reuse the caller's slice, but the snapshot must keep
// reading the families whose views it locked.
func TestBuiltinReplayKeepsSelectedFamilies(t *testing.T) {
	first := vpnEvent("65000:1", "10.0.0.0/24", 0x0013)
	last := peerEvent(bgp.FamilyEVPN, "192.0.2.2")
	other := unicastEvent(bgp.FamilyIPv6Unicast)
	for _, at := range []string{"scoped", "registration", "live before snapshot"} {
		t.Run(at, func(t *testing.T) {
			src := &fakeSource{rib: map[bgp.Family][]bgp.RouteEvent{
				first.Family: {first}, last.Family: {last}, other.Family: {other},
			}}
			var logger *zap.Logger
			if at == "live before snapshot" {
				// The registration log runs after publication, before ListRoutes.
				delete(src.rib, first.Family)
				core, _ := observer.New(zap.InfoLevel)
				logger = zap.New(core, zap.Hooks(func(entry zapcore.Entry) error {
					if entry.Message == "BGP demux consumer registered" {
						src.emit(first)
					}
					return nil
				}))
			}
			d := New(src, src, logger)
			want := []bgp.Family{first.Family, last.Family}
			var got []bgp.Family
			handler := func(ev bgp.RouteEvent) {
				got = append(got, ev.Family)
				want[1] = other.Family
			}
			if at != "scoped" {
				if err := d.Start(); err != nil {
					t.Fatal(err)
				}
				defer d.Stop()
				if _, err := d.RegisterBuiltin("applier", want, handler); err != nil {
					t.Fatal(err)
				}
			} else {
				if _, err := d.RegisterBuiltin("applier", nil, handler); err != nil {
					t.Fatal(err)
				}
				if err := d.ReplayBuiltinScoped("applier", want, func(deliver func() error) error {
					want[1] = other.Family
					return deliver()
				}); err != nil {
					t.Fatal(err)
				}
			}
			if !slices.Equal(got, []bgp.Family{first.Family, last.Family}) {
				t.Fatalf("replay switched families during delivery: %v", got)
			}
		})
	}
}
