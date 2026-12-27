// Package observe decodes the host's reports of outstanding declarations.
package observe

import (
	"github.com/takehaya/vinbero/sdk/go/cplane"
	"github.com/takehaya/vinbero/sdk/go/cplane/wire"
)

const Self = "self"

type State uint32
type Reason uint32

const (
	Waiting    State = 1
	Failed     State = 2
	Suppressed State = 3
)

const (
	Binding        Reason = 1
	Locator        Reason = 2
	SID            Reason = 3
	Lease          Reason = 4
	Forwarding     Reason = 5
	Hold           Reason = 6
	Encoding       Reason = 7
	Advertise      Reason = 8
	Withdraw       Reason = 9
	VRFCap         Reason = 10
	SharedKey      Reason = 11
	Apply          Reason = 12
	GroupSize      Reason = 13
	Capacity       Reason = 14
	NotInstallable Reason = 15
	Unprobed       Reason = 24
)

type ItemStatus struct {
	State  State
	Reason Reason
	Text   string
}

// Decode reads a non-removed self value. Unknown enum values survive.
func Decode(value []byte) (ItemStatus, error) {
	var s ItemStatus
	d := wire.NewDecoder(value)
	for d.Next() {
		switch d.Field {
		case 1, 2:
			if d.Type != wire.Varint || d.Uint > 1<<32-1 {
				return ItemStatus{}, wire.ErrMalformed
			}
			if d.Field == 1 {
				s.State = State(d.Uint)
			} else {
				s.Reason = Reason(d.Uint)
			}
		case 3:
			if d.Type != wire.Bytes {
				return ItemStatus{}, wire.ErrMalformed
			}
			s.Text = string(d.Bytes)
		}
	}
	if d.Err() != nil || s.State == 0 || s.Reason == 0 {
		return ItemStatus{}, wire.ErrMalformed
	}
	return s, nil
}

// View holds only outstanding items. The zero value works on older hosts.
// Delay decisions based on Items while Replaying is true.
type View struct {
	Items     map[string]ItemStatus
	Replaying bool
}

// Update accepts any batch. Only self events and its replay markers count.
func (v *View) Update(events []cplane.Event) error {
	for _, e := range events {
		switch e.Kind {
		case cplane.EventStartOfReplay, cplane.EventEndOfReplay:
			if e.Observation.Topic == Self {
				v.Replaying = e.Kind == cplane.EventStartOfReplay
				if v.Replaying {
					clear(v.Items)
				}
			}
		case cplane.EventObservation:
			o := e.Observation
			if o.Topic != Self {
				continue
			}
			if o.Removed {
				delete(v.Items, o.Key)
				continue
			}
			s, err := Decode(o.Value)
			if err != nil {
				return err
			}
			if v.Items == nil {
				v.Items = make(map[string]ItemStatus)
			}
			v.Items[o.Key] = s
		}
	}
	return nil
}
