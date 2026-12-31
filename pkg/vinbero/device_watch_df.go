package vinbero

import (
	"container/list"
	"errors"
	"time"

	"github.com/vishvananda/netlink"
)

const dfPollBatch = 64

// The circuit book owns the rotation and its clock under L2Circuits.mu.
// The watcher handles the ticks in order with notifications and full dumps.
type dfPollPorts struct {
	ports   map[uint32]*list.Element
	queue   list.List
	ticker  *time.Ticker
	changed chan struct{}
}

// Immutable. Replacing the pointer invalidates a lookup that was in flight
// when a circuit was replaced, even on the same device and VLAN.
type dfPort struct {
	index        uint32
	refs         int
	name, mac    string
	pruneOnSweep bool
}

func (p *dfPollPorts) reset() {
	p.ports = nil
	p.queue.Init()
	p.updateTicker()
}

func (p *dfPollPorts) updateTicker() {
	if (p.ticker != nil) == (len(p.ports) != 0) {
		return
	}
	if p.ticker == nil {
		p.ticker = time.NewTicker(time.Second)
	} else {
		p.ticker.Stop()
		p.ticker = nil
	}
	select {
	case p.changed <- struct{}{}:
	default: // the watcher reads the latest clock
	}
}

func (p *dfPollPorts) change(index uint32, delta int, link LinkID) {
	el := p.ports[index]
	if el == nil && delta <= 0 {
		return
	}
	next := dfPort{index: index}
	if el != nil {
		next = *el.Value.(*dfPort)
	}
	next.refs += delta
	if link.Ifindex == index {
		next.name, next.mac = link.Name, string(link.MAC)
		next.pruneOnSweep = false
	}
	switch {
	case next.refs == 0:
		p.queue.Remove(el)
		delete(p.ports, index)
	case el == nil:
		if p.ports == nil {
			p.ports = make(map[uint32]*list.Element)
		}
		p.ports[index] = p.queue.PushBack(&next)
	default:
		el.Value = &next
	}
	p.updateTicker()
}

func (c *L2Circuits) pollTick() <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.poll.ticker == nil {
		return nil
	}
	return c.poll.ticker.C
}

func (c *L2Circuits) nextDFPorts() []*dfPort {
	c.mu.Lock()
	defer c.mu.Unlock()
	q := &c.poll.queue
	ports := make([]*dfPort, min(dfPollBatch, q.Len()))
	for i := range ports {
		el := q.Front()
		ports[i] = el.Value.(*dfPort)
		q.MoveToBack(el)
	}
	return ports
}

func (c *L2Circuits) currentPortLocked(port *dfPort) bool {
	el := c.poll.ports[port.index]
	return el != nil && el.Value == port
}

func (c *L2Circuits) applyPortSample(port *dfPort, a *netlink.LinkAttrs, verified bool) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.currentPortLocked(port) || uint32(a.Index) != port.index {
		return false
	}
	// A live XDP link identifies the device across a missed rename or MAC
	// change. Without it, a mismatch can also mean a reused ifindex.
	changed := a.Name != port.name || string(a.HardwareAddr) != port.mac
	if changed && !verified && port.name != "" {
		return false
	}
	if changed || port.pruneOnSweep {
		c.poll.change(port.index, 0, LinkID{Ifindex: port.index, Name: a.Name, MAC: a.HardwareAddr})
	}
	c.sink.CircuitPortChanged(port.index, portRunning(a))
	return true
}

func (v *Vinbero) pollDFPorts(h linkLookup) {
	gone := map[uint32]*dfPort{}
	for _, p := range v.l2.nextDFPorts() {
		index := int(p.index)
		v.devMu.Lock()
		attached := v.byIfindex[index]
		hasXDP := attached != nil && attached.xdp != nil
		v.devMu.Unlock()
		link, err := h.LinkByIndex(index)
		if errors.As(err, &netlink.LinkNotFoundError{}) {
			if p.pruneOnSweep {
				continue
			}
			if _, confirm := h.LinkByIndex(index); errors.As(confirm, &netlink.LinkNotFoundError{}) {
				gone[p.index] = p
			}
			continue
		}
		if err != nil || !v.sameDFDevice(index, attached) || !v.l2.applyPortSample(p, link.Attrs(), hasXDP) {
			continue
		}
		v.bumMembersChanged(link)
		v.recordPortLoss(link.Attrs())
	}
	if len(gone) != 0 {
		// Batch confirmed deletions. deleteWhere holds the book lock
		// while checking that no circuit was replaced during the reads.
		v.deleteHeadendL2(func(i uint32) bool {
			p := gone[i]
			if p == nil || !v.l2.currentPortLocked(p) {
				return false
			}
			// recordMatches remembers this decision for all VLANs. If any
			// survive a map error, leave further cleanup to the minute sweep.
			next := *p
			next.pruneOnSweep = true
			v.l2.poll.ports[i].Value = &next
			return true
		})
	}
	v.flushLostPorts(h, false)
}

// A replacement can reuse even the name and MAC. For an attached port
// the XDP link identifies the original device. A read error proves nothing.
func (v *Vinbero) sameDFDevice(index int, before *deviceAttachment) bool {
	v.devMu.Lock()
	defer v.devMu.Unlock()
	if v.byIfindex[index] != before {
		return false
	}
	if before != nil {
		on, err := v.linkOnLocked(before)
		return err == nil && on
	}
	return true
}
