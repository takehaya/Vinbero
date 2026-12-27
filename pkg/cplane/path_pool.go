package cplane

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"

	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/pkg/headend"
	"github.com/takehaya/vinbero/pkg/prober"
	"go.uber.org/zap"
)

type pathMaps interface {
	ListEcmpGroupOwners() (map[uint32]bpf.OwnerTag, error)
	ListEcmpGroups() (map[uint32]*bpf.EcmpGroupInfo, error)
	ListHeadendV4IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error)
	ListHeadendV6IDs() (map[bpf.HeadendID]*bpf.HeadendEntry, error)
	RestoreHeadendOwner(bpf.HeadendID, uint32, bpf.OwnerTag) error
	GetEcmpGroup(uint32) (*bpf.EcmpGroupInfo, []*bpf.HeadendEntry, error)
	PutEcmpGroupPolicy(uint32, []bpf.EcmpPath, bpf.OwnerTag, uint8, bool) error
	DeleteEcmpGroup(uint32, bpf.OwnerTag) error
}

var _ pathMaps = (*bpf.MapOperations)(nil)

type pathProber interface {
	RegisterShared(uint32, []prober.Target)
	Unregister(uint32)
}

const pluginGroupLimit = 1024

var errPathCapacity = errors.New("plugin ECMP group capacity exhausted")

// All access is under the manager's applyMu. No registration or instance
// owns an id. A successor sees the same groups until it changes the keys.
type pathPool struct {
	logger   *zap.Logger
	maps     pathMaps
	store    *Store
	prober   pathProber
	next     uint32
	reserved map[uint32]bool
	owners   map[bpf.OwnerTag]*pathOwner
	used     int
}

type pathOwner struct {
	groups  map[uint32]*installedPath
	repair  bool // a partial write needs a fresh inventory before any group can go
	cleanup bool
}

type installedPath struct {
	set      *pathSet
	refs     [2]map[headend.ID]bool
	probing  bool
	retiring bool
}

func (g *installedPath) add(af AddressFamily, id headend.ID) {
	if g.refs[af] == nil {
		g.refs[af] = map[headend.ID]bool{}
	}
	g.refs[af][id] = true
}

func (pool *pathPool) file(id uint32) string {
	return filepath.Join(pool.store.Dir(), fmt.Sprintf("ecmp-%08x.paths", id))
}

// Seed once, before the first paths write or adoption. A surviving trigger
// reserves its id even if its group is gone. Older VPN ids can be in this
// range too. Never adopt a group by number alone.
func (pool *pathPool) seed() error {
	if pool == nil || pool.reserved != nil {
		return nil
	}
	reserved := map[uint32]bool{}
	reserve := func(id uint32) {
		if id >= bpf.PluginGroupBase && id < bpf.PluginGroupEnd {
			reserved[id] = true
		}
	}
	owners, err := pool.maps.ListEcmpGroupOwners()
	if err != nil {
		return err
	}
	groups, err := pool.maps.ListEcmpGroups()
	if err != nil {
		return err
	}
	for id := range groups {
		reserve(id)
	}
	var triggers [2]map[bpf.HeadendID]*bpf.HeadendEntry
	for af, list := range []func() (map[bpf.HeadendID]*bpf.HeadendEntry, error){pool.maps.ListHeadendV4IDs, pool.maps.ListHeadendV6IDs} {
		entries, err := list()
		if err != nil {
			return err
		}
		triggers[af] = entries
		for _, e := range entries {
			reserve(e.GroupId)
		}
	}
	pool.owners = map[bpf.OwnerTag]*pathOwner{}
	for id, owner := range owners {
		reserve(id)
		tag, ok, _ := bpf.ParsePluginOwnerTag(string(owner))
		if !reserved[id] || !ok || !tag.IsBundle() {
			continue
		}
		o := pool.owner(owner)
		o.groups[id] = &installedPath{set: pool.restore(id, owner)}
		pool.used++
	}
	for af, entries := range triggers {
		for id, e := range entries {
			if reserved[e.GroupId] {
				pool.seedTrigger(AddressFamily(af), id, e.GroupId, owners[e.GroupId])
			}
		}
	}
	pool.reserved, pool.next = reserved, bpf.PluginGroupBase
	return nil
}

func (pool *pathPool) seedTrigger(af AddressFamily, id headend.ID, group uint32, owner bpf.OwnerTag) {
	if owner == "" && pool.logger != nil {
		pool.logger.Warn("reserving headend group without an owner", zap.Stringer("trigger", id), zap.Uint32("group", group))
	}
	if o := pool.owners[owner]; o != nil {
		o.groups[group].add(af, id)
		if err := pool.maps.RestoreHeadendOwner(id, group, owner); err != nil {
			o.repair = true
		}
	}
}

type storedPaths struct {
	Owner bpf.OwnerTag
	Set   *pathSet
}

// The maps are authoritative. Only restore probe destinations from a
// matching record. An unreadable or obsolete record fails the scope check.
func (pool *pathPool) restore(id uint32, owner bpf.OwnerTag) *pathSet {
	if pool.store == nil {
		return nil
	}
	data, err := os.ReadFile(pool.file(id))
	var rec storedPaths
	if err != nil || json.Unmarshal(data, &rec) != nil || rec.Owner != owner || rec.Set == nil {
		return nil
	}
	info, paths, err := pool.maps.GetEcmpGroup(id)
	s := rec.Set
	if err != nil || info == nil || len(paths) == 0 || len(paths) > bpf.EcmpMaxPaths || len(s.Members) != len(paths) {
		return nil
	}
	s.normalize()
	_, mask := s.policy()
	if mask != info.Primary || s.FailClosed != (info.Flags&1 != 0) {
		return nil
	}
	for i, m := range s.Members {
		if paths[i] == nil || *paths[i] != m.Entry || info.Weight[i] != m.Weight || isPluginHeadendSlot(m.Entry.Mode) {
			return nil
		}
		if m.Dst.IsValid() && !bpf.IsSRv6NodeAddr(m.Dst) || len(m.Transit) >= bpf.MaxSegments {
			return nil
		}
		for j, seg := range m.Transit {
			if !bpf.IsSRv6Segment(j, seg) {
				return nil
			}
		}
	}
	return s
}

func (pool *pathPool) owner(owner bpf.OwnerTag) *pathOwner {
	if pool.owners[owner] == nil {
		pool.owners[owner] = &pathOwner{groups: map[uint32]*installedPath{}}
	}
	return pool.owners[owner]
}

func (p *PluginOps) pathOwner() *pathOwner {
	if p.paths == nil {
		return nil
	}
	return p.paths.owners[p.owner]
}

func (p *PluginOps) pathGroup(id uint32) *installedPath {
	if o := p.pathOwner(); o != nil {
		return o.groups[id]
	}
	return nil
}

func (p *PluginOps) mayKeepHeadend(d HeadendDesired, af AddressFamily, name string) bool {
	return p.caps.Has(wasm.CapHeadend) && p.allowsPaths(d.Entry) && p.guard.checkHeadendIn(af, name, d.TriggerPrefix, d.Entry.Mode) == nil
}

func (p *PluginOps) allowsPaths(e *bpf.HeadendEntry) bool {
	if e.GroupId == 0 {
		return true
	}
	return p.mayProbe(p.pathGroup(e.GroupId))
}

func (p *PluginOps) mayProbe(g *installedPath) bool {
	return g != nil && g.set != nil && !g.retiring && p.guard != nil && p.caps.Has(wasm.CapHeadend) && g.set.checkProbes(p.guard.scope) == nil
}

func (p *PluginOps) pathTargetsSID(e bpf.HeadendEntry, prefixes map[int]map[netip.Addr]bool) bool {
	if g := p.pathGroup(e.GroupId); g != nil && g.set != nil {
		for _, m := range g.set.Members {
			if targetsSID(m.Entry, prefixes) {
				return true
			}
		}
	}
	return targetsSID(e, prefixes)
}

func (pool *pathPool) install(owner bpf.OwnerTag, s *pathSet) (uint32, error) {
	for pool.reserved[pool.next] {
		pool.next++
	}
	if pool.used >= pluginGroupLimit || pool.next >= bpf.PluginGroupEnd {
		return 0, errPathCapacity
	}
	id := pool.next
	pool.next++
	if pool.store != nil {
		data, err := json.Marshal(storedPaths{owner, s})
		if err != nil {
			return 0, err
		}
		if err := writeFileAtomic(pool.file(id), data); err != nil {
			return 0, err
		}
	}
	paths, mask := s.policy()
	g := &installedPath{set: s}
	pool.owner(owner).groups[id] = g
	pool.used++
	if err := pool.maps.PutEcmpGroupPolicy(id, paths, owner, mask, s.FailClosed); err != nil {
		g.retiring = true
		if errors.Is(err, syscall.E2BIG) || errors.Is(err, syscall.ENOSPC) {
			return 0, errors.Join(errPathCapacity, err)
		}
		return 0, err
	}
	pool.start(id, g)
	return id, nil
}

func (pool *pathPool) start(id uint32, g *installedPath) {
	if pool.prober != nil && !g.probing {
		if targets := g.set.targets(); len(targets) != 0 {
			pool.prober.RegisterShared(id, targets)
			g.probing = true
		}
	}
}

func (pool *pathPool) stop(id uint32, g *installedPath) {
	if g.probing {
		pool.prober.Unregister(id)
		g.probing = false
	}
}

// A narrower registration takes effect even if removing a trigger fails.
// Stop just this owner's subscriptions before attempting any map cleanup.
func (p *PluginOps) revokeProbes() {
	if p.paths == nil || p.paths.prober == nil {
		return
	}
	p.applyMu.Lock()
	defer p.applyMu.Unlock()
	if o := p.pathOwner(); o != nil {
		for id, g := range o.groups {
			if g.probing && !p.mayProbe(g) {
				p.paths.stop(id, g)
			}
		}
	}
}

// Retiring groups can have just some path slots left. They must never
// satisfy a declaration, even one with exactly the same path set.
func (pool *pathPool) remove(owner bpf.OwnerTag, id uint32, g *installedPath) error {
	if len(g.refs[0])+len(g.refs[1]) != 0 {
		return fmt.Errorf("headend still references plugin group %d", id)
	}
	g.retiring = true
	pool.stop(id, g)
	if err := pool.maps.DeleteEcmpGroup(id, owner); err != nil {
		return err
	}
	if pool.store != nil {
		if err := os.Remove(pool.file(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	delete(pool.owners[owner].groups, id)
	pool.used--
	return nil
}

func (p *PluginOps) matchesHeadend(installed bpf.HeadendEntry, d declaredHeadend) bool {
	if d.paths == nil {
		return installed == *d.Entry
	}
	s := p.setFor(&installed)
	expected := *d.Entry
	expected.GroupId = installed.GroupId
	return s != nil && s.key == d.paths.key && installed == expected
}

func (p *PluginOps) setFor(e *bpf.HeadendEntry) *pathSet {
	if g := p.pathGroup(e.GroupId); g != nil {
		return g.set
	}
	return nil
}
