package main

import (
	"context"
	"fmt"

	"go.uber.org/zap"
	"golang.org/x/sys/unix"

	"github.com/takehaya/vinbero/pkg/cplane"
	"github.com/takehaya/vinbero/pkg/netlinkwatch"
	"github.com/takehaya/vinbero/pkg/vrf"
)

// startLocalPrefixes writes into the local prefix maps the connected
// prefixes and own addresses of the global VRF (the main and local tables)
// and of every VRF with a device, and follows them, VRFs created and
// deleted at run time included. A packet of a VRF to one of them goes to the
// kernel unless a more specific headend entry, or one of the same prefix
// that does not yield to it, covers it. The maps are not pinned: the start
// calls this after the VRFs are restored and before its programs are
// attached or take over the devices, so they are filled before a packet can
// read them. stop ends it.
func startLocalPrefixes(ctx context.Context, vrfs *vrf.Manager, maps netlinkwatch.LocalPrefixMaps, feed *cplane.HostFeed, lg *zap.Logger) (stop func(), err error) {
	tables := map[uint32][]uint32{unix.RT_TABLE_MAIN: {vrf.GlobalVRFID}, unix.RT_TABLE_LOCAL: {vrf.GlobalVRFID}}
	for _, v := range vrfs.List() {
		if v.Device != nil && v.Device.TableID != 0 {
			tables[v.Device.TableID] = append(tables[v.Device.TableID], v.ID)
		}
	}
	w, stopWatch, err := netlinkwatch.StartLocalPrefixWatcher(ctx, lg, maps, tables)
	if err != nil {
		return nil, fmt.Errorf("watch the local prefixes of the VRFs: %w", err)
	}
	w.SetObserver(&netlinkwatch.KernelObserver{Active: feed.KernelActive, Route: feed.Route, Link: feed.Link, Resync: feed.ResyncKernel, Prune: feed.Prune, SourceLinks: feed.SourceLinks})
	// A VRF device attached between the listing above and the observer is
	// in the tables it returns (Track of a table already followed does
	// nothing). None is detached in between: the RPC server, which deletes
	// VRFs, starts later.
	now := vrfs.SetTableObserver(func(table, vrfID uint32, present bool) {
		feed.ResyncKernel(false)
		if present {
			w.Track(table, vrfID)
		} else {
			w.Untrack(table, vrfID)
		}
	})
	for table, ids := range now {
		for _, vrfID := range ids {
			w.Track(table, vrfID)
		}
	}
	return func() {
		vrfs.SetTableObserver(nil)
		stopWatch()
	}, nil
}
