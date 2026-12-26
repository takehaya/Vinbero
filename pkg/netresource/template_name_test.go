package netresource

import (
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/vrf"
	"github.com/vishvananda/netlink"
)

// A create refuses a '%' in the name before the kernel reads it as a format
// template, so no device is made under the expanded name.
func TestCreateRefusesATemplateName(t *testing.T) {
	withTestNetns(t)
	m := newTestManager(t)
	if _, err := m.CreateBridge("br%d", 10, nil, "blue"); err == nil || !strings.Contains(err.Error(), "format template") {
		t.Errorf("CreateBridge with a template name = %v, want a refusal naming the format template", err)
	}
	if _, err := m.CreateVrf("vrf%d", 100, nil, nil, true); err == nil || !strings.Contains(err.Error(), "format template") {
		t.Errorf("CreateVrf with a template name = %v, want a refusal naming the format template", err)
	}
	for _, name := range []string{"br0", "vrf0"} {
		if l, err := netlink.LinkByName(name); err == nil {
			t.Errorf("a refused create made device %s", l.Attrs().Name)
		}
	}
}

// A name that an interface already carries as an altname is adopted, at
// create and at attach: the '%' is refused only where a device would be made.
func TestAdoptsATemplateAltName(t *testing.T) {
	withTestNetns(t)
	r := newTestManager(t)
	live := &netlink.Bridge{LinkAttrs: netlink.LinkAttrs{Name: "brlive"}}
	if err := netlink.LinkAdd(live); err != nil {
		t.Fatalf("make the bridge: %v", err)
	}
	if err := netlink.LinkAddAltName(live, "br%d"); err != nil {
		t.Fatalf("add the altname: %v", err)
	}
	idx, err := r.CreateBridge("br%d", 99, nil, "blue")
	if err != nil {
		t.Fatalf("CreateBridge on an existing altname: %v", err)
	}
	if err := r.Reconcile(); err != nil {
		t.Fatalf("Reconcile: %v", err)
	}
	m := vrf.NewManager()
	b := vrf.Bridge{Name: "br%d", BdID: 99, Ifindex: idx}
	if _, err := m.SetBridge("blue", b); err != nil {
		t.Fatalf("SetBridge: %v", err)
	}
	if _, err := m.AttachBridge("blue", b, r); err != nil {
		t.Fatalf("AttachBridge on an existing altname: %v", err)
	}
}
