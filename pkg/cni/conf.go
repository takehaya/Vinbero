// Package cni implements the vinbero CNI plugin: it connects a pod to a
// Vinbero VRF over a veth pair, puts the host end on the XDP data plane
// through the local vinberod, and advertises the pod address as an L3VPN
// route by installing it into the VRF table.
package cni

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/containernetworking/cni/pkg/types"
)

const (
	// ModeL3 routes the pod address as a /32 in the VRF (L3VPN).
	ModeL3 = "l3"
	// ModeL2 attaches the pod to an EVPN bridge domain: the pod gets an
	// on-link address and reaches the other nodes' pods of the same network
	// over an SRv6 L2 segment (End.DT2U/DT2M, MAC routes over BGP).
	ModeL2 = "l2"

	defaultServer     = "http://127.0.0.1:8080"
	defaultDeviceMode = "generic"
	defaultDataDir    = "/var/lib/vinbero/cni"

	// defaultMTU leaves room for the outer IPv6 header (40 bytes) and an
	// SRH carrying one SID (8 + 16 bytes) on a 1500-byte underlay.
	defaultMTU = 1500 - 40 - (8 + 16)
	// defaultMTUL2 leaves room, on top of the L3 headroom, for the inner
	// Ethernet header (14 bytes) that H.Encaps.L2 carries.
	defaultMTUL2 = defaultMTU - 14
	// minMTU is IPV6_MIN_MTU: the kernel keeps no IPv6 state on an
	// interface below it, so the lookup of the outer IPv6 header with the
	// host veth as its input fails and nothing the pod sends is
	// encapsulated. A bridge takes the smallest MTU of its ports and loses
	// the IPv6 settings ADD hardens it with.
	minMTU = 1280
)

// RouteTarget is one route target of the VRF's BGP binding.
type RouteTarget struct {
	Family    string `json:"family"`
	RT        string `json:"rt"`
	Direction string `json:"direction,omitempty"`
}

// NetConf is the plugin's network configuration (the NetworkAttachmentDefinition
// spec.config under Multus).
type NetConf struct {
	types.NetConf

	// Server is the vinberod Connect RPC address, "host:port" or a URL.
	Server string `json:"server,omitempty"`
	Mode   string `json:"mode,omitempty"`
	// VRF and TableID name the kernel VRF the pod joins. The VRF is created
	// when missing; an existing one must use the same table. TableID is for
	// the L3 kernel-device facet; an L2 bridge domain has no routing table,
	// so it must not be set in L2 mode.
	VRF     string `json:"vrf"`
	TableID uint32 `json:"tableId"`

	// Bridge and BdID name the pre-declared bridge domain the pod joins in
	// L2 mode. The bridge and its bd_id are declared in the node's vinberod
	// config; the plugin never creates or destroys them.
	Bridge string `json:"bridge,omitempty"`
	BdID   uint32 `json:"bdId,omitempty"`

	// RD, RTs and Locator describe the VRF's BGP binding. When set, the
	// plugin creates the binding if the VRF has none. When omitted, the
	// binding must come from the vinberod config or an operator.
	RD          string        `json:"rd,omitempty"`
	RTs         []RouteTarget `json:"rts,omitempty"`
	Locator     string        `json:"locator,omitempty"`
	MaxPrefixes uint32        `json:"maxPrefixes,omitempty"`

	// DeviceMode is the XDP attach mode of the host veth.
	DeviceMode string `json:"deviceMode,omitempty"`
	// MTU of both veth ends.
	MTU int `json:"mtu,omitempty"`
	// TxChecksumOffload keeps TX checksum offload on the pod interface. By
	// default ADD turns it off, so the pod's stack finishes every checksum
	// before the headend encapsulates the packet: a NIC does not find the
	// inner transport header behind the SRv6 encapsulation, and a packet
	// left for it to finish reaches the other pod with a wrong checksum.
	TxChecksumOffload bool `json:"txChecksumOffload,omitempty"`
	// DataDir holds the per-attachment records DEL and CHECK read.
	DataDir string `json:"dataDir,omitempty"`
	// OpLog, when set, is a file the plugin appends one JSON line to for
	// every ADD, DEL and CHECK (OpEntry): when it started, got the lock of
	// its attachment and ended, and the error it returned.
	OpLog string `json:"opLog,omitempty"`
}

// ParseConf decodes and validates a network configuration and fills in the
// defaults: what ADD and CHECK run with.
func ParseConf(data []byte) (*NetConf, error) {
	c, err := decodeConf(data)
	if err != nil {
		return nil, err
	}
	if err := c.validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// teardownFields are the fields of a network configuration that undoing an
// attachment reads.
type teardownFields struct {
	Name    string `json:"name"`
	Server  string `json:"server"`
	Mode    string `json:"mode"`
	VRF     string `json:"vrf"`
	TableID uint32 `json:"tableId"`
	Bridge  string `json:"bridge"`
	BdID    uint32 `json:"bdId"`
	DataDir string `json:"dataDir"`
	OpLog   string `json:"opLog"`
	IPAM    struct {
		Type string `json:"type"`
	} `json:"ipam"`
}

// ParseTeardownConf decodes a network configuration for undoing an
// attachment (DEL, the sweep) and fills in the defaults, without ADD's
// validation: a configuration ADD refused, or one that became invalid after
// ADD (edited, or checked by a stricter plugin), must still let the pod's
// attachment be undone. Only the fields undoing reads (teardownFields) are
// decoded, and one of the wrong type (a "tableId" string) is left out with
// a warning, except dataDir: the record says what ADD ran with. What they hold is checked
// where it is read; an opLog that is not an absolute path is dropped with a
// warning.
func ParseTeardownConf(data []byte) (*NetConf, error) {
	// Without the directory of the records DEL would undo a pod it knows
	// nothing of, and leave its record.
	var where struct {
		DataDir string `json:"dataDir"`
	}
	if err := json.Unmarshal(data, &where); err != nil {
		return nil, fmt.Errorf("parse network configuration: %w", err)
	}
	// On a value of the wrong type Unmarshal still decodes the other fields.
	var f teardownFields
	if err := json.Unmarshal(data, &f); err != nil {
		warnf("network configuration: %v; undoing without it", err)
	}
	c := &NetConf{
		Server: f.Server, Mode: f.Mode, VRF: f.VRF, TableID: f.TableID,
		Bridge: f.Bridge, BdID: f.BdID, DataDir: f.DataDir, OpLog: f.OpLog,
	}
	c.Name = f.Name
	c.IPAM.Type = f.IPAM.Type
	c.fillDefaults()
	if c.OpLog != "" && !filepath.IsAbs(c.OpLog) {
		warnf("opLog %q is not an absolute path; not writing the op log", c.OpLog)
		c.OpLog = ""
	}
	return c, nil
}

// decodeConf decodes a network configuration and fills in the defaults.
func decodeConf(data []byte) (*NetConf, error) {
	c := &NetConf{}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, fmt.Errorf("parse network configuration: %w", err)
	}
	c.fillDefaults()
	return c, nil
}

// fillDefaults fills in the fields the configuration leaves out.
func (c *NetConf) fillDefaults() {
	if c.Server == "" {
		c.Server = defaultServer
	}
	if !strings.Contains(c.Server, "://") {
		c.Server = "http://" + c.Server
	}
	if c.Mode == "" {
		c.Mode = ModeL3
	}
	if c.DeviceMode == "" {
		c.DeviceMode = defaultDeviceMode
	}
	if c.MTU == 0 {
		if c.Mode == ModeL2 {
			c.MTU = defaultMTUL2
		} else {
			c.MTU = defaultMTU
		}
	}
	if c.DataDir == "" {
		c.DataDir = defaultDataDir
	}
}

func (c *NetConf) validate() error {
	if c.Name == "" {
		return fmt.Errorf("name is required")
	}
	switch c.Mode {
	case ModeL3, ModeL2:
	default:
		return fmt.Errorf("mode %q is not supported (only %q or %q)", c.Mode, ModeL3, ModeL2)
	}
	if err := validIfname(c.VRF); err != nil {
		return fmt.Errorf("vrf: %w", err)
	}
	if c.VRF == "global" {
		return fmt.Errorf("vrf: %q is reserved for the underlay", c.VRF)
	}
	if c.IPAM.Type == "" {
		return fmt.Errorf("ipam.type is required")
	}
	switch c.DeviceMode {
	case "generic", "driver":
	default:
		return fmt.Errorf("deviceMode %q: want \"generic\" or \"driver\"", c.DeviceMode)
	}
	if c.MTU < minMTU || c.MTU > 65535 {
		return fmt.Errorf("mtu %d out of range (%d..65535)", c.MTU, minMTU)
	}
	if c.OpLog != "" && !filepath.IsAbs(c.OpLog) {
		return fmt.Errorf("opLog %q: want an absolute path", c.OpLog)
	}
	if c.Mode == ModeL2 {
		return c.validateL2()
	}
	return c.validateL3()
}

// validateL3 checks the L3-mode fields: a routing table and an optional
// VPNv4/VPNv6 binding.
func (c *NetConf) validateL3() error {
	if c.Bridge != "" || c.BdID != 0 {
		return fmt.Errorf("bridge and bdId are only for mode %q", ModeL2)
	}
	switch c.TableID {
	case 0:
		return fmt.Errorf("tableId is required")
	case 253, 254, 255:
		return fmt.Errorf("tableId %d is a reserved kernel table", c.TableID)
	}
	return c.validateBinding()
}

// validateL2 checks the L2-mode fields: a pre-declared bridge domain and an
// optional EVPN binding. The bridge domain has no routing table.
func (c *NetConf) validateL2() error {
	if c.TableID != 0 {
		return fmt.Errorf("tableId is not used in mode %q (the bridge domain has no routing table)", ModeL2)
	}
	if err := validIfname(c.Bridge); err != nil {
		return fmt.Errorf("bridge: %w", err)
	}
	if c.BdID == 0 || c.BdID > 65535 {
		return fmt.Errorf("bdId %d out of range (1..65535)", c.BdID)
	}
	return c.validateBinding()
}

// validateBinding requires rd, rts and locator together: half a binding
// would advertise without a route target or a SID.
func (c *NetConf) validateBinding() error {
	if !c.WantsBinding() {
		if c.MaxPrefixes != 0 {
			return fmt.Errorf("maxPrefixes needs rd, rts and locator")
		}
		return nil
	}
	if c.RD == "" || len(c.RTs) == 0 || c.Locator == "" {
		return fmt.Errorf("rd, rts and locator must be set together")
	}
	for i, rt := range c.RTs {
		switch {
		case c.Mode == ModeL2 && rt.Family == "evpn":
		case c.Mode != ModeL2 && (rt.Family == "vpnv4" || rt.Family == "vpnv6"):
		case c.Mode == ModeL2:
			return fmt.Errorf("rts[%d]: family %q: want \"evpn\" in mode %q", i, rt.Family, ModeL2)
		default:
			return fmt.Errorf("rts[%d]: family %q: want \"vpnv4\" or \"vpnv6\"", i, rt.Family)
		}
		if rt.RT == "" {
			return fmt.Errorf("rts[%d]: rt is required", i)
		}
		switch rt.Direction {
		case "", "import", "export", "both":
		default:
			return fmt.Errorf("rts[%d]: direction %q: want import, export or both", i, rt.Direction)
		}
	}
	return nil
}

// WantsBinding reports whether the configuration carries a BGP binding.
func (c *NetConf) WantsBinding() bool {
	return c.RD != "" || len(c.RTs) > 0 || c.Locator != ""
}

// binding is the BGP binding the configuration carries, or nil. Pod /32s of
// L3 mode are advertised by redistributing static routes; L2 mode has no
// route table to redistribute.
func (c *NetConf) binding() *Binding {
	if !c.WantsBinding() {
		return nil
	}
	b := &Binding{VRF: c.VRF, RD: c.RD, RTs: c.RTs, Locator: c.Locator, MaxPrefixes: c.MaxPrefixes}
	if c.Mode != ModeL2 {
		b.Redistribute = []string{"static"}
	}
	return b
}

// validIfname applies the kernel's interface name rules.
func validIfname(name string) error {
	switch {
	case name == "":
		return fmt.Errorf("name is required")
	case len(name) > 15:
		return fmt.Errorf("%q is longer than 15 bytes", name)
	case name == "." || name == "..":
		return fmt.Errorf("%q is not a valid interface name", name)
	}
	// dev_valid_name: '/', ':' and every byte the kernel's isspace() accepts.
	for i := 0; i < len(name); i++ {
		switch name[i] {
		case '/', ':', ' ', '\t', '\n', '\v', '\f', '\r', 0xa0:
			return fmt.Errorf("%q contains '/', ':' or whitespace", name)
		}
	}
	return nil
}
