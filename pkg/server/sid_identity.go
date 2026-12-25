package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// Fields of SidFunction the operator identity leaves out or rewrites.
const (
	sidFieldTriggerPrefix protoreflect.FieldNumber = 2
	sidFieldOif           protoreflect.FieldNumber = 9
	sidFieldLocatorRef    protoreflect.FieldNumber = 21
	sidFieldIfaceIn       protoreflect.FieldNumber = 23
	sidFieldAuxIndex      protoreflect.FieldNumber = 32
)

// interfaceName names the device with ifindex idx; a test replaces it.
var interfaceName = func(idx uint32) (string, bool) {
	iface, err := net.InterfaceByIndex(int(idx))
	if err != nil {
		return "", false
	}
	return iface.Name, true
}

// operatorIdentity is the identity a SidFunctionCreate request installs its
// SID for: a digest of the request's field values, without the fields that
// choose the address (trigger_prefix, locator_ref) or only report (aux_index,
// which a create ignores), and with the devices named by ifindex (oif,
// iface_in) named by their device name instead, so that a device made again
// under the same name, or a VRF named by vrf_name, does not change it. An
// ifindex that no device has (End.DX2 and the proxies accept
// one) has no name and stays a number. The same request made again, at the
// same or another address and after a restart, is the same identity; one
// that differs in any other field value is another. A field without presence
// at its default counts as not sent; an optional field written as its default
// differs from one left out, and JSON aux differs from the same raw bytes.
//
// The digest is taken over canonicalMessage, not over the protobuf wire
// encoding, whose byte form the protobuf library does not promise to keep.
func operatorIdentity(sidFunc *v1.SidFunction) (sidhold.Identity, error) {
	canon, err := canonicalMessage(unzonedNexthop(sidFunc).ProtoReflect(), true)
	if err != nil {
		var none sidhold.Identity
		return none, fmt.Errorf("identify the request: %w", err)
	}
	sum := sha256.Sum256([]byte(canon))
	return sidhold.Operator(hex.EncodeToString(sum[:16])), nil
}

// unzonedNexthop writes a nexthop with a zone (fe80::1%eth0) the way Get
// reports it, the address in nexthop and the device in oif, so that both
// ways of naming one link-local adjacency are one identity. A zone that
// names no device, or another device than oif, is left as written; the
// create refuses it.
func unzonedNexthop(sidFunc *v1.SidFunction) *v1.SidFunction {
	a, err := netip.ParseAddr(sidFunc.GetNexthop())
	if err != nil || a.Zone() == "" {
		return sidFunc
	}
	idx, err := zoneIfindex(a.Zone())
	if err != nil || (sidFunc.GetOif() != 0 && sidFunc.GetOif() != idx) {
		return sidFunc
	}
	c := proto.Clone(sidFunc).(*v1.SidFunction)
	c.Nexthop = a.WithZone("").String()
	c.Oif = idx
	return c
}

// canonicalMessage writes every set field of m in field-number order as
// number=value, each followed by ';'. Unknown fields are left out. top marks
// the SidFunction itself, whose address and output-only fields are left out
// and whose ifindex fields are written as device names.
func canonicalMessage(m protoreflect.Message, top bool) (string, error) {
	fields := m.Descriptor().Fields()
	nums := make([]protoreflect.FieldNumber, 0, fields.Len())
	for i := range fields.Len() {
		fd := fields.Get(i)
		if m.Has(fd) {
			nums = append(nums, fd.Number())
		}
	}
	slices.Sort(nums)
	var b strings.Builder
	for _, n := range nums {
		fd := fields.ByNumber(n)
		var v string
		var err error
		switch {
		case top && (n == sidFieldTriggerPrefix || n == sidFieldLocatorRef || n == sidFieldAuxIndex):
			continue
		case top && (n == sidFieldOif || n == sidFieldIfaceIn):
			v = canonicalDevice(uint32(m.Get(fd).Uint()))
		default:
			v, err = canonicalValue(fd, m.Get(fd))
		}
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%d=%s;", n, v)
	}
	return b.String(), nil
}

func canonicalDevice(idx uint32) string {
	if name, ok := interfaceName(idx); ok {
		return "dev" + strconv.QuoteToASCII(name)
	}
	return "ifindex" + strconv.FormatUint(uint64(idx), 10)
}

func canonicalValue(fd protoreflect.FieldDescriptor, v protoreflect.Value) (string, error) {
	if fd.IsMap() {
		return "", fmt.Errorf("field %s: maps are not supported", fd.Name())
	}
	if !fd.IsList() {
		return canonicalScalar(fd, v)
	}
	list := v.List()
	parts := make([]string, list.Len())
	for i := range list.Len() {
		s, err := canonicalScalar(fd, list.Get(i))
		if err != nil {
			return "", err
		}
		parts[i] = s
	}
	return "[" + strings.Join(parts, ",") + "]", nil
}

func canonicalScalar(fd protoreflect.FieldDescriptor, v protoreflect.Value) (string, error) {
	switch fd.Kind() {
	case protoreflect.StringKind:
		return strconv.QuoteToASCII(v.String()), nil
	case protoreflect.BytesKind:
		return "x" + hex.EncodeToString(v.Bytes()), nil
	case protoreflect.BoolKind:
		return strconv.FormatBool(v.Bool()), nil
	case protoreflect.EnumKind:
		return strconv.FormatInt(int64(v.Enum()), 10), nil
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind,
		protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		return strconv.FormatInt(v.Int(), 10), nil
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind,
		protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		return strconv.FormatUint(v.Uint(), 10), nil
	case protoreflect.MessageKind:
		inner, err := canonicalMessage(v.Message(), false)
		if err != nil {
			return "", err
		}
		return "{" + inner + "}", nil
	}
	return "", fmt.Errorf("field %s: kind %s is not supported", fd.Name(), fd.Kind())
}
