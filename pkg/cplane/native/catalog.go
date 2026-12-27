// Package native runs statically linked, trusted control-plane controllers in
// the daemon process. It does not isolate memory or forcibly terminate calls.
package native

import (
	"crypto/sha256"
	"fmt"

	buildidentity "github.com/takehaya/vinbero"

	"github.com/takehaya/vinbero/pkg/cplane/wasm"
	"github.com/takehaya/vinbero/sdk/go/cplane"
)

const (
	Anycast                = "anycast"
	L4LB                   = "l4lb"
	ColorSteer             = "color-steer"
	EVPNIMET               = "evpn-imet"
	CustomBehavior         = "custom-behavior"
	CustomCDplaneBehavior  = "custom-cdplane-behavior"
	BGPObserver            = "bgp-observer"
	ServiceChain           = "service-chain"
	SRPCE                  = "srpce"
	MUPComposition         = "mup-composition"
	MUPCompositionObserver = "mup-composition-observer"
	ImplementationVersion  = "1"
)

// Descriptor identifies a compiled implementation; it does not grant authority.
type Descriptor struct {
	ID       string
	Version  string
	Identity string
	Write    bool
}

// Lookup reads catalog metadata without constructing or configuring a controller.
func Lookup(id string) (Descriptor, bool) {
	identity := fmt.Sprintf("%x", sha256.Sum256([]byte(id+"\x00"+ImplementationVersion+"\x00"+buildidentity.Source)))
	switch id {
	case Anycast, L4LB, ColorSteer, MUPComposition, CustomBehavior, CustomCDplaneBehavior, EVPNIMET, ServiceChain:
		return Descriptor{ID: id, Version: ImplementationVersion, Identity: identity, Write: true}, true
	case MUPCompositionObserver, BGPObserver, SRPCE:
		return Descriptor{ID: id, Version: ImplementationVersion, Identity: identity}, true
	}
	if ext, ok := extensions[id]; ok {
		return Descriptor{ID: id, Version: ImplementationVersion, Identity: identity, Write: ext.write}, true
	}
	return Descriptor{}, false
}

// extension is a controller linked in by a build tag. Ordinary builds have
// none; a file guarded by a tag adds its controller from init, so the
// catalog of a daemon built without that tag is unchanged.
type extension struct {
	write bool
	build func(config []byte, grants cplane.Grants, client *cplane.Client, log func(cplane.LogLevel, string)) (controller, error)
}

var extensions = map[string]extension{}

// ValidateIdentity rejects unavailable implementations without executing them.
func ValidateIdentity(id, version string) error {
	d, ok := Lookup(id)
	if !ok || version != d.Version {
		return fmt.Errorf("%w: native implementation %q version %q unavailable", wasm.ErrAdmission, id, version)
	}
	return nil
}
