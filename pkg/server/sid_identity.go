package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"

	"google.golang.org/protobuf/proto"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/sidhold"
)

// operatorIdentity is the identity a SidFunctionCreate request installs its
// SID for: a digest of the request without the fields that choose the
// address (trigger_prefix, locator_ref). The same request made again, at the
// same or at another address, is the same identity; a request that differs
// in anything else is another one. It names devices as the request does (a
// VRF by name), so a VRF device made again under the same name does not
// change it.
func operatorIdentity(sidFunc *v1.SidFunction) (sidhold.Identity, error) {
	req := proto.Clone(sidFunc).(*v1.SidFunction)
	req.TriggerPrefix = ""
	req.LocatorRef = nil
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return sidhold.Anonymous, fmt.Errorf("identify the request: %w", err)
	}
	sum := sha256.Sum256(b)
	return sidhold.Operator(hex.EncodeToString(sum[:16])), nil
}
