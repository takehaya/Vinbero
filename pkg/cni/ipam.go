package cni

import (
	"context"
	"os"
	"path/filepath"

	"github.com/containernetworking/cni/pkg/invoke"
	current "github.com/containernetworking/cni/pkg/types/100"
)

// Owner names the attachment an IPAM DEL releases the address of. It is the
// command's own, except when the plugin undoes an attachment whose pod is
// gone without a DEL.
type Owner struct {
	ContainerID string
	IfName      string
	Netns       string
	// Args is CNI_ARGS (whereabouts reads the pod name from it).
	Args string
}

// execIPAM runs the IPAM plugin binary from CNI_PATH with the network
// configuration on stdin, as the CNI spec delegates IPAM.
type execIPAM struct{}

func (execIPAM) Add(ctx context.Context, ipamType string, conf []byte) (*current.Result, error) {
	r, err := invoke.DelegateAdd(ctx, ipamType, conf, nil)
	if err != nil {
		return nil, err
	}
	return current.NewResultFromResult(r)
}

// Del runs the IPAM plugin with the owner's identity rather than the
// command's environment (invoke.DelegateDel), so it can release the address
// of another attachment than the command's.
func (execIPAM) Del(ctx context.Context, ipamType string, conf []byte, o Owner) error {
	cniPath := os.Getenv("CNI_PATH")
	plugin, err := invoke.FindInPath(ipamType, filepath.SplitList(cniPath))
	if err != nil {
		return err
	}
	return invoke.ExecPluginWithoutResult(ctx, plugin, conf, &invoke.Args{
		Command:       "DEL",
		ContainerID:   o.ContainerID,
		NetNS:         o.Netns,
		IfName:        o.IfName,
		PluginArgsStr: o.Args,
		Path:          cniPath,
	}, nil)
}

func (execIPAM) Check(ctx context.Context, ipamType string, conf []byte) error {
	return invoke.DelegateCheck(ctx, ipamType, conf, nil)
}
