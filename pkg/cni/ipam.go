package cni

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"syscall"
	"time"

	"github.com/containernetworking/cni/pkg/invoke"
	"github.com/containernetworking/cni/pkg/types"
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

// ipamTimeout ends one run of the IPAM plugin: as long as the kubelet waits
// for a sandbox (runtimeRequestTimeout), so a hung plugin does not hold the
// attachment lock for good. Tests shorten it.
var ipamTimeout = 2 * time.Minute

// errIPAMKilled is the error of an IPAM plugin that a signal ended, its
// deadline's among them: it did not say whether it handed out an address,
// nor clean up.
var errIPAMKilled = errors.New("killed before it answered")

// errIPAMNotRun is the error of an IPAM plugin that is not in CNI_PATH or
// could not be started: it handed out nothing.
var errIPAMNotRun = errors.New("IPAM plugin did not run")

// ipamAnswered reports whether err is the IPAM plugin's own error, rather
// than one of running it or of reading its result.
func ipamAnswered(err error) bool {
	var answer *types.Error
	return errors.As(err, &answer)
}

// ipamSaysRetry reports whether the IPAM plugin's answer is that the failure
// is transient.
func ipamSaysRetry(err error) bool {
	var answer *types.Error
	return errors.As(err, &answer) && answer.Code == types.ErrTryAgainLater
}

// execIPAM runs the IPAM plugin binary from CNI_PATH with the network
// configuration on stdin, as the CNI spec delegates IPAM.
type execIPAM struct{}

type heldLocksKey struct{}

// heldLocks returns the lock files withHeldLock put into ctx.
func heldLocks(ctx context.Context) []*os.File {
	files, _ := ctx.Value(heldLocksKey{}).([]*os.File)
	return files
}

// withHeldLock returns a context whose IPAM plugin runs inherit the
// attachment lock, and the shared .lock under it that keeps an older
// plugin's commands out, so both stay held until they ended (ipamExec).
// The sweep adds the lock of the attachment it undoes to the command's own.
func withHeldLock(ctx context.Context, l *attachmentLock) context.Context {
	files := append(slices.Clone(heldLocks(ctx)), l.f)
	if l.compat != nil {
		files = append(files, l.compat)
	}
	return context.WithValue(ctx, heldLocksKey{}, files)
}

// ipamExec runs an IPAM plugin as a child that never outlives the
// attachment lock. The runtime kills only the plugin when its deadline
// passes: an IPAM child that ran on would write its lease after the
// runtime's DEL found nothing to release, or release a lease a later ADD
// took. So the kernel kills the child when the plugin dies
// (PR_SET_PDEATHSIG), and until the child is gone, a system call it was in
// included, its copies of the locks' file descriptors keep the attachment
// locked: a flock lasts until every copy is closed.
type ipamExec struct {
	*invoke.DefaultExec
}

func newIPAMExec() *ipamExec {
	return &ipamExec{&invoke.DefaultExec{RawExec: &invoke.RawExec{Stderr: os.Stderr}}}
}

func (e *ipamExec) FindInPath(plugin string, paths []string) (string, error) {
	p, err := e.DefaultExec.FindInPath(plugin, paths)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errIPAMNotRun, err)
	}
	return p, nil
}

func (e *ipamExec) ExecPlugin(ctx context.Context, pluginPath string, stdinData []byte, environ []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, ipamTimeout)
	defer cancel()
	var stdout, stderr bytes.Buffer
	c := exec.CommandContext(ctx, pluginPath)
	c.Env = environ
	c.Stdin = bytes.NewReader(stdinData)
	c.Stdout, c.Stderr = &stdout, &stderr
	// Do not wait for a process the killed plugin left with its output.
	c.WaitDelay = time.Second
	c.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	c.ExtraFiles = heldLocks(ctx)
	// The kernel sends the signal when the thread that forked the child
	// ends, not the process: keep this goroutine on its thread until the
	// child is done, so no Go runtime thread exit kills it early.
	runtime.LockOSThread()
	err := c.Run()
	runtime.UnlockOSThread()
	if c.ProcessState == nil {
		return nil, fmt.Errorf("%w: %w", errIPAMNotRun, err)
	}
	if c.ProcessState.ExitCode() == -1 {
		if ctx.Err() != nil {
			err = ctx.Err()
		}
		// %v: the plugin's deadline is not vinberod's (daemonUnreachable).
		return nil, fmt.Errorf("%s: %w: %v", filepath.Base(pluginPath), errIPAMKilled, err)
	}
	if err != nil && !errors.Is(err, exec.ErrWaitDelay) {
		return nil, pluginError(err, stdout.Bytes(), stderr.Bytes())
	}
	if stderr.Len() > 0 {
		_, _ = stderr.WriteTo(os.Stderr)
	}
	return stdout.Bytes(), nil
}

// pluginError is the error of a failed plugin run, as invoke.RawExec words
// it: the CNI error the plugin printed, or its stderr.
func pluginError(err error, stdout, stderr []byte) error {
	emsg := types.Error{}
	switch {
	case len(stdout) > 0:
		if perr := json.Unmarshal(stdout, &emsg); perr != nil {
			emsg.Msg = fmt.Sprintf("netplugin failed but error parsing its diagnostic message %q: %v", string(stdout), perr)
		}
	case len(stderr) > 0:
		emsg.Msg = fmt.Sprintf("netplugin failed: %q", string(stderr))
	default:
		emsg.Msg = fmt.Sprintf("netplugin failed with no error message: %v", err)
	}
	return &emsg
}

func (execIPAM) Add(ctx context.Context, ipamType string, conf []byte) (*current.Result, error) {
	r, err := invoke.DelegateAdd(ctx, ipamType, conf, newIPAMExec())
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
	}, newIPAMExec())
}

func (execIPAM) Check(ctx context.Context, ipamType string, conf []byte) error {
	return invoke.DelegateCheck(ctx, ipamType, conf, newIPAMExec())
}
