package cni

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/containernetworking/cni/pkg/skel"
	current "github.com/containernetworking/cni/pkg/types/100"
	"golang.org/x/sys/unix"
)

// Stamp is one instant on two clocks: the wall clock, and CLOCK_MONOTONIC,
// which does not jump when the wall clock is set and which processes on one
// kernel share unless they sit in separate time namespaces, so stamps taken
// by different processes on one node can be subtracted.
type Stamp struct {
	Wall   time.Time `json:"wall"`
	MonoNs int64     `json:"monoNs"`
}

// IsZero reports whether the stamp was never taken.
func (s Stamp) IsZero() bool { return s.Wall.IsZero() && s.MonoNs == 0 }

func now() Stamp {
	var ts unix.Timespec
	s := Stamp{Wall: time.Now().UTC()}
	if unix.ClockGettime(unix.CLOCK_MONOTONIC, &ts) == nil {
		s.MonoNs = ts.Nano()
	}
	return s
}

// OpEntry is the line the plugin appends to the network configuration's
// opLog for one ADD, DEL or CHECK.
type OpEntry struct {
	Command      string `json:"command"`
	ContainerID  string `json:"containerId"`
	IfName       string `json:"ifName"`
	Network      string `json:"network,omitempty"`
	PodNamespace string `json:"podNamespace,omitempty"`
	PodName      string `json:"podName,omitempty"`
	// Address is the pod address a successful ADD returned.
	Address string `json:"address,omitempty"`
	// Start is when the command began, Locked when it held the lock on the
	// attachment directory (absent when it failed before), End when it
	// returned.
	Start  Stamp  `json:"start"`
	Locked Stamp  `json:"locked,omitzero"`
	End    Stamp  `json:"end"`
	Error  string `json:"error,omitempty"`
	// DaemonUnreachable: the command undid an attachment without vinberod,
	// which removes the AC and the attachment of the deleted veth itself.
	DaemonUnreachable bool `json:"daemonUnreachable,omitempty"`
	// Swept counts the attachments whose pod was gone without a DEL that
	// the command undid as well.
	Swept int `json:"swept,omitempty"`
}

// opRecorder collects the entry of one command and writes it when the
// command ends, if the network configuration names an opLog.
type opRecorder struct {
	path  string
	entry OpEntry
}

func beginOp(command string, args *skel.CmdArgs) *opRecorder {
	r := &opRecorder{entry: OpEntry{
		Command:     command,
		ContainerID: args.ContainerID,
		IfName:      args.IfName,
		Start:       now(),
	}}
	r.entry.PodNamespace, r.entry.PodName = podFromArgs(args.Args)
	return r
}

// podFromArgs picks the pod's namespace and name out of CNI_ARGS, where
// Kubernetes runtimes pass them as K8S_POD_NAMESPACE and K8S_POD_NAME.
func podFromArgs(cniArgs string) (namespace, name string) {
	for kv := range strings.SplitSeq(cniArgs, ";") {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "K8S_POD_NAMESPACE":
			namespace = v
		case "K8S_POD_NAME":
			name = v
		}
	}
	return namespace, name
}

// useConf takes the opLog path and the network name from the parsed
// network configuration. Before it is called nothing is written: a command
// whose configuration does not parse has no opLog to write to.
func (r *opRecorder) useConf(conf *NetConf) {
	r.path = conf.OpLog
	r.entry.Network = conf.Name
}

func (r *opRecorder) lockHeld() { r.entry.Locked = now() }

func (r *opRecorder) withoutDaemon() { r.entry.DaemonUnreachable = true }

func (r *opRecorder) swept(n int) { r.entry.Swept += n }

// finish stamps the end and appends the entry. A failed write only warns
// on stderr: the log is for observation and never changes the result the
// runtime sees.
func (r *opRecorder) finish(res *current.Result, err error) {
	r.entry.End = now()
	if r.path == "" {
		return
	}
	if err != nil {
		r.entry.Error = err.Error()
	}
	if res != nil && len(res.IPs) > 0 {
		r.entry.Address = res.IPs[0].Address.IP.String()
	}
	if werr := appendOpEntry(r.path, r.entry); werr != nil {
		fmt.Fprintf(os.Stderr, "vinbero: write opLog %s: %v\n", r.path, werr)
	}
}

// appendOpEntry writes the entry as one line with a single write on an
// O_APPEND descriptor, so lines from concurrent plugin processes do not
// interleave. The path must name a regular file: a symlink in its place is
// not followed, and a FIFO is refused instead of blocking the command.
func appendOpEntry(path string, e OpEntry) error {
	line, err := json.Marshal(e)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND|os.O_CREATE|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0o600)
	if err != nil {
		return err
	}
	if st, err := f.Stat(); err != nil || !st.Mode().IsRegular() {
		_ = f.Close()
		if err == nil {
			err = fmt.Errorf("%s is not a regular file", path)
		}
		return err
	}
	_, werr := f.Write(line)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return werr
}
