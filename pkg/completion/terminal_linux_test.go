package completion

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// terminal is an interactive shell on a pseudo-terminal, so that TAB goes
// through the shell's own line editor and completion system.
type terminal struct {
	t      *testing.T
	dir    string
	master *os.File
	cmd    *exec.Cmd
	mu     sync.Mutex
	out    bytes.Buffer
	done   chan struct{}
}

// lineKey is the key that makes the shell write its line buffer to the file
// "line". It is bound in the setup of each shell.
const lineKey = "\x18\x12" // C-x C-r

func openPseudoTerminal(t *testing.T) (master, slave *os.File) {
	t.Helper()
	master, err := os.OpenFile("/dev/ptmx", os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Skipf("no pseudo-terminal: %v", err)
	}
	fd := int(master.Fd())
	if err := unix.IoctlSetPointerInt(fd, unix.TIOCSPTLCK, 0); err != nil {
		t.Fatal(err)
	}
	n, err := unix.IoctlGetUint32(fd, unix.TIOCGPTN)
	if err != nil {
		t.Fatal(err)
	}
	if err := unix.IoctlSetWinsize(fd, unix.TIOCSWINSZ, &unix.Winsize{Row: 24, Col: 200}); err != nil {
		t.Fatal(err)
	}
	slave, err = os.OpenFile(fmt.Sprintf("/dev/pts/%d", n), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// The shell gives this mode back while it runs a command. Without it, the
	// terminal would take keys typed then, such as C-r, as its own.
	mode, err := unix.IoctlGetTermios(int(slave.Fd()), unix.TCGETS)
	if err != nil {
		t.Fatal(err)
	}
	mode.Lflag &^= unix.ICANON | unix.IEXTEN | unix.ISIG | unix.ECHO
	mode.Cc[unix.VMIN] = 1
	if err := unix.IoctlSetTermios(int(slave.Fd()), unix.TCSETS, mode); err != nil {
		t.Fatal(err)
	}
	return master, slave
}

// startTerminal starts sh with args on a pseudo-terminal in dir, with env,
// and runs setup in it. Each line of setup is one command line.
func startTerminal(t *testing.T, dir string, env []string, setup string, sh string, args ...string) *terminal {
	t.Helper()
	master, slave := openPseudoTerminal(t)
	cmd := exec.Command(sh, args...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdin, cmd.Stdout, cmd.Stderr = slave, slave, slave
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true, Setctty: true}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	_ = slave.Close()
	term := &terminal{t: t, dir: dir, master: master, cmd: cmd, done: make(chan struct{})}
	go term.drain()
	t.Cleanup(term.close)
	term.send(setup + "\necho >\"$HOME/ready\"\n")
	term.waitFor("ready")
	return term
}

func (term *terminal) drain() {
	defer close(term.done)
	buf := make([]byte, 4096)
	for {
		n, err := term.master.Read(buf)
		term.mu.Lock()
		term.out.Write(buf[:n])
		term.mu.Unlock()
		if err != nil {
			return
		}
	}
}

func (term *terminal) close() {
	_ = term.cmd.Process.Kill()
	_ = term.cmd.Wait()
	_ = term.master.Close()
	<-term.done
}

func (term *terminal) send(keys string) {
	term.t.Helper()
	if _, err := term.master.Write([]byte(keys)); err != nil {
		term.t.Fatal(err)
	}
}

// waitFor waits until the shell has written the file name in its home.
func (term *terminal) waitFor(name string) []byte {
	term.t.Helper()
	path := filepath.Join(term.dir, name)
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		if b, err := os.ReadFile(path); err == nil && len(b) > 0 && b[len(b)-1] == '\n' {
			_ = os.Remove(path)
			return b
		}
	}
	term.mu.Lock()
	defer term.mu.Unlock()
	term.t.Fatalf("the shell did not write %s; its terminal shows:\n%s", name, term.out.String())
	return nil
}

// tab types keys, which hold one or more TABs, and returns the line the
// shell's editor holds afterwards. The line is never run.
func (term *terminal) tab(keys string) string {
	term.t.Helper()
	term.send(keys + lineKey)
	line := strings.TrimSuffix(string(term.waitFor("line")), "\n")
	term.send("\x01\x0b") // C-a C-k: clear the line
	return line
}
