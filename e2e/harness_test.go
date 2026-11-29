// Package e2e runs the real fermix-sip binary as a child process over its
// stdin and stdout, as the daemon does, against the stand-in carrier on
// 127.0.0.1. The binary starts with an empty environment, as the daemon
// starts it.
package e2e

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/standin"
)

// Bounds from the contract, and generous ones for a busy machine.
const (
	helloBound = 10 * time.Second // the contract's
	errorExit  = 2 * time.Second  // the contract's, from error to exit
	setupBound = 15 * time.Second // process start and network setup
	slack      = 3 * time.Second  // margin on a time the contract states
)

// Invented values only.
const (
	username    = "stand-in"
	password    = "invented-stand-in-password"
	destination = "+12125550100"
	caller      = "+14155550100"
)

var binary string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "fermix-sip-e2e-")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	binary = filepath.Join(dir, "fermix-sip")
	args := []string{"build", "-o", binary}
	if raceEnabled {
		args = append(args, "-race")
	}
	build := exec.Command("go", append(args, "../cmd/fermix-sip")...)
	build.Stdout, build.Stderr = os.Stderr, os.Stderr
	if err := build.Run(); err != nil {
		fmt.Fprintln(os.Stderr, "building fermix-sip:", err)
		os.Exit(1)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// helper is one running fermix-sip.
type helper struct {
	t      *testing.T
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stderr *bytes.Buffer

	mu      sync.Mutex
	lines   []string
	events  []protocol.Event
	times   []time.Time // when each event was read
	changed chan struct{}
	closed  bool

	exited   chan struct{}
	exitCode int
	exitAt   time.Time
}

// spawn starts the binary with no arguments and an empty environment and
// waits for hello.
func spawn(t *testing.T) *helper {
	t.Helper()
	return spawnArgs(t, []string{binary})
}

func spawnArgs(t *testing.T, argv []string) *helper {
	t.Helper()
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	h := &helper{t: t, cmd: cmd, stdin: stdin, stderr: &bytes.Buffer{}, changed: make(chan struct{}), exited: make(chan struct{})}
	cmd.Stderr = &lockedWriter{w: h.stderr, mu: &h.mu}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	readDone := make(chan struct{})
	go h.read(stdout, readDone)
	go func() {
		<-readDone
		err := cmd.Wait()
		code := 0
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				code = ee.ExitCode()
			} else {
				code = -1
			}
		}
		h.mu.Lock()
		h.exitCode, h.exitAt = code, time.Now()
		h.mu.Unlock()
		close(h.exited)
	}()
	t.Cleanup(func() {
		select {
		case <-h.exited:
		default:
			cmd.Process.Kill()
			<-h.exited
		}
		h.checkNoLeaks()
	})
	first := h.waitEvent(helloBound, "hello")
	if first == nil {
		t.Fatalf("no hello within %v", helloBound)
	}
	return h
}

type lockedWriter struct {
	w  io.Writer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func (h *helper) read(stdout io.Reader, done chan struct{}) {
	defer close(done)
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 0, 128*1024), protocol.MaxLine+1)
	for sc.Scan() {
		line := sc.Text()
		ev, err := protocol.DecodeEvent([]byte(line))
		if err == nil {
			err = protocol.ValidateEvent(ev)
		}
		h.mu.Lock()
		h.lines = append(h.lines, line)
		h.times = append(h.times, time.Now())
		if err != nil {
			h.events = append(h.events, protocol.Log{Level: "invalid", Message: line + ": " + err.Error()})
		} else {
			h.events = append(h.events, ev)
		}
		close(h.changed)
		h.changed = make(chan struct{})
		h.mu.Unlock()
	}
	h.mu.Lock()
	h.closed = true
	close(h.changed)
	h.changed = make(chan struct{})
	h.mu.Unlock()
}

func (h *helper) send(op protocol.Op) {
	h.t.Helper()
	_, _ = h.stdin.Write(protocol.EncodeOp(op))
}

func (h *helper) sendRaw(b []byte) {
	_, _ = h.stdin.Write(b)
}

func (h *helper) closeStdin() { h.stdin.Close() }

// waitFor blocks until cond holds on the events so far, or timeout.
func (h *helper) waitFor(timeout time.Duration, cond func(evs []protocol.Event) bool) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		h.mu.Lock()
		ok := cond(h.events)
		ch, closed := h.changed, h.closed
		h.mu.Unlock()
		if ok {
			return true
		}
		if closed {
			return false
		}
		select {
		case <-ch:
		case <-deadline.C:
			return false
		}
	}
}

// waitEvent returns the first event named name, waiting up to timeout.
func (h *helper) waitEvent(timeout time.Duration, name string) protocol.Event {
	var found protocol.Event
	h.waitFor(timeout, func(evs []protocol.Event) bool {
		for _, ev := range evs {
			if protocol.EventName(ev) == name {
				found = ev
				return true
			}
		}
		return false
	})
	return found
}

func (h *helper) mustEvent(timeout time.Duration, name string) protocol.Event {
	h.t.Helper()
	ev := h.waitEvent(timeout, name)
	if ev == nil {
		h.t.Fatalf("no %s within %v; events: %s", name, timeout, h.summary())
	}
	return ev
}

// at is when the first event named name was read.
func (h *helper) at(name string) time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	for i, ev := range h.events {
		if protocol.EventName(ev) == name {
			return h.times[i]
		}
	}
	h.t.Fatalf("no %s", name)
	return time.Time{}
}

func (h *helper) count(name string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	n := 0
	for _, ev := range h.events {
		if protocol.EventName(ev) == name {
			n++
		}
	}
	return n
}

func (h *helper) snapshot() []protocol.Event {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]protocol.Event(nil), h.events...)
}

// final waits for failed or ended and checks that nothing follows it and
// that the process exits 0.
func (h *helper) final(timeout time.Duration) protocol.Event {
	h.t.Helper()
	var final protocol.Event
	if !h.waitFor(timeout, func(evs []protocol.Event) bool {
		for _, ev := range evs {
			if protocol.IsFinal(ev) {
				final = ev
				return true
			}
		}
		return false
	}) {
		h.t.Fatalf("no failed or ended within %v; events: %s", timeout, h.summary())
	}
	code := h.wait(setupBound)
	if code != 0 {
		h.t.Fatalf("exit %d after %s; stderr: %s", code, protocol.EventName(final), h.stderrText())
	}
	evs := h.snapshot()
	if !protocol.IsFinal(evs[len(evs)-1]) {
		h.t.Fatalf("events follow the final one: %s", h.summary())
	}
	finals := 0
	for _, ev := range evs {
		if protocol.IsFinal(ev) {
			finals++
		}
		if _, bad := ev.(protocol.Log); bad && ev.(protocol.Log).Level == "invalid" {
			h.t.Fatalf("an invalid line: %s", ev.(protocol.Log).Message)
		}
	}
	if finals != 1 {
		h.t.Fatalf("%d final events", finals)
	}
	return final
}

// wait waits for the process to exit and returns its code.
func (h *helper) wait(timeout time.Duration) int {
	h.t.Helper()
	select {
	case <-h.exited:
	case <-time.After(timeout):
		h.t.Fatalf("the helper did not exit within %v; events: %s", timeout, h.summary())
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitCode
}

func (h *helper) exitTime() time.Time {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.exitAt
}

func (h *helper) stderrText() string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.stderr.String()
}

// summary names the events so far, audio counted rather than listed.
func (h *helper) summary() string {
	var parts []string
	audio := 0
	flush := func() {
		if audio > 0 {
			parts = append(parts, fmt.Sprintf("audio×%d", audio))
			audio = 0
		}
	}
	for _, ev := range h.snapshot() {
		if _, ok := ev.(protocol.Heard); ok {
			audio++
			continue
		}
		flush()
		parts = append(parts, fmt.Sprintf("%s%+v", protocol.EventName(ev), ev))
	}
	flush()
	return strings.Join(parts, " ")
}

// checkNoLeaks holds every line the helper wrote, on stdout and stderr, to
// the rule: never a credential, an Authorization value or a number.
func (h *helper) checkNoLeaks() {
	h.mu.Lock()
	text := strings.Join(h.lines, "\n") + "\n" + h.stderr.String()
	h.mu.Unlock()
	for _, secret := range []string{password, "invented", username, "2125550100", "4155550100", "Digest", "response=", "Authorization"} {
		if strings.Contains(text, secret) {
			h.t.Errorf("the helper wrote %q", secret)
		}
	}
}

// dial is the dial op for a stand-in, with the defaults the tests share.
func dialFor(c *standin.Carrier) protocol.Dial {
	roots := c.RootsPEM()
	return protocol.Dial{
		Server:       protocol.Server{Host: "127.0.0.1", Port: c.Port(), RootsPEM: &roots},
		Destination:  destination,
		CallerNumber: caller,
		Username:     username,
		Password:     password,
		MaxCallMs:    600000,
	}
}

func startCarrier(t *testing.T, s standin.Script) *standin.Carrier {
	t.Helper()
	if s.Username == "" {
		s.Username = username
	}
	if s.Password == "" {
		s.Password = password
	}
	c, err := standin.Start(s)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(c.Close)
	return c
}

func silence(b []byte) bool {
	for _, x := range b {
		if x != 0xFF {
			return false
		}
	}
	return true
}

// marked is frame i of a test's sequence: recognizable, never silence.
func marked(tag byte, i int) []byte {
	f := make([]byte, 160)
	f[0], f[1], f[2] = 0xA5, tag, byte(i)
	for j := 3; j < 160; j++ {
		f[j] = byte(i*7 + j)
	}
	if silence(f) {
		f[3] = 0
	}
	return f
}
