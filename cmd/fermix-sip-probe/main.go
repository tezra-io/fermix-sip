// Command fermix-sip-probe places ONE real call through a built fermix-sip,
// by hand, for a first live proof. It is never part of a release asset.
//
// It reads the carrier connection's username and password from the
// terminal with echo off (never from arguments, the environment or a
// file), starts the helper with an empty environment, dials, and prints
// every helper event with a monotonic timestamp; audio is summarized once
// a second as frames and peak level, never dumped. Once the call is
// answered it plays a short 440 Hz tone and then plays back what it hears
// one second later, so two-way audio and latency can be judged by ear.
//
// Keys while the call runs: 0-9 * # A-D send that key; h, q or Ctrl-C hang
// up; k kills the helper outright (SIGKILL), to see what the carrier does
// with a call whose helper vanished.
//
//	go build -o fermix-sip ./cmd/fermix-sip
//	go build -o fermix-sip-probe ./cmd/fermix-sip-probe
//	./fermix-sip-probe -to +1XXXXXXXXXX -from +1YYYYYYYYYY
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/term"

	"github.com/tezra-io/fermix-sip/internal/protocol"
)

type options struct {
	helper    string
	to, from  string
	server    string
	stun      string
	rootsFile string
	max       time.Duration
	delay     time.Duration
}

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "fermix-sip-probe:", err)
		os.Exit(1)
	}
}

func parseFlags() (options, error) {
	var o options
	self, _ := os.Executable()
	flag.StringVar(&o.helper, "helper", filepath.Join(filepath.Dir(self), "fermix-sip"), "the fermix-sip binary to run")
	flag.StringVar(&o.to, "to", "", "the number to call, E.164 (required)")
	flag.StringVar(&o.from, "from", "", "the caller number, E.164 (required)")
	flag.StringVar(&o.server, "server", "sip.telnyx.com:5061", "the carrier's TLS signalling address")
	flag.StringVar(&o.stun, "stun", "stun.telnyx.com:3478", `the address-discovery server, or "none"`)
	flag.StringVar(&o.rootsFile, "roots", "", "PEM roots to verify the carrier with instead of the system's (a stand-in's CA)")
	flag.DurationVar(&o.max, "max", 2*time.Minute, "the helper's bound on the call (max_call_ms)")
	flag.DurationVar(&o.delay, "delay", time.Second, "how long after hearing a frame it is played back")
	flag.Parse()
	if flag.NArg() != 0 {
		return o, fmt.Errorf("unexpected arguments: %v", flag.Args())
	}
	if !protocol.IsE164(o.to) || !protocol.IsE164(o.from) {
		return o, errors.New("-to and -from must be E.164 numbers, like +12125550100")
	}
	return o, nil
}

func hostPort(s string) (string, int, error) {
	host, portText, err := net.SplitHostPort(s)
	if err != nil {
		return "", 0, err
	}
	port, err := strconv.Atoi(portText)
	if err != nil {
		return "", 0, err
	}
	return host, port, nil
}

// dialOp is the dial the probe sends; it is written to the helper's stdin
// and nowhere else.
func dialOp(o options, username, password string) (protocol.Dial, error) {
	host, port, err := hostPort(o.server)
	if err != nil {
		return protocol.Dial{}, fmt.Errorf("-server: %w", err)
	}
	d := protocol.Dial{
		Server:       protocol.Server{Host: host, Port: port},
		Destination:  o.to,
		CallerNumber: o.from,
		Username:     username,
		Password:     password,
		MaxCallMs:    o.max.Milliseconds(),
	}
	if o.stun != "none" {
		h, p, err := hostPort(o.stun)
		if err != nil {
			return d, fmt.Errorf("-stun: %w", err)
		}
		d.Stun = &protocol.Endpoint{Host: h, Port: p}
	}
	if o.rootsFile != "" {
		pemText, err := os.ReadFile(o.rootsFile)
		if err != nil {
			return d, err
		}
		roots := string(pemText)
		d.Server.RootsPEM = &roots
	}
	if err := protocol.Validate(d); err != nil {
		return d, err
	}
	return d, nil
}

func readSecret(tty *os.File, prompt string) (string, error) {
	fmt.Fprint(tty, prompt)
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprint(tty, "\r\n")
	if err != nil {
		return "", err
	}
	// Taken as typed: a space is as much a part of a credential as any
	// other character.
	if len(b) == 0 {
		return "", errors.New("nothing entered")
	}
	return string(b), nil
}

func run() error {
	o, err := parseFlags()
	if err != nil {
		return err
	}
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("the probe needs a terminal: %w", err)
	}
	defer tty.Close()
	username, err := readSecret(tty, "Carrier connection username (not echoed): ")
	if err != nil {
		return err
	}
	password, err := readSecret(tty, "Carrier connection password (not echoed): ")
	if err != nil {
		return err
	}
	dial, err := dialOp(o, username, password)
	if err != nil {
		return err
	}
	state, err := term.MakeRaw(int(tty.Fd()))
	if err != nil {
		return err
	}
	defer term.Restore(int(tty.Fd()), state)
	return call(o, dial, tty, tty)
}

// call runs the helper for one call, with keys from keys and lines to out.
func call(o options, dial protocol.Dial, keys io.Reader, out io.Writer) error {
	cmd := exec.Command(o.helper)
	cmd.Env = []string{}
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	cmd.Stderr = out
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("starting %s: %w", o.helper, err)
	}
	p := newProbe(int(o.delay/(20*time.Millisecond)), out)
	events := make(chan protocol.Event)
	go readEvents(stdout, events, p)
	keyPresses := make(chan byte)
	go readKeys(keys, keyPresses)

	_, _ = stdin.Write(protocol.EncodeOp(dial))
	p.line("dialing %s from %s via %s (stun %s)", o.to, o.from, o.server, o.stun)
	for {
		select {
		case ev, ok := <-events:
			if !ok {
				return p.finish(cmd)
			}
			for _, op := range p.onEvent(ev) {
				_, _ = stdin.Write(protocol.EncodeOp(op))
			}
		case k := <-keyPresses:
			ops, kill := p.onKey(k)
			for _, op := range ops {
				_, _ = stdin.Write(protocol.EncodeOp(op))
			}
			if kill {
				_ = cmd.Process.Kill()
				p.killed = time.Now()
				p.line("helper killed; the carrier now decides when the call ends: watch the phone")
			}
		}
	}
}

func readEvents(r io.Reader, events chan<- protocol.Event, p *probe) {
	defer close(events)
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 128*1024), protocol.MaxLine+1)
	for sc.Scan() {
		ev, err := protocol.DecodeEvent(sc.Bytes())
		if err != nil {
			p.line("an invalid line from the helper: %v", err)
			continue
		}
		events <- ev
	}
}

func readKeys(r io.Reader, keys chan<- byte) {
	buf := make([]byte, 1)
	for {
		if _, err := r.Read(buf); err != nil {
			return
		}
		keys <- buf[0]
	}
}
