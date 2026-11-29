package e2e

import (
	"bytes"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/standin"
	"github.com/tezra-io/fermix-sip/internal/version"
)

func TestVersionPrintsOneLine(t *testing.T) {
	t.Parallel()
	cmd := exec.Command(binary, "--version")
	cmd.Env = []string{}
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "fermix-sip "+version.Helper+"\n" || stderr.Len() != 0 {
		t.Fatalf("--version printed %q", out)
	}
}

func TestAnyOtherArgumentExitsTwo(t *testing.T) {
	t.Parallel()
	for _, args := range [][]string{{"-V"}, {"--help"}, {"serve"}, {"--version", "x"}, {""}} {
		cmd := exec.Command(binary, args...)
		cmd.Env = []string{}
		out, err := cmd.Output()
		ee, ok := err.(*exec.ExitError)
		if !ok || ee.ExitCode() != 2 || len(out) != 0 {
			t.Fatalf("%q: %v, stdout %q", args, err, out)
		}
	}
}

// The first line is hello, byte for byte the fixture's shape.
func TestHelloFirst(t *testing.T) {
	t.Parallel()
	h := spawn(t)
	h.mu.Lock()
	first := h.lines[0]
	h.mu.Unlock()
	want := string(protocol.EncodeEvent(protocol.Hello{ProtocolVersion: 1, HelperVersion: version.Helper}))
	if first+"\n" != want {
		t.Fatalf("first line %q", first)
	}
	h.closeStdin()
	f := failed(t, h.final(setupBound))
	if f.Sent || f.Reason != "unreachable" {
		t.Fatalf("failed %+v", f)
	}
}

// expectFatal waits for error with code, then exit 1 within 2 s of it.
func expectFatal(t *testing.T, h *helper, code string) protocol.Error {
	t.Helper()
	ev := h.mustEvent(setupBound, "error").(protocol.Error)
	seen := time.Now()
	if ev.Code != code {
		t.Fatalf("error %+v", ev)
	}
	if got := h.wait(setupBound); got != 1 {
		t.Fatalf("exit %d after error", got)
	}
	if took := h.exitTime().Sub(seen); took > errorExit+500*time.Millisecond {
		t.Fatalf("exit %v after error", took)
	}
	evs := h.snapshot()
	if protocol.EventName(evs[len(evs)-1]) != "error" {
		t.Fatalf("events after error: %s", h.summary())
	}
	return ev
}

func TestBadFramesAreFatal(t *testing.T) {
	t.Parallel()
	lines := map[string][]byte{
		"not json":      []byte("hello\n"),
		"unknown op":    []byte(`{"op":"register"}` + "\n"),
		"unknown field": []byte(`{"op":"clear","x":1}` + "\n"),
		"wrong type":    []byte(`{"op":"key","id":1,"key":"5"}` + "\n"),
		"too long":      append(bytes.Repeat([]byte("a"), protocol.MaxLine+1), '\n'),
		"truncated":     []byte(`{"op":"hangup"`),
	}
	for name, line := range lines {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := spawn(t)
			h.sendRaw(line)
			if name == "truncated" {
				h.closeStdin()
			}
			expectFatal(t, h, "bad_request")
		})
	}
}

func TestOpsBeforeDialAreBadRequests(t *testing.T) {
	t.Parallel()
	for _, op := range []protocol.Op{protocol.Hangup{}, protocol.Clear{}, protocol.Key{ID: "k", Key: "1"}, protocol.Play{PCMU: make([]byte, 160)}} {
		h := spawn(t)
		h.send(op)
		expectFatal(t, h, "bad_request")
	}
}

// A second dial is a bad request: the call is ended (withdrawn here, as it
// rings) and the helper exits 1 within 2 s.
func TestASecondDialIsFatalAndEndsTheCall(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	h.send(dialFor(c))
	if e := expectFatal(t, h, "bad_request"); !strings.Contains(e.Message, "second dial") {
		t.Fatalf("error %+v", e)
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Cancels == 1 }) {
		t.Fatal("the call was not withdrawn")
	}
}

// audio before answered is a bad request, and the ringing call is ended.
func TestAudioBeforeAnsweredIsFatal(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	h.send(protocol.Play{PCMU: make([]byte, 160)})
	if e := expectFatal(t, h, "bad_request"); e.Message != "audio before answered" {
		t.Fatalf("error %+v", e)
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Cancels == 1 }) {
		t.Fatal("the call was not withdrawn")
	}
}

// A bad frame on an answered call ends it with BYE.
func TestBadFrameDuringACallSendsBye(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	h.sendRaw([]byte("{not json}\n"))
	expectFatal(t, h, "bad_request")
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Byes == 1 }) {
		t.Fatal("no BYE")
	}
}

// A dial whose values the helper refuses.
func TestInvalidDialIsABadRequest(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{})
	d := dialFor(c)
	d.Destination = "2125550100"
	h := spawn(t)
	h.send(d)
	expectFatal(t, h, "bad_request")
	if len(c.Snapshot().Invites) != 0 || c.Snapshot().Connections != 0 {
		t.Fatal("dialed a refused dial")
	}
}

// An error on a call whose carrier never answers the BYE still exits 1
// within 2 s of the error.
func TestErrorExitsWithinTwoSecondsWhenTheByeIsIgnored(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{IgnoreBye: true})
	h.send(protocol.Dial{})
	expectFatal(t, h, "bad_request")
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Byes == 1 }) {
		t.Fatal("no BYE")
	}
}
