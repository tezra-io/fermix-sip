package session

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/call"
	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/version"
)

// fakeCall answers at once and ends when hung up, unless stuck.
type fakeCall struct {
	events  chan<- call.Event
	mu      sync.Mutex
	hangups []call.By
	stuck   bool
	panicOn string
	hungUp  chan struct{}
	once    sync.Once
}

func (f *fakeCall) Hangup(by call.By, _ time.Duration) {
	f.mu.Lock()
	f.hangups = append(f.hangups, by)
	stuck := f.stuck
	f.mu.Unlock()
	f.once.Do(func() {
		close(f.hungUp)
		if !stuck {
			go func() { f.events <- call.Ended{By: by, Acknowledged: true} }()
		}
	})
}

func (f *fakeCall) Play(call.Frame) {
	if f.panicOn == "play" {
		panic("an invented fault")
	}
}
func (f *fakeCall) Clear()           {}
func (f *fakeCall) Key(string, byte) {}
func (f *fakeCall) byes() []call.By {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]call.By(nil), f.hangups...)
}
func (f *fakeCall) waitHangup() bool {
	select {
	case <-f.hungUp:
		return true
	case <-time.After(10 * time.Second):
		return false
	}
}

func starter(f *fakeCall, answer bool) call.Starter {
	return func(_ call.Params, events chan<- call.Event) call.Call {
		f.events = events
		go func() {
			events <- call.Trying{CallID: "c"}
			if answer {
				events <- call.Answered{}
			}
		}()
		return f
	}
}

const dialLine = `{"op":"dial","server":{"host":"127.0.0.1","port":15061},"destination":"+12125550100","caller_number":"+14155550100","username":"stand-in","password":"invented-stand-in-password","max_call_ms":60000}` + "\n"

type result struct {
	code int
	took time.Duration
}

func runAsync(cfg Config) <-chan result {
	out := make(chan result, 1)
	go func() {
		start := time.Now()
		code := Run(cfg)
		out <- result{code, time.Since(start)}
	}()
	return out
}

func waitResult(t *testing.T, ch <-chan result) result {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(15 * time.Second):
		t.Fatal("Run did not return")
	}
	return result{}
}

// lineWriter keeps what is written and fails once told to.
type lineWriter struct {
	mu     sync.Mutex
	buf    bytes.Buffer
	fail   bool
	block  chan struct{}
	writes int
}

func (w *lineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes++
	fail, block := w.fail, w.block
	if !fail && block == nil {
		w.buf.Write(p)
	}
	w.mu.Unlock()
	if block != nil {
		<-block
	}
	if fail {
		return 0, errors.New("broken pipe")
	}
	return len(p), nil
}

func (w *lineWriter) text() string { w.mu.Lock(); defer w.mu.Unlock(); return w.buf.String() }

func TestRunACallToItsEnd(t *testing.T) {
	f := &fakeCall{hungUp: make(chan struct{})}
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(f, true)})
	io.WriteString(inW, dialLine)
	if !waitText(out, "answered") {
		t.Fatal("no answered")
	}
	io.WriteString(inW, `{"op":"hangup"}`+"\n")
	r := waitResult(t, res)
	lines := strings.Split(strings.TrimSpace(out.text()), "\n")
	if r.code != 0 || len(lines) != 4 || !strings.Contains(lines[3], `"event":"ended"`) {
		t.Fatalf("code %d lines %q", r.code, lines)
	}
}

// stdout failing ends the call as end of stdin does, and exits 1.
func TestStdoutGoneHangsUp(t *testing.T) {
	f := &fakeCall{hungUp: make(chan struct{})}
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(f, true)})
	io.WriteString(inW, dialLine)
	if !waitText(out, "answered") {
		t.Fatal("no answered")
	}
	// Now the daemon goes away.
	out.mu.Lock()
	out.fail = true
	out.mu.Unlock()
	go func() { f.events <- call.Heard{Frame: call.Silence} }()
	if !f.waitHangup() {
		t.Fatal("no hangup after stdout failed")
	}
	if r := waitResult(t, res); r.code != 1 {
		t.Fatalf("code %d", r.code)
	}
}

// A daemon that reads nothing while 30 s of events pile up is gone too:
// the call is ended and Run returns within its flush budget.
func TestAStalledDaemonIsGone(t *testing.T) {
	f := &fakeCall{hungUp: make(chan struct{})}
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(f, true)})
	io.WriteString(inW, dialLine)
	if !waitText(out, "answered") {
		t.Fatal("no answered")
	}
	out.mu.Lock()
	out.block = make(chan struct{})
	out.mu.Unlock()
	defer close(out.block)
	go func() {
		for i := 0; i < OutQueueEvents+50; i++ {
			select {
			case f.events <- call.Heard{Frame: call.Silence}:
			case <-f.hungUp:
				return
			}
		}
	}()
	if !f.waitHangup() {
		t.Fatal("no hangup for a stalled daemon")
	}
	if r := waitResult(t, res); r.code != 1 || r.took > 10*time.Second {
		t.Fatalf("code %d after %v", r.code, r.took)
	}
}

// A panic in the session's goroutine is error internal, the call hung up,
// and exit 1.
func TestPanicIsInternalAndEndsTheCall(t *testing.T) {
	f := &fakeCall{hungUp: make(chan struct{}), panicOn: "play"}
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(f, true)})
	io.WriteString(inW, dialLine)
	if !waitText(out, "answered") {
		t.Fatal("no answered")
	}
	io.WriteString(inW, `{"op":"audio","pcmu":"`+strings.Repeat("/", 212)+`/w=="}`+"\n")
	r := waitResult(t, res)
	if r.code != 1 || !strings.Contains(out.text(), `"code":"internal"`) || len(f.byes()) != 1 {
		t.Fatalf("code %d hangups %v out %s", r.code, f.byes(), out.text())
	}
	if r.took > 15*time.Second {
		t.Fatalf("took %v", r.took)
	}
}

// An error exits 1 within 2 s even when the call never reports its end.
func TestErrorExitsInTimeWhenTheCallIsStuck(t *testing.T) {
	f := &fakeCall{hungUp: make(chan struct{}), stuck: true}
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(f, true)})
	io.WriteString(inW, dialLine)
	if !waitText(out, "answered") {
		t.Fatal("no answered")
	}
	start := time.Now()
	io.WriteString(inW, "garbage\n")
	r := waitResult(t, res)
	if took := time.Since(start); r.code != 1 || took > 2*time.Second+500*time.Millisecond {
		t.Fatalf("code %d after %v", r.code, took)
	}
	if !strings.Contains(out.text(), `"code":"bad_request"`) || len(f.byes()) != 1 {
		t.Fatalf("out %s hangups %v", out.text(), f.byes())
	}
	last := strings.Split(strings.TrimSpace(out.text()), "\n")
	if !strings.Contains(last[len(last)-1], `"event":"error"`) {
		t.Fatalf("something followed the error: %q", last[len(last)-1])
	}
}

func waitText(w *lineWriter, s string) bool {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if strings.Contains(w.text(), s) {
			return true
		}
		time.Sleep(5 * time.Millisecond)
	}
	return false
}

// max_call_ms hangs up by limit.
func TestLimitHangsUp(t *testing.T) {
	f := &fakeCall{hungUp: make(chan struct{})}
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(f, true)})
	io.WriteString(inW, strings.Replace(dialLine, `"max_call_ms":60000`, `"max_call_ms":50`, 1))
	if r := waitResult(t, res); r.code != 0 {
		t.Fatalf("code %d", r.code)
	}
	if b := f.byes(); len(b) != 1 || b[0] != call.ByLimit {
		t.Fatalf("hangups %v", b)
	}
	if !strings.Contains(out.text(), `"by":"limit"`) {
		t.Fatalf("out %s", out.text())
	}
}

// The first line is hello, as protocol.EncodeEvent writes it.
func TestRunWritesHelloFirst(t *testing.T) {
	in, inW := io.Pipe()
	out := &lineWriter{}
	res := runAsync(Config{In: in, Out: out, Start: starter(&fakeCall{hungUp: make(chan struct{})}, true)})
	inW.Close()
	if r := waitResult(t, res); r.code != 0 {
		t.Fatalf("code %d", r.code)
	}
	// End of stdin before dial: hello and nothing else.
	hello := string(protocol.EncodeEvent(protocol.Hello{ProtocolVersion: protocol.Version, HelperVersion: version.Helper}))
	if out.text() != hello {
		t.Fatalf("out %q", out.text())
	}
}
