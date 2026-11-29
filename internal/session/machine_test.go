package session

import (
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/call"
	"github.com/tezra-io/fermix-sip/internal/protocol"
)

func testDial() protocol.Dial {
	return protocol.Dial{
		Server:       protocol.Server{Host: "127.0.0.1", Port: 15061},
		Destination:  "+12125550100",
		CallerNumber: "+14155550100",
		Username:     "stand-in",
		Password:     "invented-stand-in-password",
		MaxCallMs:    60000,
	}
}

var (
	frame    = protocol.Play{PCMU: make([]byte, 160)}
	keyOp    = protocol.Key{ID: "k1", Key: "5"}
	badFrame = &protocol.FrameError{Msg: "a line that is not a JSON object"}
)

// state builds a machine in a named state.
func state(t *testing.T, name string) *Machine {
	t.Helper()
	m := New()
	m.Hello()
	steps := map[string][]func(){
		"awaiting dial": nil,
		"dialed":        {func() { m.Op(testDial()) }},
		"placed":        {func() { m.Op(testDial()) }, func() { m.Call(call.Trying{CallID: "c"}) }},
		"ringing":       {func() { m.Op(testDial()) }, func() { m.Call(call.Trying{CallID: "c"}) }, func() { m.Call(call.Ringing{}) }},
		"answered":      {func() { m.Op(testDial()) }, func() { m.Call(call.Trying{CallID: "c"}) }, func() { m.Call(call.Answered{}) }},
		"ending unanswered": {func() { m.Op(testDial()) }, func() { m.Call(call.Trying{CallID: "c"}) },
			func() { m.Op(protocol.Hangup{}) }},
		"ending answered": {func() { m.Op(testDial()) }, func() { m.Call(call.Trying{CallID: "c"}) },
			func() { m.Call(call.Answered{}) }, func() { m.Op(protocol.Hangup{}) }},
		"failed": {func() { m.Op(testDial()) }, func() { m.Call(call.Failed{Reason: call.ReasonUnreachable, Detail: "x"}) }},
	}
	s, ok := steps[name]
	if !ok {
		t.Fatalf("no state %q", name)
	}
	for _, f := range s {
		f()
	}
	return m
}

func kinds(outs []Output) []string {
	var ks []string
	for _, o := range outs {
		switch o := o.(type) {
		case Emit:
			name := protocol.EventName(o.Event)
			if e, ok := o.Event.(protocol.Error); ok {
				name += ":" + e.Code
			}
			if k, ok := o.Event.(protocol.KeyFailed); ok {
				name += ":" + k.Reason
			}
			ks = append(ks, name)
		case Start:
			ks = append(ks, "start")
		case HangupCall:
			ks = append(ks, "hangup:"+string(o.By)+":"+o.Budget.String())
		case PlayFrame:
			ks = append(ks, "play")
		case ClearQueue:
			ks = append(ks, "clear")
		case SendKey:
			ks = append(ks, "key")
		case ArmLimit:
			ks = append(ks, "limit:"+o.After.String())
		case ArmExit:
			ks = append(ks, "exit-timer")
		case Exit:
			ks = append(ks, "exit:"+string(rune('0'+o.Code)))
		}
	}
	return ks
}

// Every op in every state.
func TestEveryOpInEveryState(t *testing.T) {
	fatalAfterDial := []string{"error:bad_request", "hangup:local:1.5s", "exit-timer"}
	fatalBeforeDial := []string{"error:bad_request", "exit:1"}
	type row struct {
		state string
		op    string
		want  []string
	}
	rows := []row{
		{"awaiting dial", "dial", []string{"start"}},
		{"awaiting dial", "audio", fatalBeforeDial},
		{"awaiting dial", "clear", fatalBeforeDial},
		{"awaiting dial", "key", fatalBeforeDial},
		{"awaiting dial", "hangup", fatalBeforeDial},
		{"awaiting dial", "eof", []string{"exit:0"}},
		{"awaiting dial", "bad", fatalBeforeDial},

		{"dialed", "dial", fatalAfterDial},
		{"dialed", "audio", fatalAfterDial},
		{"dialed", "clear", []string{"clear"}},
		{"dialed", "key", fatalAfterDial},
		{"dialed", "hangup", []string{"hangup:local:5s"}},
		{"dialed", "eof", []string{"hangup:local:5s"}},
		{"dialed", "bad", fatalAfterDial},

		{"placed", "dial", fatalAfterDial},
		{"placed", "audio", fatalAfterDial},
		{"placed", "clear", []string{"clear"}},
		{"placed", "key", fatalAfterDial},
		{"placed", "hangup", []string{"hangup:local:5s"}},
		{"placed", "eof", []string{"hangup:local:5s"}},
		{"placed", "bad", fatalAfterDial},

		{"ringing", "audio", fatalAfterDial},
		{"ringing", "key", fatalAfterDial},
		{"ringing", "hangup", []string{"hangup:local:5s"}},

		{"answered", "dial", fatalAfterDial},
		{"answered", "audio", []string{"play"}},
		{"answered", "clear", []string{"clear"}},
		{"answered", "key", []string{"key"}},
		{"answered", "hangup", []string{"hangup:local:5s"}},
		{"answered", "eof", []string{"hangup:local:5s"}},
		{"answered", "bad", fatalAfterDial},

		{"ending unanswered", "dial", fatalAfterDial},
		{"ending unanswered", "audio", fatalAfterDial},
		{"ending unanswered", "clear", nil},
		{"ending unanswered", "key", fatalAfterDial},
		{"ending unanswered", "hangup", nil},
		{"ending unanswered", "eof", nil},
		{"ending unanswered", "bad", fatalAfterDial},

		{"ending answered", "dial", fatalAfterDial},
		{"ending answered", "audio", nil},
		{"ending answered", "clear", nil},
		{"ending answered", "key", []string{"key_failed:call_ended"}},
		{"ending answered", "hangup", nil},
		{"ending answered", "eof", nil},
		{"ending answered", "bad", fatalAfterDial},

		{"failed", "dial", nil},
		{"failed", "audio", nil},
		{"failed", "hangup", nil},
		{"failed", "eof", nil},
		{"failed", "bad", nil},
	}
	for _, r := range rows {
		t.Run(r.state+"/"+r.op, func(t *testing.T) {
			m := state(t, r.state)
			var outs []Output
			switch r.op {
			case "dial":
				outs = m.Op(testDial())
			case "audio":
				outs = m.Op(frame)
			case "clear":
				outs = m.Op(protocol.Clear{})
			case "key":
				outs = m.Op(keyOp)
			case "hangup":
				outs = m.Op(protocol.Hangup{})
			case "eof":
				outs = m.EndOfInput()
			case "bad":
				outs = m.BadFrame(badFrame)
			}
			if got := kinds(outs); !reflect.DeepEqual(got, r.want) {
				t.Fatalf("got %v, want %v", got, r.want)
			}
		})
	}
}

func TestOutOfOrderOpsNameTheProblem(t *testing.T) {
	m := state(t, "placed")
	outs := m.Op(frame)
	if e := outs[0].(Emit).Event.(protocol.Error); e.Message != "audio before answered" {
		t.Fatalf("message %q", e.Message)
	}
	m = state(t, "awaiting dial")
	if e := m.Op(protocol.Hangup{})[0].(Emit).Event.(protocol.Error); e.Message != "hangup before dial" {
		t.Fatalf("message %q", e.Message)
	}
	m = state(t, "answered")
	if e := m.Op(testDial())[0].(Emit).Event.(protocol.Error); e.Message != "a second dial" {
		t.Fatalf("message %q", e.Message)
	}
}

func TestACallInOrder(t *testing.T) {
	m := New()
	var all []string
	feed := func(outs []Output) { all = append(all, kinds(outs)...) }
	feed(m.Hello())
	feed(m.Op(testDial()))
	feed(m.Call(call.Trying{CallID: "c"}))
	feed(m.Call(call.Ringing{}))
	feed(m.Call(call.Ringing{}))
	feed(m.Call(call.Answered{}))
	feed(m.Call(call.Heard{Frame: call.Silence}))
	feed(m.Op(frame))
	feed(m.Op(keyOp))
	feed(m.Call(call.KeySent{ID: "k1"}))
	feed(m.Call(call.NoMedia{}))
	feed(m.Call(call.Log{Level: "info", Message: "m"}))
	feed(m.Call(call.Ended{By: call.ByRemote, Acknowledged: true, Duration: 1500 * time.Millisecond}))
	feed(m.Call(call.Heard{Frame: call.Silence}))
	feed(m.Op(protocol.Hangup{}))
	want := []string{"hello", "start", "trying", "limit:1m0s", "ringing", "answered", "audio", "play", "key",
		"key_sent", "no_media", "log", "ended", "exit:0"}
	if !reflect.DeepEqual(all, want) {
		t.Fatalf("got  %v\nwant %v", all, want)
	}
}

func TestLimitHangsUpOnceWithByLimit(t *testing.T) {
	m := state(t, "answered")
	if got := kinds(m.LimitReached()); !reflect.DeepEqual(got, []string{"hangup:limit:5s"}) {
		t.Fatalf("got %v", got)
	}
	if got := m.LimitReached(); got != nil {
		t.Fatalf("second limit %v", kinds(got))
	}
	if got := m.Op(protocol.Hangup{}); got != nil {
		t.Fatalf("hangup after limit %v", kinds(got))
	}
	m = state(t, "ending answered")
	if got := m.LimitReached(); got != nil {
		t.Fatalf("limit while ending %v", kinds(got))
	}
}

func TestFatalErrorEndsTheCallAndSendsNothingElse(t *testing.T) {
	m := state(t, "answered")
	if got := kinds(m.BadFrame(badFrame)); !reflect.DeepEqual(got, []string{"error:bad_request", "hangup:local:1.5s", "exit-timer"}) {
		t.Fatalf("got %v", got)
	}
	for _, ev := range []call.Event{call.Heard{Frame: call.Silence}, call.KeySent{ID: "k"}, call.Log{Level: "warn", Message: "x"}} {
		if got := m.Call(ev); got != nil {
			t.Fatalf("emitted after error: %v", kinds(got))
		}
	}
	if got := m.Op(frame); got != nil {
		t.Fatalf("an op after error: %v", kinds(got))
	}
	// The call's end exits 1 without a final event.
	if got := kinds(m.Call(call.Ended{By: call.ByLocal, Acknowledged: true})); !reflect.DeepEqual(got, []string{"exit:1"}) {
		t.Fatalf("got %v", got)
	}
}

func TestErrorExitDeadline(t *testing.T) {
	m := state(t, "ringing")
	m.BadFrame(badFrame)
	if got := kinds(m.ExitDeadline()); !reflect.DeepEqual(got, []string{"exit:1"}) {
		t.Fatalf("got %v", got)
	}
	if m.Call(call.Ended{By: call.ByLocal}) != nil {
		t.Fatal("output after exit")
	}
}

func TestInternalFromTheCallIsFatal(t *testing.T) {
	m := state(t, "answered")
	if got := kinds(m.Call(call.Internal{Message: "panic"})); !reflect.DeepEqual(got, []string{"error:internal", "hangup:local:1.5s", "exit-timer"}) {
		t.Fatalf("got %v", got)
	}
}

func TestStdoutGoneHangsUpAndExitsOne(t *testing.T) {
	m := state(t, "answered")
	if got := kinds(m.StdoutGone()); !reflect.DeepEqual(got, []string{"hangup:local:5s"}) {
		t.Fatalf("got %v", got)
	}
	if got := kinds(m.Call(call.Ended{By: call.ByLocal, Acknowledged: true})); !reflect.DeepEqual(got, []string{"exit:1"}) {
		t.Fatalf("got %v", got)
	}
	m = state(t, "awaiting dial")
	if got := kinds(m.StdoutGone()); !reflect.DeepEqual(got, []string{"exit:1"}) {
		t.Fatalf("got %v", got)
	}
}

func TestFailedMapsStatusAndRedactsDetail(t *testing.T) {
	m := state(t, "placed")
	outs := m.Call(call.Failed{Sent: true, Status: 403, Reason: call.ReasonRejected, Detail: "Forbidden for +12125550100 user stand-in\r\n"})
	f := outs[0].(Emit).Event.(protocol.Failed)
	if f.Status == nil || *f.Status != 403 || strings.Contains(f.Detail, "2125550100") || strings.Contains(f.Detail, "stand-in") || strings.ContainsAny(f.Detail, "\r\n") {
		t.Fatalf("failed %+v", f)
	}
	m = state(t, "placed")
	outs = m.Call(call.Failed{Sent: true, Reason: call.ReasonConnectionLost, Detail: "x"})
	if outs[0].(Emit).Event.(protocol.Failed).Status != nil {
		t.Fatal("status 0 did not become null")
	}
}

func TestEndedDurationInMilliseconds(t *testing.T) {
	m := state(t, "answered")
	e := m.Call(call.Ended{By: call.ByLimit, Acknowledged: false, Duration: 2345678 * time.Microsecond})[0].(Emit).Event.(protocol.Ended)
	if e.DurationMs != 2345 || e.By != "limit" {
		t.Fatalf("ended %+v", e)
	}
}

func TestInvalidValuesAreBadRequests(t *testing.T) {
	d := testDial()
	d.Destination = "2125550100"
	m := state(t, "awaiting dial")
	if got := kinds(m.Op(d)); !reflect.DeepEqual(got, []string{"error:bad_request", "exit:1"}) {
		t.Fatalf("got %v", got)
	}
	m = state(t, "answered")
	if got := kinds(m.Op(protocol.Play{PCMU: make([]byte, 10)})); got[0] != "error:bad_request" {
		t.Fatalf("got %v", got)
	}
}

// Every key handed to the call gets one outcome before the final event,
// even one the call ended before reporting.
func TestKeysTheCallNeverReportedFailBeforeTheEnd(t *testing.T) {
	m := state(t, "answered")
	m.Op(protocol.Key{ID: "k1", Key: "1"})
	m.Op(protocol.Key{ID: "k2", Key: "2"})
	m.Op(protocol.Key{ID: "k2", Key: "3"})
	m.Op(protocol.Key{ID: "k3", Key: "4"})
	var all []string
	all = append(all, kinds(m.Call(call.KeySent{ID: "k1"}))...)
	all = append(all, kinds(m.Call(call.KeyFailed{ID: "k2", Reason: call.KeyCallEnded}))...)
	all = append(all, kinds(m.Call(call.Ended{By: call.ByRemote, Acknowledged: true}))...)
	want := []string{"key_sent", "key_failed:call_ended", "key_failed:call_ended", "key_failed:call_ended", "ended", "exit:0"}
	if !reflect.DeepEqual(all, want) {
		t.Fatalf("got %v, want %v", all, want)
	}
}

// End of stdin, or a signal, before dial: exit 0, no event.
func TestEndOfInputBeforeDialSendsNothing(t *testing.T) {
	m := New()
	m.Hello()
	if got := kinds(m.EndOfInput()); !reflect.DeepEqual(got, []string{"exit:0"}) {
		t.Fatalf("got %v", got)
	}
}
