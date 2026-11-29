// Package session turns the daemon's ops and the call's events into the
// events the daemon reads and the actions the call takes. Machine is pure:
// it holds the session's state and returns outputs; Run executes them.
package session

import (
	"time"

	"github.com/tezra-io/fermix-sip/internal/call"
	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/version"
)

// Budgets the contract sets, and the margins this helper keeps inside them.
const (
	// HangupBudget is how long a hang-up waits for the carrier's answer.
	HangupBudget = 5 * time.Second
	// ErrorBudget is how long a fatal error's hang-up may wait, so the
	// helper exits within 2 s of its error.
	ErrorBudget = 1500 * time.Millisecond
	// ErrorExit is when, after an error, the helper exits whatever the call
	// has done.
	ErrorExit = 1800 * time.Millisecond
)

// Output is one thing the driver does.
type Output interface{ isOutput() }

// Emit writes one event to the daemon.
type Emit struct{ Event protocol.Event }

// Start places the call.
type Start struct{ Params call.Params }

// HangupCall ends the call.
type HangupCall struct {
	By     call.By
	Budget time.Duration
}

// PlayFrame queues a frame to play.
type PlayFrame struct{ Frame call.Frame }

// ClearQueue drops the frames queued to play.
type ClearQueue struct{}

// SendKey queues a key.
type SendKey struct {
	ID  string
	Key byte
}

// ArmLimit starts the max_call_ms timer.
type ArmLimit struct{ After time.Duration }

// ArmExit starts the timer that exits after a fatal error.
type ArmExit struct{ After time.Duration }

// Exit ends the process with Code once every event before it is written.
type Exit struct{ Code int }

func (Emit) isOutput()       {}
func (Start) isOutput()      {}
func (HangupCall) isOutput() {}
func (PlayFrame) isOutput()  {}
func (ClearQueue) isOutput() {}
func (SendKey) isOutput()    {}
func (ArmLimit) isOutput()   {}
func (ArmExit) isOutput()    {}
func (Exit) isOutput()       {}

// Machine is one helper session: one dial, one call.
type Machine struct {
	dialed   bool // a dial was accepted
	answered bool // answered was sent
	ending   bool // the call was asked to hang up
	ringing  bool // ringing was sent
	callDone bool // the call sent its Failed or Ended
	fatal    bool // error was sent
	silent   bool // stdout is gone
	exited   bool

	maxCall  time.Duration
	redactor *protocol.Redactor
	// keys holds the ids of keys handed to the call with no key_sent or
	// key_failed yet, oldest first. Each gets one before the final event.
	keys []string
}

// New is a session before hello.
func New() *Machine { return &Machine{} }

// Hello is the session's first output.
func (m *Machine) Hello() []Output {
	return m.emit(protocol.Hello{ProtocolVersion: protocol.Version, HelperVersion: version.Helper})
}

// emit sends ev unless an error was sent or stdout is gone. Text the daemon
// keeps is bounded and has the call's secrets removed.
func (m *Machine) emit(ev protocol.Event) []Output {
	if m.fatal || m.silent || m.exited {
		return nil
	}
	switch e := ev.(type) {
	case protocol.Failed:
		e.Detail = protocol.Text(m.redactor.Redact(e.Detail))
		ev = e
	case protocol.Log:
		e.Message = protocol.Text(m.redactor.Redact(e.Message))
		ev = e
	case protocol.Error:
		e.Message = protocol.Text(m.redactor.Redact(e.Message))
		ev = e
	}
	return []Output{Emit{Event: ev}}
}

func (m *Machine) exit(code int) []Output {
	if m.exited {
		return nil
	}
	m.exited = true
	return []Output{Exit{Code: code}}
}

// fail sends error and ends the session: the call is hung up within the
// error's budget and the process exits 1.
func (m *Machine) fail(code, message string) []Output {
	if m.fatal || m.exited {
		return nil
	}
	out := m.emit(protocol.Error{Code: code, Message: message})
	m.fatal = true
	if !m.dialed || m.callDone {
		return append(out, m.exit(1)...)
	}
	m.ending = true
	return append(out, HangupCall{By: call.ByLocal, Budget: ErrorBudget}, ArmExit{After: ErrorExit})
}

func (m *Machine) hangup(by call.By) []Output {
	if m.ending || m.callDone {
		return nil
	}
	m.ending = true
	return []Output{HangupCall{By: by, Budget: HangupBudget}}
}

// Op handles one decoded op.
func (m *Machine) Op(op protocol.Op) []Output {
	if m.exited || m.fatal {
		return nil
	}
	if err := protocol.Validate(op); err != nil {
		return m.fail(protocol.CodeBadRequest, err.Error())
	}
	if d, ok := op.(protocol.Dial); ok {
		return m.dial(d)
	}
	if !m.dialed {
		return m.fail(protocol.CodeBadRequest, protocol.OpName(op)+" before dial")
	}
	switch op := op.(type) {
	case protocol.Play:
		if !m.answered {
			return m.fail(protocol.CodeBadRequest, "audio before answered")
		}
		if m.ending || m.callDone {
			return nil
		}
		var f call.Frame
		copy(f[:], op.PCMU)
		return []Output{PlayFrame{Frame: f}}
	case protocol.Key:
		if !m.answered {
			return m.fail(protocol.CodeBadRequest, "key before answered")
		}
		if m.ending || m.callDone {
			return m.emit(protocol.KeyFailed{ID: op.ID, Reason: protocol.KeyCallEnded})
		}
		m.keys = append(m.keys, op.ID)
		return []Output{SendKey{ID: op.ID, Key: op.Key[0]}}
	case protocol.Clear:
		if m.ending || m.callDone {
			return nil
		}
		return []Output{ClearQueue{}}
	case protocol.Hangup:
		return m.hangup(call.ByLocal)
	}
	return m.fail(protocol.CodeInternal, "an op the session does not know")
}

func (m *Machine) dial(d protocol.Dial) []Output {
	if m.dialed {
		return m.fail(protocol.CodeBadRequest, "a second dial")
	}
	m.dialed = true
	m.maxCall = time.Duration(d.MaxCallMs) * time.Millisecond
	m.redactor = protocol.NewRedactor(d)
	p := call.Params{
		Server:      call.HostPort{Host: d.Server.Host, Port: d.Server.Port},
		Destination: d.Destination,
		Caller:      d.CallerNumber,
		Username:    d.Username,
		Password:    d.Password,
	}
	if d.Server.RootsPEM != nil {
		p.RootsPEM = []byte(*d.Server.RootsPEM)
	}
	if d.Stun != nil {
		p.Stun = &call.HostPort{Host: d.Stun.Host, Port: d.Stun.Port}
	}
	return []Output{Start{Params: p}}
}

// BadFrame handles a line the codec refused.
func (m *Machine) BadFrame(err error) []Output {
	return m.fail(protocol.CodeBadRequest, err.Error())
}

// InternalFault handles a fault in the helper itself.
func (m *Machine) InternalFault(message string) []Output {
	return m.fail(protocol.CodeInternal, message)
}

// EndOfInput handles end of stdin, or a signal to stop: a hangup. Before
// dial no call was asked for: the helper exits 0 with no event.
func (m *Machine) EndOfInput() []Output {
	if m.exited || m.fatal {
		return nil
	}
	if !m.dialed {
		return m.exit(0)
	}
	return m.hangup(call.ByLocal)
}

// StdoutGone handles stdout failing: the daemon is gone. The call ends as
// at end of stdin, and the process exits 1, having reported nothing.
func (m *Machine) StdoutGone() []Output {
	if m.silent {
		return nil
	}
	m.silent = true
	if !m.dialed || m.callDone {
		return m.exit(1)
	}
	return m.hangup(call.ByLocal)
}

// LimitReached handles max_call_ms passing since trying.
func (m *Machine) LimitReached() []Output {
	if m.fatal || m.exited {
		return nil
	}
	return m.hangup(call.ByLimit)
}

// ExitDeadline handles the error's exit timer.
func (m *Machine) ExitDeadline() []Output { return m.exit(1) }

// Call handles one event from the call.
func (m *Machine) Call(ev call.Event) []Output {
	if m.callDone || m.exited {
		return nil
	}
	switch ev := ev.(type) {
	case call.Trying:
		out := m.emit(protocol.Trying{CallID: ev.CallID})
		return append(out, ArmLimit{After: m.maxCall})
	case call.Ringing:
		if m.ringing {
			return nil
		}
		m.ringing = true
		return m.emit(protocol.Ringing{})
	case call.Answered:
		m.answered = true
		return m.emit(protocol.Answered{})
	case call.Heard:
		return m.emit(protocol.Heard{PCMU: append([]byte(nil), ev.Frame[:]...)})
	case call.KeySent:
		m.settleKey(ev.ID)
		return m.emit(protocol.KeySent{ID: ev.ID})
	case call.KeyFailed:
		m.settleKey(ev.ID)
		return m.emit(protocol.KeyFailed{ID: ev.ID, Reason: ev.Reason})
	case call.NoMedia:
		return m.emit(protocol.NoMedia{})
	case call.Log:
		return m.emit(protocol.Log{Level: ev.Level, Message: ev.Message})
	case call.Internal:
		return m.fail(protocol.CodeInternal, ev.Message)
	case call.Failed:
		m.callDone = true
		return m.final(failedEvent(ev))
	case call.Ended:
		m.callDone = true
		return m.final(protocol.Ended{By: string(ev.By), Acknowledged: ev.Acknowledged, DurationMs: ev.Duration.Milliseconds()})
	}
	return nil
}

// settleKey forgets the oldest outstanding key with id.
func (m *Machine) settleKey(id string) {
	for i, k := range m.keys {
		if k == id {
			m.keys = append(m.keys[:i], m.keys[i+1:]...)
			return
		}
	}
}

// final sends the call's last event, after a key_failed call_ended for
// every key the call ended before reporting (one that reached media
// already stopped, say), and exits.
func (m *Machine) final(ev protocol.Event) []Output {
	if m.fatal || m.silent {
		return m.exit(1)
	}
	var out []Output
	for _, id := range m.keys {
		out = append(out, m.emit(protocol.KeyFailed{ID: id, Reason: protocol.KeyCallEnded})...)
	}
	m.keys = nil
	out = append(out, m.emit(ev)...)
	return append(out, m.exit(0)...)
}

func failedEvent(f call.Failed) protocol.Failed {
	out := protocol.Failed{Sent: f.Sent, Reason: f.Reason, Detail: f.Detail}
	if f.Status != 0 {
		status := f.Status
		out.Status = &status
	}
	return out
}
