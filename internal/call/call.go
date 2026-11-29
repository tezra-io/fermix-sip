// Package call is the seam between the session, which speaks the daemon's
// protocol, and the adapter that places the call. It holds types only, so
// neither side names the other's libraries.
package call

import "time"

// FrameBytes is one 20 ms frame of G.711 mu-law at 8,000 Hz.
const FrameBytes = 160

// Period is the call's clock: one frame each way per period.
const Period = 20 * time.Millisecond

// SilenceByte is mu-law silence.
const SilenceByte = 0xFF

// Frame is one 20 ms PCMU frame.
type Frame [FrameBytes]byte

// Silence is a frame of mu-law silence.
var Silence = func() Frame {
	var f Frame
	for i := range f {
		f[i] = SilenceByte
	}
	return f
}()

// HostPort names a host by name or IPv4 literal, and a port.
type HostPort struct {
	Host string
	Port int
}

// Params is everything the adapter needs to place one call.
type Params struct {
	Server HostPort
	// RootsPEM verifies the carrier instead of the system trust store when
	// it is not nil.
	RootsPEM    []byte
	Stun        *HostPort
	Destination string
	Caller      string
	Username    string
	Password    string
}

// By names who ended a call, as ended's by does.
type By string

// The ways a call ends.
const (
	ByRemote         By = "remote"
	ByLocal          By = "local"
	ByLimit          By = "limit"
	ByConnectionLost By = "connection_lost"
)

// Call is a call in progress. Every method returns at once; outcomes arrive
// as events.
type Call interface {
	// Hangup ends the call, waiting at most budget for the carrier to
	// acknowledge. It is idempotent; a later call may shorten the budget.
	Hangup(by By, budget time.Duration)
	// Play queues one frame to play to the called party.
	Play(frame Frame)
	// Clear drops every frame queued and not yet played.
	Clear()
	// Key queues one keypad key.
	Key(id string, key byte)
}

// Starter places a call and returns it. Events arrive on events in order;
// the last is exactly one Failed or Ended, after which the call sends
// nothing and has stopped every goroutine it started.
type Starter func(p Params, events chan<- Event) Call

// Event is something the call reports.
type Event interface{ isEvent() }

// Trying: the call request has been written to the carrier connection.
type Trying struct{ CallID string }

// Ringing: a 180 or 183 arrived.
type Ringing struct{}

// Answered: a 2xx arrived, was acknowledged, and audio flows from now.
type Answered struct{}

// Heard is one tick's frame from the called party, or silence.
type Heard struct{ Frame Frame }

// KeySent: a key was sent in full.
type KeySent struct{ ID string }

// KeyFailed: a key was not sent.
type KeyFailed struct {
	ID     string
	Reason string // "not_negotiated" or "call_ended"
}

// NoMedia: answered, and no packet for 5 s.
type NoMedia struct{}

// Log is a diagnostic; Level is "info" or "warn".
type Log struct {
	Level   string
	Message string
}

// Internal is a fault inside the adapter (a recovered panic). The call
// still ends with Failed or Ended.
type Internal struct{ Message string }

// Failed: the request made no call. Status 0 means the carrier gave no
// final status.
type Failed struct {
	Sent   bool
	Status int
	Reason string
	Detail string
}

// Ended: the call is over.
type Ended struct {
	By           By
	Acknowledged bool
	Duration     time.Duration
}

func (Trying) isEvent()    {}
func (Ringing) isEvent()   {}
func (Answered) isEvent()  {}
func (Heard) isEvent()     {}
func (KeySent) isEvent()   {}
func (KeyFailed) isEvent() {}
func (NoMedia) isEvent()   {}
func (Log) isEvent()       {}
func (Internal) isEvent()  {}
func (Failed) isEvent()    {}
func (Ended) isEvent()     {}

// Failure reasons, as failed's reason names them.
const (
	ReasonUnreachable         = "unreachable"
	ReasonRejected            = "rejected"
	ReasonUnauthorized        = "unauthorized"
	ReasonNoAnswerFromCarrier = "no_answer_from_carrier"
	ReasonSRTPNotAgreed       = "srtp_not_agreed"
	ReasonMediaNotAgreed      = "media_not_agreed"
	ReasonConnectionLost      = "connection_lost"
)

// Key failure reasons.
const (
	KeyNotNegotiated = "not_negotiated"
	KeyCallEnded     = "call_ended"
)
