// Package protocol is the wire contract with the Fermix daemon: NDJSON frames
// on stdin (ops) and stdout (events), as protocol/PROTOCOL.md defines them.
//
// It is pure: it decodes and validates lines, encodes frames, and bounds text.
// It knows nothing about SIP or audio beyond the frame size.
package protocol

// Version is the wire protocol_version this helper speaks.
const Version = 1

// MaxLine is the longest line either side may send, not counting its "\n".
const MaxLine = 64 * 1024

// MaxText bounds log messages, error messages and failure details, in bytes.
const MaxText = 512

// MaxCallID bounds trying's call_id, in bytes.
const MaxCallID = 255

// FrameBytes is one 20 ms PCMU frame.
const FrameBytes = 160

// MaxCallMs is the largest max_call_ms a dial may ask for (two hours).
const MaxCallMs = 7_200_000

// Wire values the contract enumerates.
const (
	ReasonUnreachable         = "unreachable"
	ReasonRejected            = "rejected"
	ReasonUnauthorized        = "unauthorized"
	ReasonNoAnswerFromCarrier = "no_answer_from_carrier"
	ReasonSRTPNotAgreed       = "srtp_not_agreed"
	ReasonMediaNotAgreed      = "media_not_agreed"
	ReasonConnectionLost      = "connection_lost"

	ByRemote         = "remote"
	ByLocal          = "local"
	ByLimit          = "limit"
	ByConnectionLost = "connection_lost"

	KeyNotNegotiated = "not_negotiated"
	KeyCallEnded     = "call_ended"

	LevelInfo = "info"
	LevelWarn = "warn"

	CodeBadRequest = "bad_request"
	CodeInternal   = "internal"
)

// Op is a frame the daemon sends.
type Op interface{ opName() string }

// Endpoint is a host and port, as stun names one.
type Endpoint struct {
	Host string
	Port int
}

// Server is the carrier's signalling address. RootsPEM is nil when the
// system trust store verifies the carrier.
type Server struct {
	Host     string
	Port     int
	RootsPEM *string
}

// Dial places the call.
type Dial struct {
	Server       Server
	Stun         *Endpoint
	Destination  string
	CallerNumber string
	Username     string
	Password     string
	MaxCallMs    int64
}

// Play is the audio op: one frame to play to the called party.
type Play struct{ PCMU []byte }

// Clear drops every frame queued to play.
type Clear struct{}

// Key asks for one keypad key.
type Key struct {
	ID  string
	Key string
}

// Hangup ends the call.
type Hangup struct{}

func (Dial) opName() string   { return "dial" }
func (Play) opName() string   { return "audio" }
func (Clear) opName() string  { return "clear" }
func (Key) opName() string    { return "key" }
func (Hangup) opName() string { return "hangup" }

// OpName is the wire name of an op.
func OpName(op Op) string { return op.opName() }

// Event is a frame the helper sends.
type Event interface{ eventName() string }

// Hello is the first line the helper writes.
type Hello struct {
	ProtocolVersion int
	HelperVersion   string
}

// Trying says the call request has been written to the carrier connection.
type Trying struct{ CallID string }

// Ringing says the called party is being alerted.
type Ringing struct{}

// Answered says the call is up and audio flows.
type Answered struct{}

// Heard is the audio event: one 20 ms frame of what the called party sent.
type Heard struct{ PCMU []byte }

// KeySent says a key was sent in full.
type KeySent struct{ ID string }

// KeyFailed says a key was not sent.
type KeyFailed struct {
	ID     string
	Reason string
}

// NoMedia says no audio packet has arrived for 5 s on an answered call.
type NoMedia struct{}

// Failed says the request made no call. Status is nil when the carrier gave
// no final status.
type Failed struct {
	Sent   bool
	Status *int
	Reason string
	Detail string
}

// Ended says the call is over.
type Ended struct {
	By           string
	Acknowledged bool
	DurationMs   int64
}

// Log is a diagnostic for the daemon's log.
type Log struct {
	Level   string
	Message string
}

// Error is fatal: the helper ends its call and exits 1.
type Error struct {
	Code    string
	Message string
}

func (Hello) eventName() string     { return "hello" }
func (Trying) eventName() string    { return "trying" }
func (Ringing) eventName() string   { return "ringing" }
func (Answered) eventName() string  { return "answered" }
func (Heard) eventName() string     { return "audio" }
func (KeySent) eventName() string   { return "key_sent" }
func (KeyFailed) eventName() string { return "key_failed" }
func (NoMedia) eventName() string   { return "no_media" }
func (Failed) eventName() string    { return "failed" }
func (Ended) eventName() string     { return "ended" }
func (Log) eventName() string       { return "log" }
func (Error) eventName() string     { return "error" }

// EventName is the wire name of an event.
func EventName(ev Event) string { return ev.eventName() }

// IsFinal reports whether ev is failed or ended, after which nothing follows.
func IsFinal(ev Event) bool {
	switch ev.(type) {
	case Failed, Ended:
		return true
	}
	return false
}
