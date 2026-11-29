package standin

import (
	"sync"
	"time"
)

// Invite is what the stand-in saw of one INVITE.
type Invite struct {
	RequestURI  string
	FromUser    string
	ToUser      string
	ContactUser string
	CallID      string
	HasAuth     bool
	Offer       string
	Raw         string
}

// DTMF is one telephone-event packet the stand-in received.
type DTMF struct {
	PayloadType uint8
	Event       byte
	End         bool
	Duration    uint16
	Timestamp   uint32
	Marker      bool
}

// Record is everything the stand-in observed. Read it only inside Wait's
// condition or through Snapshot.
type Record struct {
	Connections  int
	ConnClosed   int // connections the helper closed
	Invites      []Invite
	AuthOK       bool
	AuthRefused  int
	AcksFinal    int // ACKs for non-2xx answers
	Acks2xx      int // ACKs for the 2xx
	Cancels      int
	Byes         int // BYEs from the helper
	ByeAnswer    int // the status the helper gave the stand-in's BYE
	Refreshed    int // the status the helper gave a re-INVITE
	RefreshBody  string
	Answered     bool
	Frames       [][]byte // PCMU payloads received, in order
	DTMF         []DTMF
	Packets      int // RTP packets that passed SRTP authentication
	BadPackets   int // packets that failed it
	SentFrames   [][]byte
	MediaSources []string // where the helper's RTP came from
	Messages     []string // every message the helper sent, raw
	Events       []string // what the stand-in did and saw, in order
	LastAt       time.Time
}

type recorder struct {
	mu      sync.Mutex
	rec     Record
	changed chan struct{}
}

func newRecorder() *recorder { return &recorder{changed: make(chan struct{})} }

func (r *recorder) update(f func(*Record)) {
	r.mu.Lock()
	f(&r.rec)
	r.rec.LastAt = time.Now()
	close(r.changed)
	r.changed = make(chan struct{})
	r.mu.Unlock()
}

func (r *recorder) event(s string) {
	r.update(func(rec *Record) { rec.Events = append(rec.Events, s) })
}

// wait blocks until cond holds on the record or timeout passes.
func (r *recorder) wait(timeout time.Duration, cond func(*Record) bool) bool {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		r.mu.Lock()
		ok := cond(&r.rec)
		ch := r.changed
		r.mu.Unlock()
		if ok {
			return true
		}
		select {
		case <-ch:
		case <-deadline.C:
			r.mu.Lock()
			defer r.mu.Unlock()
			return cond(&r.rec)
		}
	}
}

func (r *recorder) snapshot() Record {
	r.mu.Lock()
	defer r.mu.Unlock()
	rec := r.rec
	rec.Invites = append([]Invite(nil), r.rec.Invites...)
	rec.Frames = append([][]byte(nil), r.rec.Frames...)
	rec.DTMF = append([]DTMF(nil), r.rec.DTMF...)
	rec.SentFrames = append([][]byte(nil), r.rec.SentFrames...)
	rec.MediaSources = append([]string(nil), r.rec.MediaSources...)
	rec.Messages = append([]string(nil), r.rec.Messages...)
	rec.Events = append([]string(nil), r.rec.Events...)
	return rec
}
