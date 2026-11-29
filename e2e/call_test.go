package e2e

import (
	"bytes"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/standin"
)

// playOnePerHeard answers each heard frame after answered with one frame to
// play, as the daemon does, until frames run out.
func playOnePerHeard(h *helper, frames [][]byte) {
	sent := 0
	for sent < len(frames) {
		target := sent + 1
		if !h.waitFor(setupBound, func(evs []protocol.Event) bool {
			n := 0
			for _, ev := range evs {
				if _, ok := ev.(protocol.Heard); ok {
					n++
				}
			}
			return n >= target
		}) {
			h.t.Fatalf("heard stopped after %d frames", sent)
		}
		h.send(protocol.Play{PCMU: frames[sent]})
		sent++
	}
}

func heardFrames(evs []protocol.Event) [][]byte {
	var out [][]byte
	for _, ev := range evs {
		if a, ok := ev.(protocol.Heard); ok {
			out = append(out, a.PCMU)
		}
	}
	return out
}

func nonSilent(frames [][]byte) [][]byte {
	var out [][]byte
	for _, f := range frames {
		if !silence(f) {
			out = append(out, f)
		}
	}
	return out
}

func loggedDrop(evs []protocol.Event) bool {
	for _, ev := range evs {
		if l, ok := ev.(protocol.Log); ok && strings.Contains(l.Message, "dropped") {
			return true
		}
	}
	return false
}

// isSubsequence reports whether got is want with some frames left out, in
// order.
func isSubsequence(got, want [][]byte) bool {
	i := 0
	for _, g := range got {
		for i < len(want) && !bytes.Equal(want[i], g) {
			i++
		}
		if i == len(want) {
			return false
		}
		i++
	}
	return true
}

func eventIndex(evs []protocol.Event, name string) int {
	for i, ev := range evs {
		if protocol.EventName(ev) == name {
			return i
		}
	}
	return -1
}

// A whole call: rings, answers, carries audio both ways in order, hangs up
// with BYE, and the first INVITE named the connection.
func TestACompletedCallCarriesAudioBothWays(t *testing.T) {
	t.Parallel()
	const n = 50
	var fromCarrier, toCarrier [][]byte
	for i := 0; i < n; i++ {
		fromCarrier = append(fromCarrier, marked('C', i))
		toCarrier = append(toCarrier, marked('H', i))
	}
	c := startCarrier(t, standin.Script{Ring: true, Answer: true, AnswerAfter: 200 * time.Millisecond, Frames: fromCarrier, RecordRoute: true})
	h := spawn(t)
	h.send(dialFor(c))
	trying := h.mustEvent(setupBound, "trying").(protocol.Trying)
	if !regexp.MustCompile(`^[!-~]{1,255}$`).MatchString(trying.CallID) {
		t.Fatalf("call_id %q is not 1 to 255 bytes of printable ASCII with no space", trying.CallID)
	}
	h.mustEvent(setupBound, "ringing")
	h.mustEvent(setupBound, "answered")
	playOnePerHeard(h, toCarrier)

	// The carrier received what was played, in order, and nothing else.
	if !c.Wait(setupBound, func(r *standin.Record) bool { return len(nonSilent(r.Frames)) >= n }) {
		t.Fatalf("the carrier received %d played frames", len(nonSilent(c.Snapshot().Frames)))
	}
	got := nonSilent(c.Snapshot().Frames)
	for i := range toCarrier {
		if !bytes.Equal(got[i], toCarrier[i]) {
			t.Fatalf("played frame %d arrived as %x", i, got[i][:3])
		}
	}
	// What the carrier sent was heard, in order.
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(nonSilent(heardFrames(evs))) >= n || loggedDrop(evs) }) {
		t.Fatalf("heard %d of the carrier's frames", len(nonSilent(heardFrames(h.snapshot()))))
	}
	heard := nonSilent(heardFrames(h.snapshot()))
	if loggedDrop(h.snapshot()) {
		if !isSubsequence(heard, fromCarrier) {
			t.Fatal("heard frames out of order")
		}
	} else {
		for i := range fromCarrier {
			if !bytes.Equal(heard[i], fromCarrier[i]) {
				t.Fatalf("carrier frame %d heard as %x", i, heard[i][:3])
			}
		}
	}

	h.send(protocol.Hangup{})
	ended := h.final(setupBound).(protocol.Ended)
	if ended.By != "local" || !ended.Acknowledged || ended.DurationMs <= 0 {
		t.Fatalf("ended %+v", ended)
	}
	rec := c.Snapshot()
	if rec.Byes != 1 || rec.Acks2xx != 1 || rec.AcksFinal != 1 || rec.BadPackets != 0 || rec.Cancels != 0 {
		t.Fatalf("carrier saw byes %d acks %d/%d bad %d cancels %d", rec.Byes, rec.Acks2xx, rec.AcksFinal, rec.BadPackets, rec.Cancels)
	}
	// The first INVITE named the connection and carried no credentials;
	// the second answered the challenge.
	if len(rec.Invites) != 2 || rec.Invites[0].HasAuth || !rec.Invites[1].HasAuth || !rec.AuthOK {
		t.Fatalf("invites %+v", rec.Invites)
	}
	first := rec.Invites[0]
	if first.ContactUser != username || first.FromUser != caller || first.ToUser != destination || first.CallID != trying.CallID {
		t.Fatalf("first INVITE %+v (call id %q)", first, trying.CallID)
	}
	for _, want := range []string{"m=audio ", " RTP/SAVP 0 101", "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:", "a=ptime:20", "a=rtpmap:101 telephone-event/8000"} {
		if !strings.Contains(first.Offer, want) {
			t.Fatalf("offer lacks %q:\n%s", want, first.Offer)
		}
	}
	// Events in order: answered before any audio, one audio per 20 ms.
	evs := h.snapshot()
	if eventIndex(evs, "answered") > eventIndex(evs, "audio") || eventIndex(evs, "trying") > eventIndex(evs, "ringing") {
		t.Fatalf("out of order: %s", h.summary())
	}
	audio := len(heardFrames(evs))
	expected := ended.DurationMs / 20
	if audio < int(expected)-10 || audio > int(expected)+10 {
		t.Fatalf("%d audio events in %d ms", audio, ended.DurationMs)
	}
}

// One packet that fails SRTP authentication is dropped; the call's audio
// goes on (diago #160 would have ended it).
func TestPacketsFailingAuthenticationDoNotEndTheAudio(t *testing.T) {
	t.Parallel()
	const n = 30
	var frames [][]byte
	for i := 0; i < n; i++ {
		frames = append(frames, marked('X', i))
	}
	_, h := answeredCall(t, standin.Script{Frames: frames, CorruptEvery: 5})
	var want [][]byte
	for i, f := range frames {
		if (i+1)%5 != 0 {
			want = append(want, f)
		}
	}
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(nonSilent(heardFrames(evs))) >= len(want) }) {
		t.Fatalf("heard %d of %d authenticated frames", len(nonSilent(heardFrames(h.snapshot()))), len(want))
	}
	heard := nonSilent(heardFrames(h.snapshot()))
	if !loggedDrop(h.snapshot()) {
		for i := range want {
			if !bytes.Equal(heard[i], want[i]) {
				t.Fatalf("frame %d heard as %x", i, heard[i][:3])
			}
		}
	}
	if len(heard) != len(want) {
		t.Fatalf("heard %d frames, want %d", len(heard), len(want))
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}

// A key lifetime in the answer's crypto line is accepted.
func TestAnswerWithAKeyLifetimeCarriesAudio(t *testing.T) {
	t.Parallel()
	_, h := answeredCall(t, standin.Script{KeyLifetime: true, Frames: [][]byte{marked('L', 1)}})
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(nonSilent(heardFrames(evs))) >= 1 }) {
		t.Fatal("no audio")
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}

// A 183 is ringing too.
func TestSessionProgressIsRinging(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Progress: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}
