package e2e

import (
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/standin"
)

// Keys go out as RFC 4733 events on the payload type the answer named (not
// the offer's 101), one after another, each confirmed by key_sent.
func TestKeysAreSentAsTelephoneEvents(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{EventPT: 96})
	h.send(protocol.Key{ID: "k1", Key: "5"})
	h.send(protocol.Key{ID: "k2", Key: "#"})
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return countName(evs, "key_sent") == 2 }) {
		t.Fatalf("keys not sent: %s", h.summary())
	}
	var ids []string
	for _, ev := range h.snapshot() {
		if k, ok := ev.(protocol.KeySent); ok {
			ids = append(ids, k.ID)
		}
	}
	if ids[0] != "k1" || ids[1] != "k2" {
		t.Fatalf("key_sent order %v", ids)
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return endPackets(r.DTMF) == 6 }) {
		t.Fatalf("carrier saw %d end packets", endPackets(c.Snapshot().DTMF))
	}
	var events []byte
	for _, d := range c.Snapshot().DTMF {
		if d.PayloadType != 96 {
			t.Fatalf("event on payload type %d", d.PayloadType)
		}
		if d.Marker {
			events = append(events, d.Event)
		}
	}
	if len(events) != 2 || events[0] != 5 || events[1] != 11 {
		t.Fatalf("events %v", events)
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}

func TestKeysFailWhenTheAnswerHasNoTelephoneEvent(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{NoTelephoneEvent: true})
	h.send(protocol.Key{ID: "k1", Key: "1"})
	kf := h.mustEvent(setupBound, "key_failed").(protocol.KeyFailed)
	if kf.ID != "k1" || kf.Reason != "not_negotiated" {
		t.Fatalf("key_failed %+v", kf)
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
	if len(c.Snapshot().DTMF) != 0 {
		t.Fatal("an event was sent")
	}
}

// Keys still queued when the call ends each get key_failed call_ended,
// before ended; every key gets exactly one outcome.
func TestQueuedKeysFailWhenTheCallEnds(t *testing.T) {
	t.Parallel()
	_, h := answeredCall(t, standin.Script{})
	ids := []string{"a", "b", "c", "d", "e"}
	for _, id := range ids {
		h.send(protocol.Key{ID: id, Key: "9"})
	}
	h.send(protocol.Hangup{})
	h.send(protocol.Key{ID: "late", Key: "1"})
	ended(t, h.final(setupBound))
	outcome := map[string]string{}
	for _, ev := range h.snapshot() {
		switch k := ev.(type) {
		case protocol.KeySent:
			outcome[k.ID] += "sent"
		case protocol.KeyFailed:
			if k.Reason != "call_ended" {
				t.Fatalf("key_failed %+v", k)
			}
			outcome[k.ID] += "failed"
		}
	}
	for _, id := range append(ids, "late") {
		if outcome[id] != "sent" && outcome[id] != "failed" {
			t.Fatalf("key %s: %q", id, outcome[id])
		}
	}
	if outcome["e"] != "failed" || outcome["late"] != "failed" {
		t.Fatalf("outcomes %v", outcome)
	}
}

// clear drops what is queued: of 100 frames handed at once, almost none
// are played, and silence follows.
func TestClearDropsQueuedFrames(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	for i := 0; i < 100; i++ {
		h.send(protocol.Play{PCMU: marked('Q', i)})
	}
	h.send(protocol.Clear{})
	// The carrier then hears a second of silence.
	if !c.Wait(setupBound, func(r *standin.Record) bool { return trailingSilence(r.Frames) >= 50 }) {
		t.Fatal("no silence after clear")
	}
	played := len(nonSilent(c.Snapshot().Frames))
	if played >= 50 {
		t.Fatalf("%d of 100 frames played after clear", played)
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}

func trailingSilence(frames [][]byte) int {
	n := 0
	for i := len(frames) - 1; i >= 0 && silence(frames[i]); i-- {
		n++
	}
	return n
}

func countName(evs []protocol.Event, name string) int {
	n := 0
	for _, ev := range evs {
		if protocol.EventName(ev) == name {
			n++
		}
	}
	return n
}

func endPackets(ds []standin.DTMF) int {
	n := 0
	for _, d := range ds {
		if d.End {
			n++
		}
	}
	return n
}

// The play queue is the daemon's to keep full; one frame is played per
// tick however many are handed at once.
func TestOneFramePlayedPerTick(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	for i := 0; i < 50; i++ {
		h.send(protocol.Play{PCMU: marked('T', i)})
	}
	start := time.Now()
	if !c.Wait(setupBound, func(r *standin.Record) bool { return len(nonSilent(r.Frames)) >= 50 }) {
		t.Fatal("frames not played")
	}
	if elapsed := time.Since(start); elapsed < 900*time.Millisecond {
		t.Fatalf("50 frames played in %v", elapsed)
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}
