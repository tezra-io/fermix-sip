package e2e

import (
	"syscall"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/standin"
)

func ended(t *testing.T, ev protocol.Event) protocol.Ended {
	t.Helper()
	e, ok := ev.(protocol.Ended)
	if !ok {
		t.Fatalf("not ended: %+v", ev)
	}
	return e
}

// answeredCall dials the stand-in and waits for answered.
func answeredCall(t *testing.T, s standin.Script) (*standin.Carrier, *helper) {
	t.Helper()
	s.Answer = true
	c := startCarrier(t, s)
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "answered")
	return c, h
}

// Hangup while ringing withdraws the call with CANCEL.
func TestHangupBeforeAnswerCancels(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	h.send(protocol.Hangup{})
	h.send(protocol.Hangup{}) // idempotent
	e := ended(t, h.final(setupBound))
	if e.By != "local" || !e.Acknowledged || e.DurationMs != 0 {
		t.Fatalf("ended %+v", e)
	}
	rec := c.Snapshot()
	if rec.Cancels != 1 || rec.Byes != 0 || h.count("answered") != 0 {
		t.Fatalf("cancels %d byes %d", rec.Cancels, rec.Byes)
	}
}

// Hangup after a 100 and nothing else: a CANCEL is still sent, as a
// provisional answer allows.
func TestHangupWhileTryingCancels(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "trying")
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.AuthOK }) {
		t.Fatal("no authenticated INVITE")
	}
	h.send(protocol.Hangup{})
	e := ended(t, h.final(setupBound))
	if e.By != "local" || !e.Acknowledged {
		t.Fatalf("ended %+v", e)
	}
	if c.Snapshot().Cancels != 1 {
		t.Fatal("no CANCEL")
	}
}

// A carrier that sends no provisional answer cannot be sent a CANCEL; the
// helper gives up within the 5 s and exits, never waiting the 32 s.
func TestHangupWithNoProvisionalEndsWithinFiveSeconds(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{NoTrying: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "trying")
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.AuthOK }) {
		t.Fatal("no authenticated INVITE")
	}
	start := time.Now()
	h.send(protocol.Hangup{})
	e := ended(t, h.final(5*time.Second+slack))
	if elapsed := time.Since(start); elapsed > 5*time.Second+slack {
		t.Fatalf("ended after %v", elapsed)
	}
	if e.By != "local" || e.Acknowledged || e.DurationMs != 0 {
		t.Fatalf("ended %+v", e)
	}
	if c.Snapshot().Cancels != 0 {
		t.Fatal("a CANCEL before any provisional answer")
	}
}

// An answer that crossed the CANCEL is acknowledged and ended with BYE.
func TestAnswerCrossingTheCancelIsEnded(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true, Answer: true, AnswerOnCancel: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	h.send(protocol.Hangup{})
	e := ended(t, h.final(setupBound))
	if e.By != "local" || !e.Acknowledged || e.DurationMs != 0 {
		t.Fatalf("ended %+v", e)
	}
	rec := c.Snapshot()
	if rec.Cancels != 1 || rec.Acks2xx != 1 || rec.Byes != 1 {
		t.Fatalf("cancels %d acks %d byes %d", rec.Cancels, rec.Acks2xx, rec.Byes)
	}
	if h.count("answered") != 0 || h.count("audio") != 0 {
		t.Fatal("answered after the hangup")
	}
}

func TestRemoteHangup(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(heardFrames(evs)) >= 10 }) {
		t.Fatal("no audio")
	}
	c.HangUp()
	e := ended(t, h.final(setupBound))
	if e.By != "remote" || !e.Acknowledged || e.DurationMs < 100 {
		t.Fatalf("ended %+v", e)
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.ByeAnswer == 200 }) {
		t.Fatal("the carrier's BYE was not answered 200")
	}
}

func TestConnectionLostWhileAnswered(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(heardFrames(evs)) >= 5 }) {
		t.Fatal("no audio")
	}
	c.Drop()
	e := ended(t, h.final(setupBound))
	if e.By != "connection_lost" || e.Acknowledged || e.DurationMs <= 0 {
		t.Fatalf("ended %+v", e)
	}
}

// A carrier that never answers the BYE: ended unacknowledged within 5 s.
func TestIgnoredByeIsUnacknowledgedWithinFiveSeconds(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{IgnoreBye: true})
	start := time.Now()
	h.send(protocol.Hangup{})
	e := ended(t, h.final(5*time.Second+slack))
	elapsed := time.Since(start)
	if e.By != "local" || e.Acknowledged {
		t.Fatalf("ended %+v", e)
	}
	if elapsed < 5*time.Second-500*time.Millisecond || elapsed > 5*time.Second+slack {
		t.Fatalf("ended after %v", elapsed)
	}
	if c.Snapshot().Byes != 1 {
		t.Fatal("no BYE")
	}
}

func TestNoMediaAfterFiveSecondsAndTheCallStaysUp(t *testing.T) {
	t.Parallel()
	_, h := answeredCall(t, standin.Script{NoMedia: true})
	h.mustEvent(5*time.Second+setupBound, "no_media")
	if elapsed := h.at("no_media").Sub(h.at("answered")); elapsed < 5*time.Second-500*time.Millisecond || elapsed > 5*time.Second+slack {
		t.Fatalf("no_media %v after answered", elapsed)
	}
	// Still up: audio events go on.
	n := h.count("audio")
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(heardFrames(evs)) >= n+10 }) {
		t.Fatal("audio stopped after no_media")
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
	if h.count("no_media") != 1 {
		t.Fatal("no_media more than once")
	}
}

func TestMaxCallMsEndsAnAnsweredCallByLimit(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Answer: true})
	d := dialFor(c)
	d.MaxCallMs = 1500
	h := spawn(t)
	sent := time.Now() // surely before the helper's timer starts
	h.send(d)
	h.mustEvent(setupBound, "trying")
	e := ended(t, h.final(setupBound))
	if e.By != "limit" || !e.Acknowledged {
		t.Fatalf("ended %+v", e)
	}
	if lower := h.at("ended").Sub(sent); lower < 1500*time.Millisecond {
		t.Fatalf("ended %v after the dial was sent", lower)
	}
	if upper := h.at("ended").Sub(h.at("trying")); upper > 1500*time.Millisecond+slack {
		t.Fatalf("ended %v after trying", upper)
	}
	if c.Snapshot().Byes != 1 {
		t.Fatal("no BYE")
	}
}

func TestMaxCallMsWithdrawsARingingCall(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true})
	d := dialFor(c)
	d.MaxCallMs = 1000
	h := spawn(t)
	h.send(d)
	e := ended(t, h.final(setupBound))
	if e.By != "limit" || !e.Acknowledged || e.DurationMs != 0 {
		t.Fatalf("ended %+v", e)
	}
	if c.Snapshot().Cancels != 1 {
		t.Fatal("no CANCEL")
	}
}

// End of stdin is a hangup: a ringing call is withdrawn.
func TestEndOfStdinWhileRingingCancels(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	h.closeStdin()
	e := ended(t, h.final(setupBound))
	if e.By != "local" || !e.Acknowledged {
		t.Fatalf("ended %+v", e)
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Cancels == 1 }) {
		t.Fatal("the carrier saw no CANCEL")
	}
}

// End of stdin is a hangup: an answered call is ended with BYE.
func TestEndOfStdinWhileAnsweredSendsBye(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	h.closeStdin()
	e := ended(t, h.final(setupBound))
	if e.By != "local" || !e.Acknowledged {
		t.Fatalf("ended %+v", e)
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Byes == 1 }) {
		t.Fatal("the carrier saw no BYE")
	}
}

// A signal to stop ends the call as end of stdin does.
func TestTerminateSignalSendsBye(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	if err := h.cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	e := ended(t, h.final(setupBound))
	if e.By != "local" || !e.Acknowledged || c.Snapshot().Byes != 1 {
		t.Fatalf("ended %+v byes %d", e, c.Snapshot().Byes)
	}
}

// A session refresh (re-INVITE) is answered with the helper's own SDP and
// the call goes on.
func TestSessionRefreshIsAnswered(t *testing.T) {
	t.Parallel()
	c, h := answeredCall(t, standin.Script{})
	c.Refresh()
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Refreshed != 0 }) {
		t.Fatal("the re-INVITE was not answered")
	}
	rec := c.Snapshot()
	if rec.Refreshed != 200 || rec.RefreshBody != rec.Invites[0].Offer {
		t.Fatalf("refresh answered %d with:\n%s", rec.Refreshed, rec.RefreshBody)
	}
	h.mustEvent(setupBound, "log")
	n := h.count("audio")
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(heardFrames(evs)) >= n+10 }) {
		t.Fatal("audio stopped after the refresh")
	}
	h.send(protocol.Hangup{})
	ended(t, h.final(setupBound))
}

// The server's name is resolved with an empty environment, and the
// certificate is checked for that name.
func TestServerByNameThroughEnvDashI(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Answer: true})
	h := spawnArgs(t, []string{"/usr/bin/env", "-i", binary})
	d := dialFor(c)
	d.Server.Host = "localhost"
	h.send(d)
	h.mustEvent(setupBound, "answered")
	h.send(protocol.Hangup{})
	if e := ended(t, h.final(setupBound)); !e.Acknowledged {
		t.Fatalf("ended %+v", e)
	}
	if uri := c.Snapshot().Invites[0].RequestURI; uri == "" || !containsHost(uri, "localhost") {
		t.Fatalf("request URI %q", uri)
	}
}

func containsHost(uri, host string) bool {
	for i := 0; i+len(host) <= len(uri); i++ {
		if uri[i:i+len(host)] == host {
			return true
		}
	}
	return false
}
