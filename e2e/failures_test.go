package e2e

import (
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/standin"
)

func failed(t *testing.T, ev protocol.Event) protocol.Failed {
	t.Helper()
	f, ok := ev.(protocol.Failed)
	if !ok {
		t.Fatalf("not failed: %+v", ev)
	}
	return f
}

// A final status and its words reach the daemon as the carrier wrote them.
func TestRefusalIsRejectedInTheCarriersWords(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Refuse: 403, RefuseReason: "Caller Origination Number is Invalid D35"})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "trying")
	f := failed(t, h.final(setupBound))
	if !f.Sent || f.Status == nil || *f.Status != 403 || f.Reason != "rejected" || f.Detail != "Caller Origination Number is Invalid D35" {
		t.Fatalf("failed %+v", f)
	}
	if h.count("answered") != 0 || h.count("audio") != 0 {
		t.Fatal("a refused call was answered")
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.AcksFinal == 2 }) {
		t.Fatalf("the 407 and the 403 were not both acknowledged: %d", c.Snapshot().AcksFinal)
	}
}

func TestRefusalDetailCarriesReasonAndWarning(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Refuse: 486, RefuseReason: "Busy Here", RefuseHeaders: [][2]string{
		{"Reason", `Q.850;cause=17;text="User busy"`},
		{"Warning", `399 sip.example.net "The line is engaged"`},
	}})
	h := spawn(t)
	h.send(dialFor(c))
	f := failed(t, h.final(setupBound))
	want := `Busy Here; Reason: Q.850;cause=17;text="User busy"; Warning: 399 sip.example.net "The line is engaged"`
	if f.Detail != want || *f.Status != 486 {
		t.Fatalf("detail %q", f.Detail)
	}
}

// The carrier refused the username and password: it challenged the
// answered challenge again, and the helper answered once only.
func TestWrongPasswordIsUnauthorized(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Password: "invented-other-password", Answer: true})
	h := spawn(t)
	h.send(dialFor(c))
	f := failed(t, h.final(setupBound))
	if !f.Sent || f.Status == nil || *f.Status != 407 || f.Reason != "unauthorized" {
		t.Fatalf("failed %+v", f)
	}
	rec := c.Snapshot()
	if len(rec.Invites) != 2 || rec.AuthRefused != 1 {
		t.Fatalf("invites %d, refused %d: the helper answered more than once", len(rec.Invites), rec.AuthRefused)
	}
}

func TestChallengedAgainIsUnauthorized(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{ChallengeAgain: true, Answer: true})
	h := spawn(t)
	h.send(dialFor(c))
	if f := failed(t, h.final(setupBound)); f.Reason != "unauthorized" {
		t.Fatalf("failed %+v", f)
	}
	if n := len(c.Snapshot().Invites); n != 2 {
		t.Fatalf("%d INVITEs", n)
	}
}

// A carrier that never answers the request: no_answer_from_carrier after
// the transaction's 32 s.
func TestSilentCarrierIsNoAnswerAfter32Seconds(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Silent: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "trying")
	start := time.Now()
	f := failed(t, h.final(32*time.Second+setupBound))
	elapsed := time.Since(start)
	if !f.Sent || f.Status != nil || f.Reason != "no_answer_from_carrier" {
		t.Fatalf("failed %+v", f)
	}
	if elapsed < 32*time.Second-slack || elapsed > 32*time.Second+slack {
		t.Fatalf("no_answer_from_carrier after %v", elapsed)
	}
}

// An answer that does not agree to encrypted audio: the call that came up
// is acknowledged and ended, and reported srtp_not_agreed.
func TestPlainRTPAnswerIsSRTPNotAgreed(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Answer: true, PlainRTP: true})
	h := spawn(t)
	h.send(dialFor(c))
	f := failed(t, h.final(setupBound+5*time.Second))
	if !f.Sent || f.Reason != "srtp_not_agreed" || !strings.Contains(f.Detail, "RTP/AVP") {
		t.Fatalf("failed %+v", f)
	}
	if h.count("answered") != 0 {
		t.Fatal("answered on an unencrypted answer")
	}
	if !c.Wait(setupBound, func(r *standin.Record) bool { return r.Acks2xx == 1 && r.Byes == 1 }) {
		rec := c.Snapshot()
		t.Fatalf("acks %d byes %d", rec.Acks2xx, rec.Byes)
	}
	if c.Snapshot().Packets != 0 {
		t.Fatal("the helper sent audio on an unencrypted call")
	}
}

// The connection drops after the request left and before a final answer.
func TestDropBeforeAnswerIsConnectionLost(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Ring: true})
	h := spawn(t)
	h.send(dialFor(c))
	h.mustEvent(setupBound, "ringing")
	c.Drop()
	f := failed(t, h.final(setupBound))
	if !f.Sent || f.Status != nil || f.Reason != "connection_lost" {
		t.Fatalf("failed %+v", f)
	}
}

// Nothing listens: unreachable, and the request never left.
func TestNobodyListeningIsUnreachable(t *testing.T) {
	t.Parallel()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ln.Close()
	c := startCarrier(t, standin.Script{})
	d := dialFor(c)
	d.Server.Port = port
	h := spawn(t)
	h.send(d)
	f := failed(t, h.final(setupBound))
	if f.Sent || f.Status != nil || f.Reason != "unreachable" {
		t.Fatalf("failed %+v", f)
	}
	if h.count("trying") != 0 {
		t.Fatal("trying for a request that never left")
	}
}

// Roots that did not issue the carrier's certificate: the certificate is
// refused and nothing is sent.
func TestWrongRootsRefuseTheCertificate(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Answer: true})
	other := startCarrier(t, standin.Script{})
	d := dialFor(c)
	wrong := other.RootsPEM()
	d.Server.RootsPEM = &wrong
	h := spawn(t)
	h.send(d)
	f := failed(t, h.final(setupBound))
	if f.Sent || f.Reason != "unreachable" || !strings.Contains(f.Detail, "certificate") {
		t.Fatalf("failed %+v", f)
	}
	if len(c.Snapshot().Invites) != 0 {
		t.Fatal("an INVITE reached a carrier whose certificate was refused")
	}
}

// Without roots_pem the system trust store decides, and it does not trust
// the stand-in's throwaway CA. This also runs the system verifier with an
// empty environment.
func TestSystemTrustStoreRefusesTheStandIn(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Answer: true})
	d := dialFor(c)
	d.Server.RootsPEM = nil
	h := spawn(t)
	h.send(d)
	f := failed(t, h.final(setupBound))
	if f.Sent || f.Reason != "unreachable" || !strings.Contains(f.Detail, "certificate") {
		t.Fatalf("failed %+v", f)
	}
}

// An address-discovery server that does not answer within 3 s: unreachable,
// and nothing is dialed.
func TestSilentStunIsUnreachableAfterThreeSeconds(t *testing.T) {
	t.Parallel()
	stunServer, err := standin.StartStun(netip.MustParseAddrPort("203.0.113.9:40000"), true)
	if err != nil {
		t.Fatal(err)
	}
	defer stunServer.Close()
	c := startCarrier(t, standin.Script{Answer: true})
	d := dialFor(c)
	d.Stun = &protocol.Endpoint{Host: "127.0.0.1", Port: stunServer.Port()}
	h := spawn(t)
	start := time.Now()
	h.send(d)
	f := failed(t, h.final(setupBound))
	elapsed := time.Since(start)
	if f.Sent || f.Reason != "unreachable" || !strings.Contains(f.Detail, "address-discovery") {
		t.Fatalf("failed %+v", f)
	}
	if elapsed < 3*time.Second-500*time.Millisecond || elapsed > 3*time.Second+slack {
		t.Fatalf("gave up after %v", elapsed)
	}
	if len(c.Snapshot().Invites) != 0 || stunServer.Requests() < 1 {
		t.Fatal("dialed after the address lookup failed")
	}
}

// With stun, the public address it names is the one in the offer, and the
// carrier, latching onto where the audio comes from, carries it both ways.
func TestStunAddressIsAdvertised(t *testing.T) {
	t.Parallel()
	stunServer, err := standin.StartStun(netip.MustParseAddrPort("203.0.113.9:40000"), false)
	if err != nil {
		t.Fatal(err)
	}
	defer stunServer.Close()
	frames := [][]byte{marked('S', 1), marked('S', 2), marked('S', 3)}
	c := startCarrier(t, standin.Script{Answer: true, LatchMedia: true, Frames: frames})
	d := dialFor(c)
	d.Stun = &protocol.Endpoint{Host: "127.0.0.1", Port: stunServer.Port()}
	h := spawn(t)
	h.send(d)
	h.mustEvent(setupBound, "answered")
	if !h.waitFor(setupBound, func(evs []protocol.Event) bool { return len(nonSilent(heardFrames(evs))) >= 3 }) {
		t.Fatal("no audio through the latched path")
	}
	offer := c.Snapshot().Invites[0].Offer
	if !strings.Contains(offer, "c=IN IP4 203.0.113.9") || !strings.Contains(offer, " IN IP4 203.0.113.9\r\ns=") || strings.Contains(offer, "127.0.0.1") {
		t.Fatalf("offer does not name the public address alone:\n%s", offer)
	}
	h.send(protocol.Hangup{})
	h.final(setupBound)
}

// The stand-in refuses a first INVITE that does not name the connection,
// as a carrier that cannot route it would; the helper's always does, so a
// wrong username in dial is what makes it differ.
func TestFirstInviteMustNameTheConnection(t *testing.T) {
	t.Parallel()
	c := startCarrier(t, standin.Script{Username: "another-connection", Answer: true})
	h := spawn(t)
	h.send(dialFor(c))
	f := failed(t, h.final(setupBound))
	if f.Reason != "rejected" || f.Status == nil || *f.Status != 403 {
		t.Fatalf("failed %+v", f)
	}
	if rec := c.Snapshot(); len(rec.Invites) != 1 || rec.Invites[0].ContactUser != username {
		t.Fatalf("invites %+v", rec.Invites)
	}
}
