// Package sipcall places one call: one TLS connection to the carrier, one
// INVITE answered once with digest credentials, SDES-SRTP PCMU audio and
// RFC 4733 keys. It is the only package that knows SIP and its libraries
// (sipgo's message types and parser, diago's media session); the rest of
// the helper sees call.Call.
//
// Transactions and the dialog are this package's own, over the one
// connection it opened, so every wait is bounded by a time it names and
// every goroutine it starts ends before its last event.
package sipcall

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/emiago/diago/media"
	"github.com/emiago/sipgo/sip"

	"github.com/tezra-io/fermix-sip/internal/call"
	"github.com/tezra-io/fermix-sip/internal/protocol"
	"github.com/tezra-io/fermix-sip/internal/stun"
)

const (
	// timerB is the INVITE transaction's own bound with no provisional
	// answer (RFC 3261 17.1.1.2: 64*T1).
	timerB = 32 * time.Second
	// stunBudget is the contract's bound on the address lookup.
	stunBudget = 3 * time.Second
	// refusedAnswerBudget bounds the BYE for an answer the helper refused.
	refusedAnswerBudget = 5 * time.Second
)

// Quiet sends the libraries' own logs nowhere: they can carry SIP
// messages, numbers and credentials, and stderr is not the daemon's
// channel. main calls it before anything else runs.
func Quiet() {
	sip.SIPDebug = false
	media.RTPDebug = false
	media.RTCPDebug = false
	discard := slog.New(slog.DiscardHandler)
	sip.SetDefaultLogger(discard)
	media.SetDefaultLogger(discard)
}

// Start places a call as call.Starter describes.
func Start(p call.Params, events chan<- call.Event) call.Call {
	ctx, cancel := context.WithCancel(context.Background())
	c := &sipCall{
		params:  p,
		escaped: escapeUser(p.Username),
		events:  events,
		ctx:     ctx,
		cancel:  cancel,
		hangupC: make(chan struct{}, 1),
		faults:  make(chan string, 4),
	}
	go c.run()
	return c
}

type sipCall struct {
	params call.Params
	// escaped is the username as the Contact carries it, removed from every
	// text the call reports as the session removes the username itself.
	escaped string
	events  chan<- call.Event
	ctx     context.Context
	cancel  context.CancelFunc
	faults  chan string

	mu             sync.Mutex
	hangupAsked    bool
	hangupBy       call.By
	hangupDeadline time.Time
	hangupC        chan struct{}
	media          *mediaPath

	// Owned by run's goroutine.
	conn *sipConn
	leg  *leg
}

func (c *sipCall) Hangup(by call.By, budget time.Duration) {
	deadline := time.Now().Add(budget)
	c.mu.Lock()
	if !c.hangupAsked {
		c.hangupAsked, c.hangupBy, c.hangupDeadline = true, by, deadline
	} else if deadline.Before(c.hangupDeadline) {
		c.hangupDeadline = deadline
	}
	c.mu.Unlock()
	c.cancel()
	select {
	case c.hangupC <- struct{}{}:
	default:
	}
}

func (c *sipCall) hangup() (asked bool, by call.By, deadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.hangupAsked, c.hangupBy, c.hangupDeadline
}

func (c *sipCall) mediaPath() *mediaPath {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.media
}

func (c *sipCall) Play(f call.Frame) {
	if m := c.mediaPath(); m != nil {
		m.play(f)
	}
}

func (c *sipCall) Clear() {
	if m := c.mediaPath(); m != nil {
		m.clear()
	}
}

func (c *sipCall) Key(id string, key byte) {
	if m := c.mediaPath(); m != nil {
		m.key(id, key)
	}
}

func (c *sipCall) emit(ev call.Event) { c.events <- c.scrub(ev) }

// scrub removes the escaped username from the texts a carrier can quote.
func (c *sipCall) scrub(ev call.Event) call.Event {
	if c.escaped == c.params.Username {
		return ev
	}
	clean := func(s string) string { return strings.ReplaceAll(s, c.escaped, "<redacted>") }
	switch e := ev.(type) {
	case call.Failed:
		e.Detail = clean(e.Detail)
		return e
	case call.Log:
		e.Message = clean(e.Message)
		return e
	case call.Internal:
		e.Message = clean(e.Message)
		return e
	}
	return ev
}

// run places the call and reports its end. A panic here still closes
// everything, reports Internal, and ends with a final event.
func (c *sipCall) run() {
	var final call.Event
	defer func() {
		if r := recover(); r != nil {
			c.emit(call.Internal{Message: fmt.Sprintf("the call failed: %v", r)})
			final = call.Ended{By: call.ByLocal, Acknowledged: false}
		}
		c.closeAll()
		c.emit(final)
	}()
	final = c.place()
}

// closeAll stops the media (reporting what it owes) and the connection.
func (c *sipCall) closeAll() {
	if m := c.mediaPath(); m != nil {
		for _, ev := range m.close() {
			c.emit(ev)
		}
	}
	if c.conn != nil {
		c.conn.close()
	}
	c.cancel()
}

func notSent(detail string) call.Event {
	return call.Failed{Sent: false, Reason: call.ReasonUnreachable, Detail: detail}
}

const endedBeforeSent = "the call was ended before its request left"

// place runs the call from connecting to its last event.
func (c *sipCall) place() call.Event {
	roots, ok := trustedRoots(c.params.RootsPEM)
	if !ok {
		c.emit(call.Internal{Message: "the roots_pem given could not be read"})
		return notSent("the roots_pem given could not be read")
	}
	tlsConn, err := connect(c.ctx, c.params.Server.Host, c.params.Server.Port, roots)
	if err != nil {
		if asked, _, _ := c.hangup(); asked {
			return notSent(endedBeforeSent)
		}
		var ce *connectError
		if errors.As(err, &ce) {
			return notSent(ce.Detail)
		}
		return notSent("the carrier's address did not answer")
	}
	c.conn = newSIPConn(tlsConn, c.faults)
	local := c.conn.localAddr()

	advertised := local.Addr()
	if c.params.Stun != nil {
		advertised, err = c.publicAddress(local.Addr())
		if err != nil {
			if asked, _, _ := c.hangup(); asked {
				return notSent(endedBeforeSent)
			}
			return notSent(err.Error())
		}
	}

	m, err := openMedia(local.Addr(), advertised, c.events, c.faults)
	if err != nil {
		c.emit(call.Internal{Message: err.Error()})
		return notSent("the call's audio could not be set up")
	}
	c.mu.Lock()
	c.media = m
	c.mu.Unlock()

	if asked, _, _ := c.hangup(); asked {
		return notSent(endedBeforeSent)
	}
	c.leg = newLeg(c.params.Server.Host, c.params.Server.Port, c.params.Destination, c.params.Caller, c.params.Username, local)
	invite, branch := c.leg.invite(m.offer, nil)
	if sent, err := c.conn.write(invite); err != nil {
		if !sent {
			return notSent("the call request could not be written: " + err.Error())
		}
		return call.Failed{Sent: true, Reason: call.ReasonConnectionLost, Detail: "the connection broke while the call request was written"}
	}
	c.emit(call.Trying{CallID: c.leg.callID})
	return c.loop(&callState{invite: invite, branch: branch})
}

// trustedRoots is the pool roots_pem names, or nil for the system trust
// store when it names none. Roots that cannot be read are refused, never
// replaced by the system's.
func trustedRoots(pemText []byte) (*x509.CertPool, bool) {
	if pemText == nil {
		return nil, true
	}
	return protocol.ParseRoots(string(pemText))
}

// publicAddress asks the stun server once for local's public IPv4 address.
func (c *sipCall) publicAddress(local netip.Addr) (netip.Addr, error) {
	ctx, cancel := context.WithTimeout(c.ctx, stunBudget)
	defer cancel()
	deadline, _ := ctx.Deadline()
	server, err := resolve(ctx, c.params.Stun.Host)
	if err != nil {
		return netip.Addr{}, errors.New("the address-discovery server's name did not resolve")
	}
	conn, err := net.ListenUDP("udp4", net.UDPAddrFromAddrPort(netip.AddrPortFrom(local, 0)))
	if err != nil {
		return netip.Addr{}, errors.New("the address-discovery socket could not be bound: " + err.Error())
	}
	defer conn.Close()
	mapped, err := stun.Discover(ctx, conn, netip.AddrPortFrom(server, uint16(c.params.Stun.Port)), deadline)
	if err != nil {
		return netip.Addr{}, errors.New("the address-discovery server did not answer")
	}
	return mapped.Addr(), nil
}

// callState is the call after its first INVITE left.
type callState struct {
	invite      *sip.Request
	branch      string
	provisional bool
	authed      bool

	dialog     *dialog
	ack        *sip.Request
	answered   bool
	answeredAt time.Time
	endedAt    time.Time

	ending         bool
	by             call.By
	cancelSent     bool
	cancelAnswered bool
	byeBranch      string
	failAfterBye   *call.Failed

	deadline      time.Time
	refreshLogged bool
}

func (s *callState) duration() time.Duration {
	if !s.answered {
		return 0
	}
	return s.endedAt.Sub(s.answeredAt)
}

func (s *callState) ended(by call.By, acknowledged bool) call.Event {
	if s.failAfterBye != nil {
		return *s.failAfterBye
	}
	return call.Ended{By: by, Acknowledged: acknowledged, Duration: s.duration()}
}

// loop waits on the call's one connection, the daemon's hang-up, and the
// call's two bounds: Timer B before any provisional answer, and the
// hang-up's deadline once ending.
func (c *sipCall) loop(s *callState) call.Event {
	tB := time.NewTimer(timerB)
	defer tB.Stop()
	timerBC := tB.C
	teardown := time.NewTimer(time.Hour)
	teardown.Stop()
	defer teardown.Stop()
	var teardownC <-chan time.Time

	for {
		select {
		case msg := <-c.conn.msgs:
			ev, restartB := c.onMessage(s, msg)
			if restartB {
				tB.Reset(timerB)
				timerBC = tB.C
			}
			if s.provisional || s.dialog != nil {
				timerBC = nil
			}
			if ev != nil {
				return ev
			}
		case <-c.conn.lost:
			return c.onLost(s)
		case <-c.hangupC:
			if ev := c.onHangup(s); ev != nil {
				return ev
			}
		case msg := <-c.faults:
			c.emit(call.Internal{Message: msg})
		case <-timerBC:
			if s.ending {
				return s.ended(s.by, false)
			}
			return call.Failed{Sent: true, Reason: call.ReasonNoAnswerFromCarrier, Detail: "the carrier sent no answer within 32 s"}
		case <-teardownC:
			return c.onTeardownDeadline(s)
		}
		if s.ending {
			// The daemon's deadline, shortened by a later hang-up; or, for
			// a call ended because its answer was refused, the 5 s of any
			// hang-up.
			if _, _, d := c.hangup(); !d.IsZero() && (s.deadline.IsZero() || d.Before(s.deadline)) {
				s.deadline = d
			}
			if s.deadline.IsZero() {
				s.deadline = s.endedAt.Add(refusedAnswerBudget)
			}
			teardown.Reset(time.Until(s.deadline))
			teardownC = teardown.C
		}
	}
}

// onHangup starts ending the call: BYE when answered, CANCEL once a
// provisional answer allows one, or nothing yet before it.
func (c *sipCall) onHangup(s *callState) call.Event {
	if s.ending {
		return nil
	}
	_, by, _ := c.hangup()
	s.ending, s.by, s.endedAt = true, by, time.Now()
	switch {
	case s.dialog != nil:
		return c.sendBye(s)
	case s.provisional:
		return c.sendCancel(s)
	}
	return nil
}

func (c *sipCall) stopMedia() {
	if m := c.mediaPath(); m != nil {
		for _, ev := range m.close() {
			c.emit(ev)
		}
	}
}

func (c *sipCall) sendBye(s *callState) call.Event {
	c.stopMedia()
	bye, branch := c.leg.bye(s.dialog)
	s.byeBranch = branch
	if _, err := c.conn.write(bye); err != nil {
		return s.ended(s.by, false)
	}
	return nil
}

func (c *sipCall) sendCancel(s *callState) call.Event {
	s.cancelSent = true
	if _, err := c.conn.write(c.leg.cancel(s.invite)); err != nil {
		return s.ended(s.by, false)
	}
	return nil
}

func (c *sipCall) onLost(s *callState) call.Event {
	switch {
	case s.ending:
		c.stopMedia()
		// A CANCEL already answered was acknowledged, whatever follows.
		return c.onTeardownDeadline(s)
	case s.answered:
		s.endedAt = time.Now()
		c.stopMedia()
		return call.Ended{By: call.ByConnectionLost, Acknowledged: false, Duration: s.duration()}
	}
	return call.Failed{Sent: true, Reason: call.ReasonConnectionLost, Detail: "the carrier's connection closed before a final answer"}
}

// onTeardownDeadline ends a call whose hang-up got no final word: a CANCEL
// that was answered counts as acknowledged, anything else does not.
func (c *sipCall) onTeardownDeadline(s *callState) call.Event {
	if s.cancelSent && s.dialog == nil {
		return s.ended(s.by, s.cancelAnswered)
	}
	return s.ended(s.by, false)
}

// onMessage handles one message from the carrier. restartB is true when a
// new INVITE left and its Timer B starts over.
func (c *sipCall) onMessage(s *callState, msg sip.Message) (ev call.Event, restartB bool) {
	switch m := msg.(type) {
	case *sip.Response:
		return c.onResponse(s, m)
	case *sip.Request:
		return c.onRequest(s, m), false
	}
	return nil, false
}

func (c *sipCall) onResponse(s *callState, res *sip.Response) (call.Event, bool) {
	cseq := res.CSeq()
	if cseq == nil {
		return nil, false
	}
	branch := branchOf(res)
	switch {
	case cseq.MethodName == sip.INVITE && branch == s.branch:
		return c.onInviteResponse(s, res)
	case cseq.MethodName == sip.CANCEL && branch == s.branch:
		if res.StatusCode >= 200 {
			s.cancelAnswered = true
		}
	case cseq.MethodName == sip.BYE && branch == s.byeBranch && res.StatusCode >= 200:
		return s.ended(s.by, true), false
	}
	return nil, false
}

func (c *sipCall) onInviteResponse(s *callState, res *sip.Response) (call.Event, bool) {
	code := res.StatusCode
	switch {
	case code < 200:
		s.provisional = true
		if s.ending {
			if !s.cancelSent && s.dialog == nil {
				return c.sendCancel(s), false
			}
			return nil, false
		}
		if code == 180 || code == 183 {
			c.emit(call.Ringing{})
		}
		return nil, false
	case code < 300:
		return c.on2xx(s, res), false
	}
	// Every non-2xx final answer is acknowledged on the connection.
	_, _ = c.conn.write(c.leg.ackFinal(s.invite, res))
	if s.ending {
		return s.ended(s.by, true), false
	}
	if (code == 401 || code == 407) && !s.authed {
		return c.answerChallenge(s, res)
	}
	reason := call.ReasonRejected
	if code == 401 || code == 407 {
		reason = call.ReasonUnauthorized
	}
	return call.Failed{Sent: true, Status: code, Reason: reason, Detail: detail(res)}, false
}

// answerChallenge sends the INVITE again with credentials, once.
func (c *sipCall) answerChallenge(s *callState, res *sip.Response) (call.Event, bool) {
	s.authed = true
	auth, err := credentials(s.invite, res, c.params.Username, c.params.Password)
	if err != nil {
		return call.Failed{Sent: true, Status: res.StatusCode, Reason: call.ReasonRejected, Detail: err.Error()}, false
	}
	c.leg.cseq++
	s.invite, s.branch = c.leg.invite(s.invite.Body(), auth)
	s.provisional = false
	if _, err := c.conn.write(s.invite); err != nil {
		return call.Failed{Sent: true, Reason: call.ReasonConnectionLost, Detail: "the connection broke while the call request was written"}, false
	}
	return nil, true
}

// on2xx handles the answer: ACK it, then check its SDP and start the
// audio, or end the call that should not be up.
func (c *sipCall) on2xx(s *callState, res *sip.Response) call.Event {
	if res.To() == nil || res.CSeq() == nil {
		return nil
	}
	if s.dialog != nil {
		if tagOf(res.To().Params) == s.dialog.remoteTag {
			_, _ = c.conn.write(s.ack) // a retransmitted 2xx: ACK again
			return nil
		}
		// A 2xx from another branch of a forked call: ACK and end it.
		other := newDialog(c.leg, res)
		_, _ = c.conn.write(c.leg.ack(other))
		bye, _ := c.leg.bye(other)
		_, _ = c.conn.write(bye)
		return nil
	}
	s.dialog = newDialog(c.leg, res)
	s.ack = c.leg.ack(s.dialog)
	m := c.mediaPath()
	m.drainEarly()
	if _, err := c.conn.write(s.ack); err != nil {
		return call.Failed{Sent: true, Reason: call.ReasonConnectionLost, Detail: "the connection broke before the answer was acknowledged"}
	}
	if s.ending {
		// The answer crossed the CANCEL: the call is up, so end it.
		return c.sendBye(s)
	}
	info, refused := checkAnswer(res.Body())
	if refused == nil {
		if err := m.apply(info.library); err != nil {
			refused = mediaRefusal("the carrier's answer could not be applied: " + err.Error())
		}
	}
	if refused != nil {
		s.failAfterBye = &call.Failed{Sent: true, Reason: refused.reason, Detail: refused.detail}
		s.ending, s.by, s.endedAt = true, call.ByLocal, time.Now()
		return c.sendBye(s)
	}
	s.answered, s.answeredAt = true, time.Now()
	c.emit(call.Answered{})
	if info.direction != "sendrecv" {
		m.note("warn", "the carrier answered the audio "+info.direction+", not sendrecv")
	}
	m.run(info.eventPT, s.answeredAt)
	return nil
}

// onRequest answers what the carrier sends inside the call, on the same
// connection.
func (c *sipCall) onRequest(s *callState, req *sip.Request) call.Event {
	if req.IsAck() {
		return nil
	}
	callID := req.CallID()
	if callID == nil || req.Via() == nil || req.CSeq() == nil || req.From() == nil || req.To() == nil {
		return nil
	}
	if callID.Value() != c.leg.callID {
		c.reply(respond(req, 481, "Call/Transaction Does Not Exist", nil))
		return nil
	}
	inDialog := s.dialog != nil && tagOf(req.From().Params) == s.dialog.remoteTag && tagOf(req.To().Params) == c.leg.fromTag
	switch req.Method {
	case sip.BYE:
		if !inDialog {
			c.reply(respond(req, 481, "Call/Transaction Does Not Exist", nil))
			return nil
		}
		c.reply(respond(req, 200, "OK", nil))
		if s.ending {
			return s.ended(s.by, true)
		}
		s.endedAt = time.Now()
		c.stopMedia()
		return call.Ended{By: call.ByRemote, Acknowledged: true, Duration: s.duration()}
	case sip.INVITE, sip.UPDATE:
		c.onRefresh(s, req, inDialog)
	case sip.OPTIONS:
		c.reply(respond(req, 200, "OK", nil, sip.NewHeader("Allow", allowed)))
	case sip.CANCEL:
		c.reply(respond(req, 481, "Call/Transaction Does Not Exist", nil))
	default:
		c.reply(respond(req, 405, "Method Not Allowed", nil, sip.NewHeader("Allow", allowed)))
	}
	return nil
}

// onRefresh answers a re-INVITE or UPDATE inside the answered call with
// the offer this helper already made: the session goes on unchanged.
func (c *sipCall) onRefresh(s *callState, req *sip.Request, inDialog bool) {
	if !inDialog || !s.answered || s.ending {
		c.reply(respond(req, 481, "Call/Transaction Does Not Exist", nil))
		return
	}
	var body []byte
	if req.IsInvite() || len(req.Body()) > 0 {
		body = c.mediaPath().offer
	}
	c.reply(respond(req, 200, "OK", body, sip.HeaderClone(&c.leg.contact)))
	if !s.refreshLogged {
		s.refreshLogged = true
		c.mediaPath().note("info", "the carrier sent a session refresh ("+string(req.Method)+"); answered with the call's own SDP")
	}
}

func (c *sipCall) reply(res *sip.Response) {
	_, _ = c.conn.write(res)
}
