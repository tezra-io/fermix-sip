// Package standin is a stand-in carrier for tests: a TLS SIP server on
// 127.0.0.1 with a throwaway CA that challenges the INVITE with 407, checks
// the digest answer and the username in the first INVITE, answers with
// SDES-SRTP PCMU and telephone-event, and carries media, all as a Script
// says. It is never part of the helper; the end-to-end tests and the
// stand-in example use it.
//
// It speaks SIP with sipgo's message types and parser but runs its own
// scripted server, so it can do what a carrier sometimes does: never
// answer, ignore a BYE, answer an INVITE its CANCEL raced, drop the
// connection. Its SRTP is pion's, used directly.
package standin

import (
	"bytes"
	"crypto/md5"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
)

// Script is what the stand-in does with one call.
type Script struct {
	// Username and Password are the credentials the digest must prove.
	Username string
	Password string

	// Silent answers nothing at all, not even the first INVITE.
	Silent bool
	// NoTrying sends no 100 Trying.
	NoTrying bool
	// Ring sends 180 Ringing; Progress sends 183 Session Progress.
	Ring     bool
	Progress bool
	// ChallengeAgain challenges the answered challenge again.
	ChallengeAgain bool
	// Refuse answers the authenticated INVITE with this final status,
	// RefuseReason as its reason phrase and RefuseHeaders added.
	Refuse        int
	RefuseReason  string
	RefuseHeaders [][2]string
	// Answer answers 200 OK, after AnswerAfter.
	Answer      bool
	AnswerAfter time.Duration
	// AnswerOnCancel answers 200 OK when the CANCEL arrives, as an answer
	// that crossed it would.
	AnswerOnCancel bool
	// IgnoreCancel never answers a CANCEL.
	IgnoreCancel bool

	// The answer's SDP: PlainRTP answers unencrypted RTP/AVP; NoPCMU
	// answers PCMA only; NoTelephoneEvent leaves telephone-event out;
	// EventPT names its payload type (the offer's when 0); KeyLifetime adds
	// |2^31 to the key.
	PlainRTP         bool
	NoPCMU           bool
	NoTelephoneEvent bool
	EventPT          int
	KeyLifetime      bool
	RecordRoute      bool

	// After the answer: NoMedia sends no RTP; Frames are sent first, one
	// per 20 ms, then silence (or, with Echo, what arrived). LatchMedia
	// sends to where the helper's RTP comes from, not to its SDP.
	NoMedia    bool
	Echo       bool
	Frames     [][]byte
	LatchMedia bool
	// CorruptEvery breaks the SRTP authentication tag of every Nth packet
	// sent (the Nth, 2Nth, ...), as a damaged or forged packet would be.
	CorruptEvery int

	// HangupAfter sends BYE that long after the answer; DropAfter closes the
	// connection; RefreshAfter sends a re-INVITE.
	HangupAfter  time.Duration
	DropAfter    time.Duration
	RefreshAfter time.Duration
	// IgnoreBye never answers the helper's BYE.
	IgnoreBye bool
}

// Carrier is a running stand-in.
type Carrier struct {
	ln     net.Listener
	auth   *Authority
	script Script
	rec    *recorder

	mu    sync.Mutex
	calls []*callLeg
	wg    sync.WaitGroup
}

// Start listens on 127.0.0.1 with a fresh CA and runs script for every call.
func Start(script Script) (*Carrier, error) {
	auth, err := NewAuthority()
	if err != nil {
		return nil, err
	}
	ln, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{auth.Server}, MinVersion: tls.VersionTLS12})
	if err != nil {
		return nil, err
	}
	c := &Carrier{ln: ln, auth: auth, script: script, rec: newRecorder()}
	c.wg.Add(1)
	go c.accept()
	return c, nil
}

// Port is the stand-in's TLS port on 127.0.0.1.
func (c *Carrier) Port() int { return c.ln.Addr().(*net.TCPAddr).Port }

// RootsPEM is the CA that issued the stand-in's certificate.
func (c *Carrier) RootsPEM() string { return c.auth.RootsPEM }

// Wait blocks until cond holds on what the stand-in observed, or timeout.
func (c *Carrier) Wait(timeout time.Duration, cond func(*Record) bool) bool {
	return c.rec.wait(timeout, cond)
}

// Snapshot is a copy of what the stand-in observed.
func (c *Carrier) Snapshot() Record { return c.rec.snapshot() }

// HangUp sends BYE on every answered call now.
func (c *Carrier) HangUp() {
	for _, l := range c.legs() {
		l.sendBye()
	}
}

// Drop closes every connection now, as a network that fails does.
func (c *Carrier) Drop() {
	for _, l := range c.legs() {
		l.drop()
	}
}

// Refresh sends a re-INVITE on every answered call now.
func (c *Carrier) Refresh() {
	for _, l := range c.legs() {
		l.sendRefresh()
	}
}

func (c *Carrier) legs() []*callLeg {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]*callLeg(nil), c.calls...)
}

// Close stops listening, ends every connection and its media.
func (c *Carrier) Close() {
	c.ln.Close()
	for _, l := range c.legs() {
		l.drop()
	}
	c.wg.Wait()
}

func (c *Carrier) accept() {
	defer c.wg.Done()
	for {
		conn, err := c.ln.Accept()
		if err != nil {
			return
		}
		l := &callLeg{carrier: c, conn: conn, script: c.script, rec: c.rec, stop: make(chan struct{})}
		c.mu.Lock()
		c.calls = append(c.calls, l)
		c.mu.Unlock()
		c.rec.update(func(r *Record) { r.Connections++ })
		c.wg.Add(1)
		go func() {
			defer c.wg.Done()
			l.serve()
		}()
	}
}

// callLeg is one connection from the helper and the call on it.
type callLeg struct {
	carrier *Carrier
	conn    net.Conn
	script  Script
	rec     *recorder

	writeMu sync.Mutex
	mu      sync.Mutex
	nonce   string
	invite  *sip.Request // the authenticated INVITE
	toTag   string
	final   bool // a final answer to invite was sent
	dialog  bool // a 2xx was sent
	offer   offer
	ourKey  string
	answer  string
	media   *carrierMedia
	cseq    uint32
	dropped bool

	stop     chan struct{}
	stopOnce sync.Once
}

func (l *callLeg) serve() {
	defer l.end()
	stream := sip.NewParser().NewSIPStream()
	defer stream.Close()
	buf := make([]byte, 16*1024)
	for {
		n, err := l.conn.Read(buf)
		if err != nil {
			l.mu.Lock()
			dropped := l.dropped
			l.mu.Unlock()
			if !dropped {
				l.rec.update(func(r *Record) { r.ConnClosed++ })
			}
			return
		}
		var msgs []sip.Message
		perr := stream.ParseSIPStream(buf[:n], func(m sip.Message) { msgs = append(msgs, m) })
		for _, m := range msgs {
			raw := m.String()
			l.rec.update(func(r *Record) { r.Messages = append(r.Messages, raw) })
			l.handle(m)
		}
		if perr != nil && !errors.Is(perr, sip.ErrParseSipPartial) {
			l.rec.event("unparseable message")
			return
		}
	}
}

func (l *callLeg) end() {
	l.stopOnce.Do(func() { close(l.stop) })
	l.mu.Lock()
	m := l.media
	l.mu.Unlock()
	if m != nil {
		m.close()
	}
	l.conn.Close()
}

func (l *callLeg) drop() {
	l.mu.Lock()
	l.dropped = true
	l.mu.Unlock()
	l.conn.Close()
}

func (l *callLeg) write(m sip.Message) {
	var buf bytes.Buffer
	m.StringWrite(&buf)
	l.writeMu.Lock()
	defer l.writeMu.Unlock()
	_ = l.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, _ = l.conn.Write(buf.Bytes())
}

func (l *callLeg) handle(m sip.Message) {
	switch m := m.(type) {
	case *sip.Request:
		switch m.Method {
		case sip.INVITE:
			l.onInvite(m)
		case sip.ACK:
			l.onAck(m)
		case sip.CANCEL:
			l.onCancel(m)
		case sip.BYE:
			l.onBye(m)
		default:
			l.write(sip.NewResponseFromRequest(m, 200, "OK", nil))
		}
	case *sip.Response:
		l.onResponse(m)
	}
}

func (l *callLeg) onInvite(req *sip.Request) {
	if to := req.To(); to != nil && to.Params.Has("tag") {
		return // the helper sends no re-INVITE
	}
	inv := Invite{RequestURI: req.Recipient.String(), Raw: req.String(), Offer: string(req.Body())}
	if f := req.From(); f != nil {
		inv.FromUser = f.Address.User
	}
	if t := req.To(); t != nil {
		inv.ToUser = t.Address.User
	}
	if c := req.Contact(); c != nil {
		inv.ContactUser = unescapeUser(c.Address.User)
	}
	if id := req.CallID(); id != nil {
		inv.CallID = id.Value()
	}
	authz := req.GetHeader("Proxy-Authorization")
	inv.HasAuth = authz != nil
	l.rec.update(func(r *Record) { r.Invites = append(r.Invites, inv) })
	if l.script.Silent {
		return
	}
	if !l.script.NoTrying {
		l.write(sip.NewResponseFromRequest(req, 100, "Trying", nil))
	}
	// A carrier that cannot tell the connection from the first INVITE may
	// route it as another's (Telnyx's "identify your connection").
	if inv.ContactUser != l.script.Username {
		l.rec.event("the INVITE does not name the connection in its Contact")
		l.write(sip.NewResponseFromRequest(req, 403, "Connection Not Identified", nil))
		return
	}
	if authz == nil || l.script.ChallengeAgain || !l.checkDigest(req, authz.Value()) {
		if authz != nil {
			l.rec.update(func(r *Record) { r.AuthRefused++ })
		}
		l.challenge(req)
		return
	}
	l.rec.update(func(r *Record) { r.AuthOK = true })
	l.mu.Lock()
	l.invite = req
	l.toTag = "standin" + randomTag()
	l.mu.Unlock()
	go l.callFlow(req)
}

// unescapeUser reads a SIP URI's user part: %HH is that byte.
func unescapeUser(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if v, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func randomTag() string {
	return strings.ReplaceAll(newInlineKey()[:10], "/", "x")
}

func (l *callLeg) challenge(req *sip.Request) {
	l.mu.Lock()
	l.nonce = hex.EncodeToString([]byte(newInlineKey()[:12]))
	nonce := l.nonce
	l.mu.Unlock()
	res := sip.NewResponseFromRequest(req, 407, "Proxy Authentication Required", nil)
	res.AppendHeader(sip.NewHeader("Proxy-Authenticate", fmt.Sprintf(`Digest realm="stand-in", nonce="%s", algorithm=MD5, qop="auth"`, nonce)))
	l.write(res)
}

func md5hex(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// checkDigest verifies the answered challenge with its own MD5, not the
// helper's library.
func (l *callLeg) checkDigest(req *sip.Request, value string) bool {
	cred, err := digest.ParseCredentials(value)
	if err != nil {
		return false
	}
	l.mu.Lock()
	nonce := l.nonce
	l.mu.Unlock()
	if cred.Username != l.script.Username || cred.Nonce != nonce || cred.URI != req.Recipient.String() || cred.Realm != "stand-in" {
		return false
	}
	ha1 := md5hex(l.script.Username + ":stand-in:" + l.script.Password)
	ha2 := md5hex("INVITE:" + cred.URI)
	var want string
	if cred.QOP == "auth" {
		want = md5hex(fmt.Sprintf("%s:%s:%08x:%s:auth:%s", ha1, nonce, cred.Nc, cred.Cnonce, ha2))
	} else {
		want = md5hex(ha1 + ":" + nonce + ":" + ha2)
	}
	return cred.Response == want
}

func (l *callLeg) respond(req *sip.Request, code int, reason string, body []byte, extra ...sip.Header) {
	res := sip.NewResponseFromRequest(req, code, reason, nil)
	l.mu.Lock()
	tag := l.toTag
	l.mu.Unlock()
	if to := res.To(); to != nil && code != 100 {
		to.Params.Remove("tag")
		to.Params.Add("tag", tag)
	}
	for _, h := range extra {
		res.AppendHeader(h)
	}
	if body != nil {
		res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	}
	res.SetBody(body)
	l.write(res)
}

func (l *callLeg) sleep(d time.Duration) bool {
	if d <= 0 {
		return true
	}
	select {
	case <-l.stop:
		return false
	case <-time.After(d):
		return true
	}
}

func (l *callLeg) callFlow(req *sip.Request) {
	if l.script.Ring {
		l.respond(req, 180, "Ringing", nil)
	}
	if l.script.Progress {
		l.respond(req, 183, "Session Progress", nil)
	}
	if l.script.Refuse != 0 {
		var extra []sip.Header
		for _, h := range l.script.RefuseHeaders {
			extra = append(extra, sip.NewHeader(h[0], h[1]))
		}
		if l.markFinal() {
			l.respond(req, l.script.Refuse, l.script.RefuseReason, nil, extra...)
		}
		return
	}
	if !l.script.Answer || l.script.AnswerOnCancel {
		return
	}
	if !l.sleep(l.script.AnswerAfter) {
		return
	}
	l.answerCall(req)
}

// markFinal claims the INVITE's one final answer.
func (l *callLeg) markFinal() bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.final {
		return false
	}
	l.final = true
	return true
}

func (l *callLeg) answerCall(req *sip.Request) {
	if !l.markFinal() {
		return
	}
	o, err := parseOffer(string(req.Body()))
	if err == nil {
		err = o.acceptable()
	}
	if err != nil {
		l.rec.event("bad offer: " + err.Error())
		l.respond(req, 488, "Not Acceptable Here", nil)
		return
	}
	ourKey := newInlineKey()
	m, err := newCarrierMedia(o, ourKey, l.script, l.rec)
	if err != nil {
		l.rec.event("media: " + err.Error())
		l.respond(req, 488, "Not Acceptable Here", nil)
		return
	}
	answer := answerSDP(o, m.port(), ourKey, l.script)
	l.mu.Lock()
	l.offer, l.ourKey, l.answer, l.media, l.dialog = o, ourKey, answer, m, true
	l.mu.Unlock()
	var extra []sip.Header
	contact := fmt.Sprintf("<sip:stand-in@127.0.0.1:%d;transport=tls>", l.carrier.Port())
	extra = append(extra, sip.NewHeader("Contact", contact))
	if l.script.RecordRoute {
		extra = append(extra, sip.NewHeader("Record-Route", fmt.Sprintf("<sip:127.0.0.1:%d;transport=tls;lr>", l.carrier.Port())))
	}
	l.respond(req, 200, "OK", []byte(answer), extra...)
	l.rec.update(func(r *Record) { r.Answered = true })
	m.startReceiving()
	l.after(l.script.HangupAfter, l.sendBye)
	l.after(l.script.DropAfter, l.drop)
	l.after(l.script.RefreshAfter, l.sendRefresh)
}

func (l *callLeg) after(d time.Duration, f func()) {
	if d <= 0 {
		return
	}
	go func() {
		if l.sleep(d) {
			f()
		}
	}()
}

func (l *callLeg) onAck(req *sip.Request) {
	l.mu.Lock()
	inv := l.invite
	l.mu.Unlock()
	if inv != nil && req.Via() != nil && branchOf(req) != branchOf(inv) && req.CSeq() != nil && req.CSeq().SeqNo == inv.CSeq().SeqNo {
		l.rec.update(func(r *Record) { r.Acks2xx++ })
		// The call's audio starts with the ACK.
		l.mu.Lock()
		m := l.media
		l.mu.Unlock()
		if m != nil {
			m.startSending()
		}
		return
	}
	l.rec.update(func(r *Record) { r.AcksFinal++ })
}

func branchOf(req *sip.Request) string {
	if v := req.Via(); v != nil {
		b, _ := v.Params.Get("branch")
		return b
	}
	return ""
}

func (l *callLeg) onCancel(req *sip.Request) {
	l.rec.update(func(r *Record) { r.Cancels++ })
	if l.script.IgnoreCancel {
		return
	}
	l.write(sip.NewResponseFromRequest(req, 200, "OK", nil))
	l.mu.Lock()
	inv := l.invite
	l.mu.Unlock()
	if inv == nil {
		return
	}
	if l.script.AnswerOnCancel {
		l.answerCall(inv)
		return
	}
	if l.markFinal() {
		l.respond(inv, 487, "Request Terminated", nil)
	}
}

func (l *callLeg) onBye(req *sip.Request) {
	l.rec.update(func(r *Record) { r.Byes++ })
	l.stopMedia()
	if l.script.IgnoreBye {
		return
	}
	l.write(sip.NewResponseFromRequest(req, 200, "OK", nil))
}

func (l *callLeg) stopMedia() {
	l.mu.Lock()
	m := l.media
	l.mu.Unlock()
	if m != nil {
		m.close()
	}
}

func (l *callLeg) onResponse(res *sip.Response) {
	cseq := res.CSeq()
	if cseq == nil || res.StatusCode < 200 {
		return
	}
	switch cseq.MethodName {
	case sip.BYE:
		l.rec.update(func(r *Record) { r.ByeAnswer = res.StatusCode })
	case sip.INVITE:
		body := string(res.Body())
		l.rec.update(func(r *Record) { r.Refreshed, r.RefreshBody = res.StatusCode, body })
		if res.StatusCode < 300 {
			l.write(l.inDialog(sip.ACK, cseq.SeqNo, nil))
		}
	}
}

// inDialog builds a request from the stand-in to the helper inside the
// call: to the helper's Contact, From the INVITE's To, To its From.
func (l *callLeg) inDialog(method sip.RequestMethod, seq uint32, body []byte) *sip.Request {
	l.mu.Lock()
	inv, tag := l.invite, l.toTag
	l.mu.Unlock()
	target := inv.Recipient
	if c := inv.Contact(); c != nil {
		target = *c.Address.Clone()
	}
	req := sip.NewRequest(method, target)
	via := sip.ViaHeader{ProtocolName: "SIP", ProtocolVersion: "2.0", Transport: "TLS", Host: "127.0.0.1", Port: l.carrier.Port(), Params: sip.NewParams()}
	via.Params.Add("branch", "z9hG4bKstandin"+randomTag())
	req.AppendHeader(&via)
	mf := sip.MaxForwardsHeader(70)
	req.AppendHeader(&mf)
	to := inv.To().AsFrom()
	to.Params = sip.NewParams()
	to.Params.Add("tag", tag)
	req.AppendHeader(&to)
	from := inv.From().AsTo()
	req.AppendHeader(&from)
	req.AppendHeader(sip.HeaderClone(inv.CallID()))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: method})
	if body != nil {
		req.AppendHeader(sip.NewHeader("Contact", fmt.Sprintf("<sip:stand-in@127.0.0.1:%d;transport=tls>", l.carrier.Port())))
		req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	}
	req.SetBody(body)
	return req
}

func (l *callLeg) nextCSeq() uint32 {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.cseq++
	return l.cseq
}

func (l *callLeg) sendBye() {
	l.mu.Lock()
	ok := l.dialog
	l.mu.Unlock()
	if !ok {
		return
	}
	l.stopMedia()
	l.write(l.inDialog(sip.BYE, l.nextCSeq(), nil))
	l.rec.event("bye sent")
}

func (l *callLeg) sendRefresh() {
	l.mu.Lock()
	ok, answer := l.dialog, l.answer
	l.mu.Unlock()
	if !ok {
		return
	}
	l.write(l.inDialog(sip.INVITE, l.nextCSeq(), []byte(answer)))
	l.rec.event("refresh sent")
}
