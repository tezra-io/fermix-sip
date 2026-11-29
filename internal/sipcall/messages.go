package sipcall

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"

	"github.com/tezra-io/fermix-sip/internal/version"
)

// allowed is what the helper answers inside the call.
const allowed = "INVITE, ACK, CANCEL, BYE, OPTIONS, UPDATE"

// carrierPort is the TLS signalling port a SIP URI leaves out.
const carrierPort = 5061

func randomHex(bytes int) string {
	b := make([]byte, bytes)
	if _, err := rand.Read(b); err != nil {
		panic("sipcall: no randomness: " + err.Error())
	}
	return hex.EncodeToString(b)
}

func newBranch() string { return "z9hG4bK" + randomHex(12) }

// leg is this side of the call: who it is and how it signs its requests.
type leg struct {
	callID  string
	fromTag string
	cseq    uint32
	local   netip.AddrPort

	requestURI sip.Uri
	from       sip.FromHeader
	to         sip.ToHeader
	contact    sip.ContactHeader
}

// newLeg names the call: the destination at the carrier's host, the
// caller's number in From, and the connection's username in Contact, so
// the very first INVITE names the connection.
func newLeg(host string, port int, destination, caller, username string, local netip.AddrPort) *leg {
	uriPort := 0
	if port != carrierPort {
		uriPort = port
	}
	target := sip.Uri{Scheme: "sip", User: destination, Host: host, Port: uriPort, UriParams: sip.NewParams(), Headers: sip.NewParams()}
	l := &leg{
		callID:     randomHex(16),
		fromTag:    randomHex(8),
		cseq:       1,
		local:      local,
		requestURI: target,
	}
	l.from = sip.FromHeader{
		Address: sip.Uri{Scheme: "sip", User: caller, Host: host, Port: uriPort, UriParams: sip.NewParams(), Headers: sip.NewParams()},
		Params:  sip.NewParams(),
	}
	l.from.Params.Add("tag", l.fromTag)
	l.to = sip.ToHeader{Address: *target.Clone(), Params: sip.NewParams()}
	contactParams := sip.NewParams()
	contactParams.Add("transport", "tls")
	l.contact = sip.ContactHeader{
		Address: sip.Uri{Scheme: "sip", User: escapeUser(username), Host: local.Addr().String(), Port: int(local.Port()), UriParams: contactParams, Headers: sip.NewParams()},
		Params:  sip.NewParams(),
	}
	return l
}

// userUnescaped is what a SIP URI's user part carries as it is (RFC 3261
// 25.1: unreserved and user-unreserved, less ";", "?" and "/", which some
// parsers split on).
const userUnescaped = "-_.!~*'()&=+$,"

// escapeUser writes a username as a SIP URI's user part: letters, digits
// and userUnescaped as they are, every other byte as %HH.
func escapeUser(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z') || ('0' <= c && c <= '9') || strings.IndexByte(userUnescaped, c) >= 0 {
			b.WriteByte(c)
			continue
		}
		fmt.Fprintf(&b, "%%%02X", c)
	}
	return b.String()
}

// quoteString writes s as a SIP quoted-string (RFC 3261 25.1): '"', '\' and
// control characters as quoted-pairs, everything else, UTF-8 included, as it
// is. The credentials rule leaves no CR or LF, which no quoted-pair carries.
func quoteString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' || c == '\\' || c < 0x20 || c == 0x7f {
			b.WriteByte('\\')
		}
		b.WriteByte(c)
	}
	b.WriteByte('"')
	return b.String()
}

// credentialsValue is the Authorization value for cred, in the order the
// digest library uses, quoted as SIP quotes (the library quotes the Go way,
// which writes a tab or a control character as an escape SIP reads as other
// letters).
func credentialsValue(cred *digest.Credentials) string {
	parts := []string{
		"username=" + quoteString(cred.Username),
		"realm=" + quoteString(cred.Realm),
		"nonce=" + quoteString(cred.Nonce),
		"uri=" + quoteString(cred.URI),
	}
	if cred.Algorithm != "" {
		parts = append(parts, "algorithm="+cred.Algorithm)
	}
	if cred.QOP != "" {
		parts = append(parts, "cnonce="+quoteString(cred.Cnonce))
	}
	if cred.Opaque != "" {
		parts = append(parts, "opaque="+quoteString(cred.Opaque))
	}
	if cred.QOP != "" {
		parts = append(parts, "qop="+cred.QOP, fmt.Sprintf("nc=%08x", cred.Nc))
	}
	if cred.Userhash {
		parts = append(parts, "userhash=true")
	}
	parts = append(parts, "response="+quoteString(cred.Response))
	return "Digest " + strings.Join(parts, ", ")
}

func (l *leg) via(branch string) *sip.ViaHeader {
	params := sip.NewParams()
	params.Add("branch", branch)
	params.Add("rport", "")
	return &sip.ViaHeader{
		ProtocolName:    "SIP",
		ProtocolVersion: "2.0",
		Transport:       "TLS",
		Host:            l.local.Addr().String(),
		Port:            int(l.local.Port()),
		Params:          params,
	}
}

func maxForwards() *sip.MaxForwardsHeader {
	m := sip.MaxForwardsHeader(70)
	return &m
}

func callIDHeader(id string) *sip.CallIDHeader {
	c := sip.CallIDHeader(id)
	return &c
}

// invite is the call request, its CSeq the leg's current one, with the
// SDP offer and, after a challenge, the credentials header.
func (l *leg) invite(offer []byte, authHeader sip.Header) (*sip.Request, string) {
	branch := newBranch()
	req := sip.NewRequest(sip.INVITE, *l.requestURI.Clone())
	req.AppendHeader(l.via(branch))
	req.AppendHeader(maxForwards())
	req.AppendHeader(sip.HeaderClone(&l.from))
	req.AppendHeader(sip.HeaderClone(&l.to))
	req.AppendHeader(callIDHeader(l.callID))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: l.cseq, MethodName: sip.INVITE})
	req.AppendHeader(sip.HeaderClone(&l.contact))
	req.AppendHeader(sip.NewHeader("Allow", allowed))
	req.AppendHeader(sip.NewHeader("User-Agent", "fermix-sip/"+version.Helper))
	if authHeader != nil {
		req.AppendHeader(authHeader)
	}
	req.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	req.SetBody(offer)
	return req, branch
}

// ackFinal acknowledges a non-2xx final response to invite: the same
// branch, the response's To (RFC 3261 17.1.1.3).
func (l *leg) ackFinal(invite *sip.Request, res *sip.Response) *sip.Request {
	ack := sip.NewRequest(sip.ACK, *invite.Recipient.Clone())
	ack.AppendHeader(sip.HeaderClone(invite.Via()))
	ack.AppendHeader(maxForwards())
	ack.AppendHeader(sip.HeaderClone(invite.From()))
	if to := res.To(); to != nil {
		ack.AppendHeader(sip.HeaderClone(to))
	} else {
		ack.AppendHeader(sip.HeaderClone(invite.To()))
	}
	ack.AppendHeader(callIDHeader(l.callID))
	ack.AppendHeader(&sip.CSeqHeader{SeqNo: invite.CSeq().SeqNo, MethodName: sip.ACK})
	ack.SetBody(nil)
	return ack
}

// cancel withdraws invite (RFC 3261 9.1): its Request-URI, top Via, From,
// To and Call-ID, its CSeq number.
func (l *leg) cancel(invite *sip.Request) *sip.Request {
	c := sip.NewRequest(sip.CANCEL, *invite.Recipient.Clone())
	c.AppendHeader(sip.HeaderClone(invite.Via()))
	c.AppendHeader(maxForwards())
	c.AppendHeader(sip.HeaderClone(invite.From()))
	c.AppendHeader(sip.HeaderClone(invite.To()))
	c.AppendHeader(callIDHeader(l.callID))
	c.AppendHeader(&sip.CSeqHeader{SeqNo: invite.CSeq().SeqNo, MethodName: sip.CANCEL})
	c.SetBody(nil)
	return c
}

// dialog is the call once a 2xx arrived: where requests inside it go.
type dialog struct {
	remoteTag    string
	remoteTarget sip.Uri
	routes       []sip.Uri
	to           sip.ToHeader
	inviteCSeq   uint32
}

// newDialog reads the dialog a 2xx establishes (RFC 3261 12.1.2): the
// remote target from its Contact, the route set from its Record-Route in
// reverse.
func newDialog(l *leg, res *sip.Response) *dialog {
	d := &dialog{remoteTarget: *l.requestURI.Clone(), inviteCSeq: res.CSeq().SeqNo}
	if to := res.To(); to != nil {
		d.to = *sip.HeaderClone(to).(*sip.ToHeader)
		d.remoteTag, _ = to.Params.Get("tag")
	}
	if contact := res.Contact(); contact != nil {
		d.remoteTarget = *contact.Address.Clone()
	}
	rr := res.GetHeaders("Record-Route")
	for i := len(rr) - 1; i >= 0; i-- {
		if h, ok := rr[i].(*sip.RecordRouteHeader); ok {
			d.routes = append(d.routes, *h.Address.Clone())
		}
	}
	return d
}

func (l *leg) inDialog(method sip.RequestMethod, d *dialog, seq uint32) *sip.Request {
	req := sip.NewRequest(method, *d.remoteTarget.Clone())
	req.AppendHeader(l.via(newBranch()))
	req.AppendHeader(maxForwards())
	for _, r := range d.routes {
		req.AppendHeader(&sip.RouteHeader{Address: *r.Clone()})
	}
	req.AppendHeader(sip.HeaderClone(&l.from))
	req.AppendHeader(sip.HeaderClone(&d.to))
	req.AppendHeader(callIDHeader(l.callID))
	req.AppendHeader(&sip.CSeqHeader{SeqNo: seq, MethodName: method})
	req.SetBody(nil)
	return req
}

// ack acknowledges the 2xx that established d (RFC 3261 13.2.2.4).
func (l *leg) ack(d *dialog) *sip.Request { return l.inDialog(sip.ACK, d, d.inviteCSeq) }

// bye ends d with the next CSeq.
func (l *leg) bye(d *dialog) (*sip.Request, string) {
	l.cseq++
	req := l.inDialog(sip.BYE, d, l.cseq)
	branch, _ := req.Via().Params.Get("branch")
	return req, branch
}

// respond answers a request from the carrier on the same connection.
func respond(req *sip.Request, code int, reason string, body []byte, extra ...sip.Header) *sip.Response {
	res := sip.NewResponseFromRequest(req, code, reason, nil)
	for _, h := range extra {
		res.AppendHeader(h)
	}
	if body != nil {
		res.AppendHeader(sip.NewHeader("Content-Type", "application/sdp"))
	}
	res.SetBody(body)
	return res
}

// credentials answers a 401 or 407 challenge for invite. It returns the
// header to add, or an error naming what the helper cannot answer.
func credentials(invite *sip.Request, res *sip.Response, username, password string) (sip.Header, error) {
	name, header := "Proxy-Authenticate", "Proxy-Authorization"
	if res.StatusCode == 401 {
		name, header = "WWW-Authenticate", "Authorization"
	}
	h := res.GetHeader(name)
	if h == nil {
		return nil, fmt.Errorf("the carrier's %d carries no %s", res.StatusCode, name)
	}
	chal, err := digest.ParseChallenge(h.Value())
	if err != nil {
		return nil, fmt.Errorf("the carrier's challenge could not be read")
	}
	chal.Algorithm = strings.ToUpper(chal.Algorithm)
	if !digest.CanDigest(chal) {
		return nil, fmt.Errorf("the carrier's challenge asks for a digest this helper cannot answer")
	}
	cred, err := digest.Digest(chal, digest.Options{
		Method:   string(sip.INVITE),
		URI:      invite.Recipient.String(),
		Username: username,
		Password: password,
		// auth-int hashes the body, which the answering INVITE repeats.
		GetBody: func() (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader(invite.Body())), nil },
	})
	if err != nil {
		return nil, fmt.Errorf("the carrier's challenge could not be answered")
	}
	return sip.NewHeader(header, credentialsValue(cred)), nil
}

// detail is a final response's words for failed: its reason phrase, then
// any Reason and Warning header text.
func detail(res *sip.Response) string {
	parts := []string{res.Reason}
	for _, name := range []string{"Reason", "Warning"} {
		for _, h := range res.GetHeaders(name) {
			parts = append(parts, name+": "+h.Value())
		}
	}
	return strings.Join(parts, "; ")
}

func branchOf(m interface{ Via() *sip.ViaHeader }) string {
	via := m.Via()
	if via == nil {
		return ""
	}
	b, _ := via.Params.Get("branch")
	return b
}

func tagOf(params sip.HeaderParams) string {
	t, _ := params.Get("tag")
	return t
}
