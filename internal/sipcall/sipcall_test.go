package sipcall

import (
	"crypto/md5"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/emiago/sipgo/sip"
	"github.com/icholy/digest"
)

const goodAnswer = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n" +
	"m=audio 30000 RTP/SAVP 0 96\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:96 telephone-event/8000\r\na=fmtp:96 0-16\r\n" +
	"a=ptime:20\r\na=sendrecv\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n"

func TestCheckAnswerAcceptsSDESPCMUAndReadsTheEventPayloadType(t *testing.T) {
	info, refused := checkAnswer([]byte(goodAnswer))
	if refused != nil || info.eventPT != 96 || info.direction != "sendrecv" {
		t.Fatalf("%+v %+v", info, refused)
	}
	noEvent := strings.Replace(strings.Replace(goodAnswer, " 0 96", " 0", 1), "a=rtpmap:96 telephone-event/8000\r\n", "", 1)
	if info, refused := checkAnswer([]byte(noEvent)); refused != nil || info.eventPT != -1 {
		t.Fatalf("no event: %+v %+v", info, refused)
	}
	// A telephone-event rtpmap for a format the m= line does not list is not used.
	unlisted := strings.Replace(goodAnswer, " 0 96", " 0", 1)
	if info, _ := checkAnswer([]byte(unlisted)); info.eventPT != -1 {
		t.Fatalf("unlisted event payload type used: %d", info.eventPT)
	}
}

// The encryption is srtp_not_agreed; anything else the helper cannot carry
// is media_not_agreed.
func TestCheckAnswerRefusesWhatIsNotEncryptedPCMU(t *testing.T) {
	const srtp, media = "srtp_not_agreed", "media_not_agreed"
	cases := map[string][2]string{
		"empty":           {"", media},
		"plain rtp":       {strings.Replace(goodAnswer, "RTP/SAVP", "RTP/AVP", 1), srtp},
		"dtls":            {strings.Replace(goodAnswer, "RTP/SAVP", "UDP/TLS/RTP/SAVP", 1), srtp},
		"not rtp":         {strings.Replace(goodAnswer, "RTP/SAVP", "udptl", 1), media},
		"no pcmu":         {strings.Replace(goodAnswer, "RTP/SAVP 0 96", "RTP/SAVP 8 96", 1), media},
		"refused stream":  {strings.Replace(goodAnswer, "m=audio 30000", "m=audio 0", 1), media},
		"no crypto":       {strings.Replace(goodAnswer, "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n", "", 1), srtp},
		"other suite":     {strings.Replace(goodAnswer, "AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32", 1), srtp},
		"no connection":   {strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10\r\n", "", 1), media},
		"short c line":    {strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10", "c=IN", 1), media},
		"ipv6":            {strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10", "c=IN IP6 2001:db8::1", 1), media},
		"hold address":    {strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10", "c=IN IP4 0.0.0.0", 1), media},
		"two streams":     {goodAnswer + "m=audio 30002 RTP/SAVP 0\r\n", media},
		"video only":      {strings.Replace(goodAnswer, "m=audio", "m=video", 1), media},
		"short m line":    {strings.Replace(goodAnswer, "m=audio 30000 RTP/SAVP 0 96", "m=audio 30000", 1), media},
		"port not a port": {strings.Replace(goodAnswer, "m=audio 30000", "m=audio x", 1), media},
	}
	for name, c := range cases {
		_, refused := checkAnswer([]byte(c[0]))
		if refused == nil || refused.reason != c[1] || refused.detail == "" {
			t.Errorf("%s: %+v, want %s", name, refused, c[1])
		}
	}
	if _, refused := checkAnswer([]byte(strings.Replace(goodAnswer, "RTP/SAVP 0 96", "RTP/SAVP 8 96", 1))); refused.detail != "the carrier's answer offers no PCMU audio" {
		t.Fatalf("detail %q", refused.detail)
	}
	// The encryption comes before PCMU: a bad key with no PCMU is the key's.
	mkiNoPCMU := strings.Replace(strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz|1:4", 1), "RTP/SAVP 0 96", "RTP/SAVP 8 96", 1)
	if _, refused := checkAnswer([]byte(mkiNoPCMU)); refused == nil || refused.reason != "srtp_not_agreed" {
		t.Fatalf("an MKI with no PCMU: %+v", refused)
	}
}

func TestCryptoForLibrary(t *testing.T) {
	lifetime := strings.Replace(goodAnswer, "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz", "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^31", 1)
	out, refused := cryptoForLibrary([]byte(lifetime))
	if refused != nil || !strings.Contains(string(out), "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n") || strings.Contains(string(out), "2^31") {
		t.Fatalf("%q %+v", out, refused)
	}
	extra := strings.Replace(goodAnswer, "a=crypto:1", "a=crypto:2 AEAD_AES_256_GCM inline:AAAA\r\na=crypto:1", 1)
	if out, refused := cryptoForLibrary([]byte(extra)); refused != nil || strings.Contains(string(out), "AEAD") {
		t.Fatalf("another suite kept: %q %+v", out, refused)
	}
	bad := map[string]string{
		"mki":            strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz|2^31|1:4", 1),
		"bad param":      strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz|x", 1),
		"kdr":            strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz KDR=24", 1),
		"unencrypted":    strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz UNENCRYPTED_SRTP", 1),
		"other tag":      strings.Replace(goodAnswer, "a=crypto:1", "a=crypto:7", 1),
		"not inline key": strings.Replace(goodAnswer, "inline:", "uri:", 1),
		"short key":      strings.Replace(goodAnswer, "WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz", "AAAA", 1),
		"key not base64": strings.Replace(goodAnswer, "WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz", "!!!!", 1),
	}
	for name, sdp := range bad {
		if _, r := cryptoForLibrary([]byte(sdp)); r == nil || r.reason != "srtp_not_agreed" {
			t.Errorf("%s: %+v", name, r)
		}
	}
	srtcp := strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz UNENCRYPTED_SRTCP", 1)
	if _, r := cryptoForLibrary([]byte(srtcp)); r != nil {
		t.Fatalf("an SRTCP-only parameter refused: %+v", r)
	}
}

func TestWithOriginNamesTheAdvertisedAddress(t *testing.T) {
	offer := []byte("v=0\r\no=- 123 123 IN IP4 10.0.0.5\r\ns=Sip Go Media\r\nc=IN IP4 203.0.113.9\r\n")
	got := string(withOrigin(offer, netip.MustParseAddr("203.0.113.9")))
	if got != "v=0\r\no=- 123 123 IN IP4 203.0.113.9\r\ns=Sip Go Media\r\nc=IN IP4 203.0.113.9\r\n" {
		t.Fatalf("%q", got)
	}
}

func testLeg() *leg {
	return newLeg("sip.example.net", 5061, "+12125550100", "+14155550100", "owner-connection", netip.MustParseAddrPort("192.0.2.20:50123"))
}

// The first INVITE names the connection in its Contact and the caller in
// From, over TLS on the one connection.
func TestInviteHeaders(t *testing.T) {
	l := testLeg()
	inv, branch := l.invite([]byte("v=0\r\n"), nil)
	text := inv.String()
	for _, want := range []string{
		"INVITE sip:+12125550100@sip.example.net SIP/2.0\r\n",
		"Via: SIP/2.0/TLS 192.0.2.20:50123;branch=" + branch + ";rport\r\n",
		"From: <sip:+14155550100@sip.example.net>;tag=" + l.fromTag + "\r\n",
		"To: <sip:+12125550100@sip.example.net>\r\n",
		"Contact: <sip:owner-connection@192.0.2.20:50123;transport=tls>\r\n",
		"CSeq: 1 INVITE\r\n",
		"Call-ID: " + l.callID + "\r\n",
		"Content-Type: application/sdp\r\n",
		"Content-Length: 5\r\n",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("INVITE lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "Authorization") || !strings.HasPrefix(branch, "z9hG4bK") || len(l.callID) != 32 {
		t.Fatalf("INVITE:\n%s", text)
	}
	// A port other than 5061 is named.
	other := newLeg("127.0.0.1", 15061, "+12125550100", "+14155550100", "u", netip.MustParseAddrPort("127.0.0.1:1"))
	if inv, _ := other.invite(nil, nil); inv.Recipient.String() != "sip:+12125550100@127.0.0.1:15061" {
		t.Fatalf("request URI %s", inv.Recipient.String())
	}
}

func parseResponse(t *testing.T, text string) *sip.Response {
	t.Helper()
	msg, err := sip.ParseMessage([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return msg.(*sip.Response)
}

func TestAckCancelAndByeFollowRFC3261(t *testing.T) {
	l := testLeg()
	inv, branch := l.invite([]byte("v=0\r\n"), nil)
	res407 := parseResponse(t, "SIP/2.0 407 Proxy Authentication Required\r\nVia: SIP/2.0/TLS 192.0.2.20:50123;branch="+branch+"\r\n"+
		"From: <sip:+14155550100@sip.example.net>;tag="+l.fromTag+"\r\nTo: <sip:+12125550100@sip.example.net>;tag=abc\r\n"+
		"Call-ID: "+l.callID+"\r\nCSeq: 1 INVITE\r\nContent-Length: 0\r\n\r\n")
	ack := l.ackFinal(inv, res407).String()
	for _, want := range []string{"ACK sip:+12125550100@sip.example.net SIP/2.0", "branch=" + branch, "To: <sip:+12125550100@sip.example.net>;tag=abc", "CSeq: 1 ACK"} {
		if !strings.Contains(ack, want) {
			t.Fatalf("ACK for non-2xx lacks %q:\n%s", want, ack)
		}
	}
	cancel := l.cancel(inv).String()
	for _, want := range []string{"CANCEL sip:+12125550100@sip.example.net SIP/2.0", "branch=" + branch, "CSeq: 1 CANCEL", "To: <sip:+12125550100@sip.example.net>\r\n"} {
		if !strings.Contains(cancel, want) {
			t.Fatalf("CANCEL lacks %q:\n%s", want, cancel)
		}
	}
	ok := parseResponse(t, "SIP/2.0 200 OK\r\nVia: SIP/2.0/TLS 192.0.2.20:50123;branch="+branch+"\r\n"+
		"Record-Route: <sip:proxy1.example.net;lr>\r\nRecord-Route: <sip:proxy2.example.net;lr>\r\n"+
		"From: <sip:+14155550100@sip.example.net>;tag="+l.fromTag+"\r\nTo: <sip:+12125550100@sip.example.net>;tag=xyz\r\n"+
		"Call-ID: "+l.callID+"\r\nCSeq: 1 INVITE\r\nContact: <sip:b2bua@198.51.100.4:5061;transport=tls>\r\nContent-Length: 0\r\n\r\n")
	d := newDialog(l, ok)
	ack2 := l.ack(d).String()
	bye, byeBranch := l.bye(d)
	byeText := bye.String()
	for _, msg := range []string{ack2, byeText} {
		for _, want := range []string{"sip:b2bua@198.51.100.4:5061;transport=tls SIP/2.0", "To: <sip:+12125550100@sip.example.net>;tag=xyz"} {
			if !strings.Contains(msg, want) {
				t.Fatalf("lacks %q:\n%s", want, msg)
			}
		}
		// The route set is the Record-Route reversed.
		if strings.Index(msg, "proxy2.example.net") > strings.Index(msg, "proxy1.example.net") || !strings.Contains(msg, "Route: <sip:proxy2.example.net;lr>") {
			t.Fatalf("route set:\n%s", msg)
		}
	}
	if !strings.Contains(ack2, "CSeq: 1 ACK") || strings.Contains(ack2, "branch="+branch) || !strings.Contains(byeText, "CSeq: 2 BYE") || byeBranch == branch {
		t.Fatalf("ACK:\n%s\nBYE:\n%s", ack2, byeText)
	}
}

func TestCredentialsAnswerTheChallenge(t *testing.T) {
	l := testLeg()
	inv, _ := l.invite([]byte("v=0\r\n"), nil)
	res := parseResponse(t, "SIP/2.0 407 Proxy Authentication Required\r\nVia: SIP/2.0/TLS x;branch=z9hG4bKx\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:c@d>;tag=2\r\nCall-ID: x\r\nCSeq: 1 INVITE\r\n"+
		"Proxy-Authenticate: Digest realm=\"sip.example.net\", nonce=\"abc123\", algorithm=MD5, qop=\"auth\"\r\nContent-Length: 0\r\n\r\n")
	h, err := credentials(inv, res, "owner-connection", "invented-password")
	if err != nil {
		t.Fatal(err)
	}
	if h.Name() != "Proxy-Authorization" {
		t.Fatalf("header %s", h.Name())
	}
	cred, err := digest.ParseCredentials(h.Value())
	if err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string { b := md5.Sum([]byte(s)); return hex.EncodeToString(b[:]) }
	ha1 := sum("owner-connection:sip.example.net:invented-password")
	ha2 := sum("INVITE:sip:+12125550100@sip.example.net")
	want := sum(fmt.Sprintf("%s:abc123:%08x:%s:auth:%s", ha1, cred.Nc, cred.Cnonce, ha2))
	if cred.Response != want || cred.URI != "sip:+12125550100@sip.example.net" || cred.Username != "owner-connection" {
		t.Fatalf("credentials %+v", cred)
	}
	// A 401 answers with Authorization.
	res.StatusCode = 401
	res.RemoveHeader("Proxy-Authenticate")
	res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="r", nonce="n"`))
	if h, err := credentials(inv, res, "u", "p"); err != nil || h.Name() != "Authorization" {
		t.Fatalf("%v %v", h, err)
	}
	res.RemoveHeader("WWW-Authenticate")
	if _, err := credentials(inv, res, "u", "p"); err == nil {
		t.Fatal("answered a 401 with no challenge")
	}
	res.AppendHeader(sip.NewHeader("WWW-Authenticate", `Digest realm="r", nonce="n", algorithm=SHA-1024`))
	if _, err := credentials(inv, res, "u", "p"); err == nil {
		t.Fatal("answered an unknown algorithm")
	}
}

func TestDetailIsThePhraseThenReasonAndWarning(t *testing.T) {
	res := parseResponse(t, "SIP/2.0 480 Temporarily Unavailable\r\nVia: SIP/2.0/TLS x;branch=z9hG4bKx\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:c@d>;tag=2\r\nCall-ID: x\r\nCSeq: 1 INVITE\r\n"+
		"Reason: Q.850;cause=18\r\nWarning: 399 example.net \"no answer\"\r\nContent-Length: 0\r\n\r\n")
	if got := detail(res); got != `Temporarily Unavailable; Reason: Q.850;cause=18; Warning: 399 example.net "no answer"` {
		t.Fatalf("%q", got)
	}
}

func TestTelephoneEventPayloadTypes(t *testing.T) {
	for attr, want := range map[string]int{
		"rtpmap:101 telephone-event/8000": 101,
		"rtpmap:96 TELEPHONE-EVENT/8000":  96,
		"rtpmap:97 telephone-event/16000": -1,
		"rtpmap:13 telephone-event/8000":  -1,
		"rtpmap:x telephone-event/8000":   -1,
		"fmtp:101 0-16":                   -1,
	} {
		pt, ok := telephoneEvent(attr)
		if (want < 0 && ok) || (want >= 0 && (!ok || pt != want)) {
			t.Errorf("%q: %d %v", attr, pt, ok)
		}
	}
}

// Any username the credentials rule allows: escaped in the Contact, quoted
// SIP's way in the header, and the digest computed on it as it is.
func TestUnusualUsernamesAreEscapedAndQuoted(t *testing.T) {
	username := "an \"odd\" user\\name\t@sip;x?y/z%é\x01"
	if got := escapeUser(username); got != "an%20%22odd%22%20user%5Cname%09%40sip%3Bx%3Fy%2Fz%25%C3%A9%01" {
		t.Fatalf("escaped %q", got)
	}
	if got := escapeUser("owner-connection_1.(a)!~*'&=+$,"); got != "owner-connection_1.(a)!~*'&=+$," {
		t.Fatalf("plain name escaped: %q", got)
	}
	if got := quoteString("a\"b\\c\td\x01é"); got != "\"a\\\"b\\\\c\\\td\\\x01é\"" {
		t.Fatalf("quoted %q", got)
	}
	l := newLeg("sip.example.net", 5061, "+12125550100", "+14155550100", username, netip.MustParseAddrPort("192.0.2.20:50123"))
	inv, _ := l.invite([]byte("v=0\r\n"), nil)
	if !strings.Contains(inv.String(), "Contact: <sip:"+escapeUser(username)+"@192.0.2.20:50123;transport=tls>\r\n") {
		t.Fatalf("contact:\n%s", inv.String())
	}
	res := parseResponse(t, "SIP/2.0 407 Proxy Authentication Required\r\nVia: SIP/2.0/TLS x;branch=z9hG4bKx\r\nFrom: <sip:a@b>;tag=1\r\nTo: <sip:c@d>;tag=2\r\nCall-ID: x\r\nCSeq: 1 INVITE\r\n"+
		"Proxy-Authenticate: Digest realm=\"sip.example.net\", nonce=\"abc123\", opaque=\"o\\\"q\", algorithm=MD5, qop=\"auth\"\r\nContent-Length: 0\r\n\r\n")
	password := strings.Repeat("p\"\\é ", 800)
	h, err := credentials(inv, res, username, password)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := digest.ParseCredentials(h.Value())
	if err != nil {
		t.Fatal(err)
	}
	sum := func(s string) string { b := md5.Sum([]byte(s)); return hex.EncodeToString(b[:]) }
	ha1 := sum(username + ":sip.example.net:" + password)
	ha2 := sum("INVITE:sip:+12125550100@sip.example.net")
	want := sum(fmt.Sprintf("%s:abc123:%08x:%s:auth:%s", ha1, cred.Nc, cred.Cnonce, ha2))
	if cred.Username != username || cred.Opaque != "o\"q" || cred.Response != want {
		t.Fatalf("read back %+v", cred)
	}
	if strings.ContainsAny(h.Value(), "\r\n") {
		t.Fatal("a line break in the header")
	}
}

// trying's call_id is the Call-ID: 1 to 255 bytes of printable ASCII with
// no space, which the engine refuses otherwise. Every call's is.
func TestCallIDIsPrintableASCIIWithNoSpace(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 1000; i++ {
		l := testLeg()
		id := l.callID
		if len(id) < 1 || len(id) > 255 || seen[id] {
			t.Fatalf("call id %q: %d bytes, repeated %v", id, len(id), seen[id])
		}
		seen[id] = true
		for j := 0; j < len(id); j++ {
			if id[j] < 0x21 || id[j] > 0x7e {
				t.Fatalf("call id %q has byte %#x", id, id[j])
			}
		}
		if inv, _ := l.invite(nil, nil); inv.CallID().Value() != id {
			t.Fatalf("the INVITE's Call-ID %q is not %q", inv.CallID().Value(), id)
		}
	}
}
