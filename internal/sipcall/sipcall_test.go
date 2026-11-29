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
	info, problem := checkAnswer([]byte(goodAnswer))
	if problem != "" || info.eventPT != 96 || info.direction != "sendrecv" {
		t.Fatalf("%+v %q", info, problem)
	}
	noEvent := strings.Replace(strings.Replace(goodAnswer, " 0 96", " 0", 1), "a=rtpmap:96 telephone-event/8000\r\n", "", 1)
	if info, problem := checkAnswer([]byte(noEvent)); problem != "" || info.eventPT != -1 {
		t.Fatalf("no event: %+v %q", info, problem)
	}
	// A telephone-event rtpmap for a format the m= line does not list is not used.
	unlisted := strings.Replace(goodAnswer, " 0 96", " 0", 1)
	if info, _ := checkAnswer([]byte(unlisted)); info.eventPT != -1 {
		t.Fatalf("unlisted event payload type used: %d", info.eventPT)
	}
}

func TestCheckAnswerRefusesWhatIsNotEncryptedPCMU(t *testing.T) {
	cases := map[string]string{
		"empty":           "",
		"plain rtp":       strings.Replace(goodAnswer, "RTP/SAVP", "RTP/AVP", 1),
		"dtls":            strings.Replace(goodAnswer, "RTP/SAVP", "UDP/TLS/RTP/SAVP", 1),
		"no pcmu":         strings.Replace(goodAnswer, "RTP/SAVP 0 96", "RTP/SAVP 8 96", 1),
		"refused stream":  strings.Replace(goodAnswer, "m=audio 30000", "m=audio 0", 1),
		"no crypto":       strings.Replace(goodAnswer, "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n", "", 1),
		"other suite":     strings.Replace(goodAnswer, "AES_CM_128_HMAC_SHA1_80", "AES_CM_128_HMAC_SHA1_32", 1),
		"no connection":   strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10\r\n", "", 1),
		"short c line":    strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10", "c=IN", 1),
		"ipv6":            strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10", "c=IN IP6 2001:db8::1", 1),
		"hold address":    strings.Replace(goodAnswer, "c=IN IP4 192.0.2.10", "c=IN IP4 0.0.0.0", 1),
		"two streams":     goodAnswer + "m=audio 30002 RTP/SAVP 0\r\n",
		"video only":      strings.Replace(goodAnswer, "m=audio", "m=video", 1),
		"short m line":    strings.Replace(goodAnswer, "m=audio 30000 RTP/SAVP 0 96", "m=audio 30000", 1),
		"port not a port": strings.Replace(goodAnswer, "m=audio 30000", "m=audio x", 1),
	}
	for name, sdp := range cases {
		if _, problem := checkAnswer([]byte(sdp)); problem == "" {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCryptoForLibrary(t *testing.T) {
	lifetime := strings.Replace(goodAnswer, "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz", "inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz|2^31", 1)
	out, problem := cryptoForLibrary([]byte(lifetime))
	if problem != "" || !strings.Contains(string(out), "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n") || strings.Contains(string(out), "2^31") {
		t.Fatalf("%q %q", out, problem)
	}
	extra := strings.Replace(goodAnswer, "a=crypto:1", "a=crypto:2 AEAD_AES_256_GCM inline:AAAA\r\na=crypto:1", 1)
	if out, problem := cryptoForLibrary([]byte(extra)); problem != "" || strings.Contains(string(out), "AEAD") {
		t.Fatalf("another suite kept: %q %q", out, problem)
	}
	refused := map[string]string{
		"mki":            strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz|2^31|1:4", 1),
		"bad param":      strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz|x", 1),
		"kdr":            strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz KDR=24", 1),
		"unencrypted":    strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz UNENCRYPTED_SRTP", 1),
		"other tag":      strings.Replace(goodAnswer, "a=crypto:1", "a=crypto:7", 1),
		"not inline key": strings.Replace(goodAnswer, "inline:", "uri:", 1),
	}
	for name, sdp := range refused {
		if _, problem := cryptoForLibrary([]byte(sdp)); problem == "" {
			t.Errorf("%s: accepted", name)
		}
	}
	srtcp := strings.Replace(goodAnswer, "CnVubGVz", "CnVubGVz UNENCRYPTED_SRTCP", 1)
	if _, problem := cryptoForLibrary([]byte(srtcp)); problem != "" {
		t.Fatalf("an SRTCP-only parameter refused: %s", problem)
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
