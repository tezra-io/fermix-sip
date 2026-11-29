package sipcall

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/tezra-io/fermix-sip/internal/call"
)

// srtpSuite is the one SDES suite offered and accepted.
const srtpSuite = "AES_CM_128_HMAC_SHA1_80"

// refusal is why the helper cannot carry an answer: the failed reason
// (srtp_not_agreed for the encryption, media_not_agreed for anything else)
// and its words for failed's detail.
type refusal struct {
	reason string
	detail string
}

func mediaRefusal(detail string) *refusal {
	return &refusal{reason: call.ReasonMediaNotAgreed, detail: detail}
}

func srtpRefusal(detail string) *refusal {
	return &refusal{reason: call.ReasonSRTPNotAgreed, detail: detail}
}

// answerInfo is what the helper reads from the carrier's SDP answer besides
// what the media library applies.
type answerInfo struct {
	// eventPT is telephone-event/8000's payload type, or -1.
	eventPT   int
	direction string
	// library is the answer with its key line in the form the media
	// library reads (cryptoForLibrary).
	library []byte
}

// checkAnswer holds the carrier's answer to the one media this helper
// carries: a single audio stream, RTP/SAVP with an AES_CM_128_HMAC_SHA1_80
// key, PCMU among its formats, and an IPv4 address. The answer's own
// telephone-event payload type is used for keys, never an assumed one.
// The refusal names the first thing missing: a usable audio stream, then
// its encryption, then PCMU and an IPv4 address.
func checkAnswer(body []byte) (info answerInfo, refused *refusal) {
	info.eventPT = -1
	info.direction = "sendrecv"
	if len(body) == 0 {
		return info, mediaRefusal("the carrier's answer carries no SDP")
	}
	var media, conns, attrs []string
	for _, raw := range strings.Split(string(body), "\n") {
		line := strings.TrimRight(raw, "\r")
		if len(line) < 2 || line[1] != '=' {
			continue
		}
		switch line[0] {
		case 'm':
			media = append(media, line[2:])
		case 'c':
			conns = append(conns, line[2:])
		case 'a':
			attrs = append(attrs, line[2:])
		}
	}
	if len(media) != 1 {
		return info, mediaRefusal(fmt.Sprintf("the carrier's answer has %d media streams, not one audio stream", len(media)))
	}
	fields := strings.Fields(media[0])
	if len(fields) < 4 || fields[0] != "audio" {
		return info, mediaRefusal("the carrier's answer has no audio stream")
	}
	if fields[1] == "0" {
		return info, mediaRefusal("the carrier refused the audio stream")
	}
	if port, err := strconv.Atoi(fields[1]); err != nil || port < 1 || port > 65535 {
		return info, mediaRefusal("the carrier's audio port is not a port")
	}
	switch proto := fields[2]; {
	case proto == "RTP/SAVP":
	case strings.Contains(proto, "RTP"):
		// An RTP profile other than the one offered: plain RTP, or keys
		// agreed another way.
		return info, srtpRefusal("the carrier answered " + proto + ", not encrypted audio (RTP/SAVP)")
	default:
		return info, mediaRefusal("the carrier answered a " + proto + " stream, not RTP")
	}
	lib, refused := cryptoForLibrary(body)
	if refused != nil {
		return info, refused
	}
	info.library = lib
	formats := fields[3:]
	if !slices.Contains(formats, "0") {
		return info, mediaRefusal("the carrier's answer offers no PCMU audio")
	}
	if len(conns) == 0 {
		return info, mediaRefusal("the carrier's answer names no address for its audio")
	}
	c := strings.Fields(conns[len(conns)-1])
	if len(c) != 3 || c[0] != "IN" || c[1] != "IP4" {
		return info, mediaRefusal("the carrier's answer names no IPv4 address for its audio")
	}
	if addr, err := netip.ParseAddr(c[2]); err != nil || !addr.Is4() || addr.IsUnspecified() {
		return info, mediaRefusal("the carrier's answer names no IPv4 address for its audio")
	}
	for _, a := range attrs {
		switch a {
		case "sendrecv", "sendonly", "recvonly", "inactive":
			info.direction = a
		}
		pt, ok := telephoneEvent(a)
		if ok && slices.Contains(formats, strconv.Itoa(pt)) {
			info.eventPT = pt
		}
	}
	return info, nil
}

// cryptoForLibrary rewrites the answer's AES_CM_128_HMAC_SHA1_80 key line
// to the bare form the media library reads: tag, suite, inline key. A key
// lifetime is dropped (the call is far shorter than any lifetime); an MKI,
// or a session parameter that changes SRTP itself, cannot be carried and
// is refused. Lines for other suites are dropped. The tag must be the
// offer's, 1, and the key 30 bytes. Every refusal is the encryption's.
func cryptoForLibrary(body []byte) ([]byte, *refusal) {
	lines := strings.Split(string(body), "\n")
	out := make([]string, 0, len(lines))
	found := false
	for _, raw := range lines {
		line := strings.TrimRight(raw, "\r")
		rest, ok := strings.CutPrefix(line, "a=crypto:")
		if !ok {
			out = append(out, line)
			continue
		}
		f := strings.Fields(rest)
		if len(f) < 3 || f[1] != srtpSuite {
			continue
		}
		if found {
			continue
		}
		if f[0] != "1" {
			return nil, srtpRefusal("the carrier's key answers a crypto tag this helper did not offer")
		}
		keyParams, ok := strings.CutPrefix(f[2], "inline:")
		if !ok {
			return nil, srtpRefusal("the carrier's key is not an inline key")
		}
		parts := strings.Split(keyParams, "|")
		if key, err := base64.StdEncoding.DecodeString(parts[0]); err != nil || len(key) != 30 {
			return nil, srtpRefusal("the carrier's key is not a 30-byte " + srtpSuite + " key")
		}
		for _, p := range parts[1:] {
			if strings.Contains(p, ":") {
				return nil, srtpRefusal("the carrier's key uses an MKI, which this helper does not carry")
			}
			if !isLifetime(p) {
				return nil, srtpRefusal("the carrier's key has parameters this helper does not read")
			}
		}
		for _, param := range f[3:] {
			if param != "UNENCRYPTED_SRTCP" && param != "UNAUTHENTICATED_SRTCP" {
				return nil, srtpRefusal("the carrier's key asks for SRTP options this helper does not support")
			}
		}
		found = true
		out = append(out, "a=crypto:1 "+srtpSuite+" inline:"+parts[0])
	}
	if !found {
		return nil, srtpRefusal("the carrier's answer has no " + srtpSuite + " key")
	}
	return []byte(strings.TrimRight(strings.Join(out, "\r\n"), "\r\n") + "\r\n"), nil
}

// isLifetime reads an SDES key lifetime: a decimal count or 2^n.
func isLifetime(s string) bool {
	if n, ok := strings.CutPrefix(s, "2^"); ok {
		s = n
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil && s != ""
}

// telephoneEvent reads "rtpmap:<pt> telephone-event/8000".
func telephoneEvent(attr string) (int, bool) {
	rest, ok := strings.CutPrefix(attr, "rtpmap:")
	if !ok {
		return 0, false
	}
	ptText, encoding, ok := strings.Cut(rest, " ")
	if !ok || !strings.EqualFold(strings.TrimSpace(encoding), "telephone-event/8000") {
		return 0, false
	}
	pt, err := strconv.Atoi(ptText)
	if err != nil || pt < 96 || pt > 127 {
		return 0, false
	}
	return pt, true
}

// withOrigin names addr in the offer's origin line, as its connection line
// already does, so no private address is left in the SDP when the public
// one is advertised.
func withOrigin(sdp []byte, addr netip.Addr) []byte {
	lines := bytes.Split(sdp, []byte("\r\n"))
	for i, line := range lines {
		if !bytes.HasPrefix(line, []byte("o=")) {
			continue
		}
		f := strings.Fields(string(line[2:]))
		if len(f) == 6 {
			f[5] = addr.String()
			lines[i] = []byte("o=" + strings.Join(f, " "))
		}
		break
	}
	return bytes.Join(lines, []byte("\r\n"))
}
