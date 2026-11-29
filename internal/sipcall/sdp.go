package sipcall

import (
	"bytes"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// srtpSuite is the one SDES suite offered and accepted.
const srtpSuite = "AES_CM_128_HMAC_SHA1_80"

// answerInfo is what the helper reads from the carrier's SDP answer besides
// what the media library applies.
type answerInfo struct {
	// eventPT is telephone-event/8000's payload type, or -1.
	eventPT   int
	direction string
}

// checkAnswer holds the carrier's answer to the one media this helper
// carries: a single audio stream, RTP/SAVP with an AES_CM_128_HMAC_SHA1_80
// key, PCMU among its formats, and an IPv4 address. The answer's own
// telephone-event payload type is used for keys, never an assumed one.
// problem names the first thing missing, for failed's detail.
func checkAnswer(body []byte) (info answerInfo, problem string) {
	info.eventPT = -1
	info.direction = "sendrecv"
	if len(body) == 0 {
		return info, "the carrier's answer carries no SDP"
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
		return info, fmt.Sprintf("the carrier's answer has %d media streams, not one audio stream", len(media))
	}
	fields := strings.Fields(media[0])
	if len(fields) < 4 || fields[0] != "audio" {
		return info, "the carrier's answer has no audio stream"
	}
	if fields[1] == "0" {
		return info, "the carrier refused the audio stream"
	}
	if port, err := strconv.Atoi(fields[1]); err != nil || port < 1 || port > 65535 {
		return info, "the carrier's audio port is not a port"
	}
	if fields[2] != "RTP/SAVP" {
		return info, "the carrier answered " + fields[2] + ", not encrypted audio (RTP/SAVP)"
	}
	formats := fields[3:]
	if !slices.Contains(formats, "0") {
		return info, "the carrier's answer does not include PCMU"
	}
	if !hasCrypto(attrs) {
		return info, "the carrier's answer has no " + srtpSuite + " key"
	}
	if len(conns) == 0 {
		return info, "the carrier's answer names no address for its audio"
	}
	c := strings.Fields(conns[len(conns)-1])
	if len(c) != 3 || c[0] != "IN" || c[1] != "IP4" {
		return info, "the carrier's answer names no IPv4 address for its audio"
	}
	if addr, err := netip.ParseAddr(c[2]); err != nil || !addr.Is4() || addr.IsUnspecified() {
		return info, "the carrier's answer names no IPv4 address for its audio"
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
	return info, ""
}

func hasCrypto(attrs []string) bool {
	for _, a := range attrs {
		if f := strings.Fields(a); len(f) >= 2 && strings.HasPrefix(f[0], "crypto:") && f[1] == srtpSuite {
			return true
		}
	}
	return false
}

// cryptoForLibrary rewrites the answer's AES_CM_128_HMAC_SHA1_80 key line
// to the bare form the media library reads: tag, suite, inline key. A key
// lifetime is dropped (the call is far shorter than any lifetime); an MKI,
// or a session parameter that changes SRTP itself, cannot be carried and
// is refused. Lines for other suites are dropped. The tag must be the
// offer's, 1.
func cryptoForLibrary(body []byte) ([]byte, string) {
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
			return nil, "the carrier's key answers a crypto tag this helper did not offer"
		}
		keyParams, ok := strings.CutPrefix(f[2], "inline:")
		if !ok {
			return nil, "the carrier's key is not an inline key"
		}
		parts := strings.Split(keyParams, "|")
		for _, p := range parts[1:] {
			if strings.Contains(p, ":") {
				return nil, "the carrier's key uses an MKI, which this helper does not carry"
			}
			if !isLifetime(p) {
				return nil, "the carrier's key has parameters this helper does not read"
			}
		}
		for _, param := range f[3:] {
			if param != "UNENCRYPTED_SRTCP" && param != "UNAUTHENTICATED_SRTCP" {
				return nil, "the carrier's key asks for SRTP options this helper does not support"
			}
		}
		found = true
		out = append(out, "a=crypto:1 "+srtpSuite+" inline:"+parts[0])
	}
	if !found {
		return nil, "the carrier's answer has no " + srtpSuite + " key"
	}
	return []byte(strings.TrimRight(strings.Join(out, "\r\n"), "\r\n") + "\r\n"), ""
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
