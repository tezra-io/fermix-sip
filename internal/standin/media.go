package standin

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pion/rtp"
	"github.com/pion/srtp/v3"
)

// offer is what the stand-in reads from the helper's SDP offer.
type offer struct {
	addr      *net.UDPAddr
	proto     string
	formats   []string
	key       string // base64 SDES key for AES_CM_128_HMAC_SHA1_80
	cryptoTag string
	eventPT   int
	ptime     string
	origin    string
	conn      string
}

func parseOffer(sdp string) (offer, error) {
	var o offer
	o.eventPT = -1
	var ip net.IP
	port := 0
	for _, raw := range strings.Split(sdp, "\n") {
		line := strings.TrimRight(raw, "\r")
		switch {
		case strings.HasPrefix(line, "o="):
			if f := strings.Fields(line[2:]); len(f) == 6 {
				o.origin = f[5]
			}
		case strings.HasPrefix(line, "c="):
			f := strings.Fields(line[2:])
			if len(f) == 3 {
				o.conn = f[2]
				ip = net.ParseIP(f[2])
			}
		case strings.HasPrefix(line, "m=audio "):
			f := strings.Fields(line[2:])
			if len(f) >= 4 {
				port, _ = strconv.Atoi(f[1])
				o.proto = f[2]
				o.formats = f[3:]
			}
		case strings.HasPrefix(line, "a=crypto:"):
			f := strings.Fields(line[len("a=crypto:"):])
			if len(f) >= 3 && f[1] == "AES_CM_128_HMAC_SHA1_80" {
				o.cryptoTag = f[0]
				o.key = strings.TrimPrefix(f[2], "inline:")
			}
		case strings.HasPrefix(line, "a=rtpmap:"):
			pt, enc, _ := strings.Cut(line[len("a=rtpmap:"):], " ")
			if strings.EqualFold(enc, "telephone-event/8000") {
				o.eventPT, _ = strconv.Atoi(pt)
			}
		case strings.HasPrefix(line, "a=ptime:"):
			o.ptime = line[len("a=ptime:"):]
		}
	}
	if ip == nil || port == 0 {
		return o, errors.New("no audio address in the offer")
	}
	o.addr = &net.UDPAddr{IP: ip, Port: port}
	return o, nil
}

// acceptable holds the offer to what the stand-in negotiates: RTP/SAVP with
// an AES_CM_128_HMAC_SHA1_80 key, PCMU, telephone-event, 20 ms packets.
func (o offer) acceptable() error {
	switch {
	case o.proto != "RTP/SAVP":
		return fmt.Errorf("profile %s", o.proto)
	case o.key == "":
		return errors.New("no AES_CM_128_HMAC_SHA1_80 key")
	case !contains(o.formats, "0"):
		return errors.New("no PCMU")
	case o.eventPT < 0 || !contains(o.formats, strconv.Itoa(o.eventPT)):
		return errors.New("no telephone-event")
	case o.ptime != "20":
		return fmt.Errorf("ptime %q", o.ptime)
	}
	return nil
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func srtpContext(inline string) (*srtp.Context, error) {
	keySalt, err := base64.StdEncoding.DecodeString(inline)
	if err != nil || len(keySalt) != 30 {
		return nil, errors.New("not a 30-byte SDES key")
	}
	return srtp.CreateContext(keySalt[:16], keySalt[16:], srtp.ProtectionProfileAes128CmHmacSha1_80)
}

func newInlineKey() string {
	b := make([]byte, 30)
	_, _ = rand.Read(b)
	return base64.StdEncoding.EncodeToString(b)
}

// carrierMedia is the stand-in's side of the call's audio.
type carrierMedia struct {
	conn    *net.UDPConn
	remote  *net.UDPAddr
	latch   bool
	recv    *srtp.Context // the helper's key
	send    *srtp.Context // the stand-in's key
	eventPT int
	script  Script
	rec     *recorder

	mu      sync.Mutex
	latched *net.UDPAddr
	echo    [][]byte
	sending bool

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

func newCarrierMedia(o offer, ourKey string, script Script, rec *recorder) (*carrierMedia, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, err
	}
	// Events arrive on the payload type the stand-in's answer named.
	eventPT := o.eventPT
	if script.EventPT != 0 {
		eventPT = script.EventPT
	}
	m := &carrierMedia{conn: conn, remote: o.addr, latch: script.LatchMedia, eventPT: eventPT, script: script, rec: rec, stop: make(chan struct{})}
	if !script.PlainRTP {
		if m.recv, err = srtpContext(o.key); err != nil {
			conn.Close()
			return nil, fmt.Errorf("the helper's key: %w", err)
		}
		if m.send, err = srtpContext(ourKey); err != nil {
			conn.Close()
			return nil, err
		}
	}
	return m, nil
}

func (m *carrierMedia) port() int { return m.conn.LocalAddr().(*net.UDPAddr).Port }

func (m *carrierMedia) startReceiving() {
	m.wg.Add(1)
	go m.receive()
}

// startSending starts the stand-in's audio once.
func (m *carrierMedia) startSending() {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.sending || m.script.NoMedia {
		return
	}
	m.sending = true
	select {
	case <-m.stop:
		return
	default:
	}
	m.wg.Add(1)
	go m.sendLoop()
}

func (m *carrierMedia) close() {
	m.mu.Lock()
	m.stopOnce.Do(func() { close(m.stop) })
	m.mu.Unlock()
	m.conn.Close()
	m.wg.Wait()
}

func (m *carrierMedia) receive() {
	defer m.wg.Done()
	buf := make([]byte, 1500)
	out := make([]byte, 1500)
	for {
		n, from, err := m.conn.ReadFromUDP(buf)
		if err != nil {
			return
		}
		data := buf[:n]
		var hdr rtp.Header
		if m.recv != nil {
			data, err = m.recv.DecryptRTP(out, buf[:n], &hdr)
			if err != nil {
				m.rec.update(func(r *Record) { r.BadPackets++ })
				continue
			}
		}
		var pkt rtp.Packet
		if err := pkt.Unmarshal(data); err != nil {
			m.rec.update(func(r *Record) { r.BadPackets++ })
			continue
		}
		m.mu.Lock()
		if m.latch && m.latched == nil {
			m.latched = from
		}
		m.mu.Unlock()
		payload := append([]byte(nil), pkt.Payload...)
		m.rec.update(func(r *Record) {
			r.Packets++
			src := from.String()
			if len(r.MediaSources) == 0 || r.MediaSources[len(r.MediaSources)-1] != src {
				r.MediaSources = append(r.MediaSources, src)
			}
			switch {
			case pkt.PayloadType == 0:
				r.Frames = append(r.Frames, payload)
			case int(pkt.PayloadType) == m.eventPT && len(payload) >= 4:
				r.DTMF = append(r.DTMF, DTMF{
					PayloadType: pkt.PayloadType, Event: payload[0], End: payload[1]&0x80 != 0,
					Duration: binary.BigEndian.Uint16(payload[2:]), Timestamp: pkt.Timestamp, Marker: pkt.Marker,
				})
			}
		})
		if m.script.Echo && pkt.PayloadType == 0 {
			m.mu.Lock()
			if len(m.echo) < 50 {
				m.echo = append(m.echo, payload)
			}
			m.mu.Unlock()
		}
	}
}

func silenceFrame() []byte {
	f := make([]byte, 160)
	for i := range f {
		f[i] = 0xFF
	}
	return f
}

// sendLoop sends one packet every 20 ms by absolute time: the scripted
// frames first, or the echo of what arrived, and silence otherwise.
func (m *carrierMedia) sendLoop() {
	defer m.wg.Done()
	var ssrcB [4]byte
	_, _ = rand.Read(ssrcB[:])
	ssrc := binary.BigEndian.Uint32(ssrcB[:])
	seq := uint16(ssrc)
	ts := ssrc ^ 0x5a5a5a5a
	start := time.Now()
	frames := m.script.Frames
	out := make([]byte, 1500)
	for n := 0; ; n++ {
		wait := time.Until(start.Add(time.Duration(n) * 20 * time.Millisecond))
		if wait > 0 {
			select {
			case <-m.stop:
				return
			case <-time.After(wait):
			}
		}
		select {
		case <-m.stop:
			return
		default:
		}
		m.mu.Lock()
		to := m.remote
		if m.latch {
			to = m.latched
		}
		m.mu.Unlock()
		if to == nil {
			continue // latching: nowhere to send until the helper's audio arrives
		}
		var payload []byte
		switch {
		case len(frames) > 0:
			payload, frames = frames[0], frames[1:]
			m.rec.update(func(r *Record) { r.SentFrames = append(r.SentFrames, payload) })
		case m.script.Echo:
			m.mu.Lock()
			if len(m.echo) > 0 {
				payload, m.echo = m.echo[0], m.echo[1:]
			}
			m.mu.Unlock()
		}
		if payload == nil {
			payload = silenceFrame()
		}
		pkt := rtp.Packet{Header: rtp.Header{Version: 2, PayloadType: 0, SequenceNumber: seq, Timestamp: ts, SSRC: ssrc, Marker: n == 0}, Payload: payload}
		seq++
		ts += 160
		raw, err := pkt.Marshal()
		if err != nil {
			continue
		}
		if m.send != nil {
			if raw, err = m.send.EncryptRTP(out, raw, nil); err != nil {
				continue
			}
			if every := m.script.CorruptEvery; every > 0 && (n+1)%every == 0 {
				raw[len(raw)-1] ^= 0xFF
			}
		}
		_, _ = m.conn.WriteToUDP(raw, to)
	}
}

// answerSDP is the stand-in's answer, shaped by the script.
func answerSDP(o offer, port int, ourKey string, s Script) string {
	proto := "RTP/SAVP"
	if s.PlainRTP {
		proto = "RTP/AVP"
	}
	eventPT := s.EventPT
	if eventPT == 0 {
		eventPT = o.eventPT
	}
	audio, rtpmap := "0", "a=rtpmap:0 PCMU/8000"
	if s.NoPCMU {
		audio, rtpmap = "8", "a=rtpmap:8 PCMA/8000"
	}
	formats := audio
	if !s.NoTelephoneEvent && eventPT > 0 {
		formats += " " + strconv.Itoa(eventPT)
	}
	lines := []string{
		"v=0",
		"o=stand-in 4000 4000 IN IP4 127.0.0.1",
		"s=-",
		"c=IN IP4 127.0.0.1",
		"t=0 0",
		fmt.Sprintf("m=audio %d %s %s", port, proto, formats),
		rtpmap,
	}
	if !s.NoTelephoneEvent && eventPT > 0 {
		lines = append(lines, fmt.Sprintf("a=rtpmap:%d telephone-event/8000", eventPT), fmt.Sprintf("a=fmtp:%d 0-16", eventPT))
	}
	lines = append(lines, "a=ptime:20", "a=sendrecv")
	if !s.PlainRTP {
		key := "inline:" + ourKey
		if s.KeyLifetime {
			key += "|2^31"
		}
		lines = append(lines, "a=crypto:"+o.cryptoTag+" AES_CM_128_HMAC_SHA1_80 "+key)
	}
	return strings.Join(lines, "\r\n") + "\r\n"
}
