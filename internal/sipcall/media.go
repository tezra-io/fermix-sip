package sipcall

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/emiago/diago/media"
	"github.com/emiago/diago/media/sdp"
	"github.com/pion/rtp"

	"github.com/tezra-io/fermix-sip/internal/audio"
	"github.com/tezra-io/fermix-sip/internal/call"
)

const (
	// drainPackets bounds discarding what arrived before the answer.
	drainPackets = 1000
	// socketErrorLimit is how many reads in a row may fail on the socket
	// itself before the helper stops reading audio (the call goes on).
	socketErrorLimit = 100
)

// mediaPath is the call's audio: diago's media session for the SDES-SRTP
// offer and answer and the sockets, with this helper's own reader and
// clock around it. The library's packet reader and writer are not used:
// one packet that fails authentication must not end the call's audio, and
// the clock, not the library, paces what is sent.
type mediaPath struct {
	sess   *media.MediaSession
	offer  []byte
	ssrc   uint32
	events chan<- call.Event
	faults chan<- string

	mu    sync.Mutex
	state *audio.Media

	stop      chan struct{}
	stopOnce  sync.Once
	clockDone chan struct{} // nil until run
	recvDone  chan struct{} // nil until run

	writeFailed bool // read and set by the clock goroutine only
}

func random32() uint32 {
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("sipcall: no randomness: " + err.Error())
	}
	return binary.BigEndian.Uint32(b[:])
}

// openMedia binds the call's RTP and RTCP sockets on local and writes the
// offer: PCMU and telephone-event, ptime 20, RTP/SAVP with one
// AES_CM_128_HMAC_SHA1_80 key, advertised as coming from advertised.
func openMedia(local, advertised netip.Addr, events chan<- call.Event, faults chan<- string) (*mediaPath, error) {
	sess := &media.MediaSession{
		Codecs:     []media.Codec{media.CodecAudioUlaw, media.CodecTelephoneEvent8000},
		Mode:       sdp.ModeSendrecv,
		Laddr:      net.UDPAddr{IP: net.IP(local.AsSlice())},
		ExternalIP: net.IP(advertised.AsSlice()),
		SecureRTP:  1,
		SRTPAlg:    media.SRTPProfileAes128CmHmacSha1_80,
		RTPNAT:     media.RTPNATDisabled,
	}
	if err := sess.Init(); err != nil {
		return nil, fmt.Errorf("binding the call's audio sockets: %w", err)
	}
	offer := sess.LocalSDP(false)
	if problem := checkOffer(offer); problem != "" {
		_ = sess.Close()
		return nil, errors.New("the media library wrote an offer this helper does not send: " + problem)
	}
	return &mediaPath{
		sess:   sess,
		offer:  withOrigin(offer, advertised),
		ssrc:   random32(),
		events: events,
		faults: faults,
		stop:   make(chan struct{}),
	}, nil
}

// apply hands the carrier's answer, already checked, to the media session.
func (p *mediaPath) apply(answer []byte) error {
	return p.sess.RemoteSDP(answer, true)
}

// run starts the reader and the clock at answeredAt.
func (p *mediaPath) run(eventPT int, answeredAt time.Time) {
	p.mu.Lock()
	p.state = audio.NewMedia(answeredAt, eventPT, uint16(random32()), random32())
	p.mu.Unlock()
	p.clockDone = make(chan struct{})
	p.recvDone = make(chan struct{})
	go p.receive()
	go p.clock(answeredAt)
}

func (p *mediaPath) withState(f func(m *audio.Media)) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.state != nil {
		f(p.state)
	}
}

func (p *mediaPath) play(f call.Frame)       { p.withState(func(m *audio.Media) { m.Play(f) }) }
func (p *mediaPath) clear()                  { p.withState(func(m *audio.Media) { m.Clear() }) }
func (p *mediaPath) key(id string, key byte) { p.withState(func(m *audio.Media) { m.Key(id, key) }) }
func (p *mediaPath) note(level, message string) {
	p.withState(func(m *audio.Media) { m.Log(level, message) })
}

func (p *mediaPath) fault(msg string) {
	select {
	case p.faults <- msg:
	default:
	}
}

// receive reads the carrier's packets until the socket closes. A packet
// that fails SRTP authentication or parsing is dropped and reading goes on.
func (p *mediaPath) receive() {
	defer close(p.recvDone)
	defer func() {
		if r := recover(); r != nil {
			p.fault(fmt.Sprintf("reading the call's audio failed: %v", r))
		}
	}()
	buf := make([]byte, media.RTPBufSize)
	var pkt rtp.Packet
	socketErrors := 0
	for {
		_, err := p.sess.ReadRTP(buf, &pkt)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			var op *net.OpError
			if !errors.As(err, &op) {
				continue // one bad packet: dropped, never the end of the audio
			}
			if socketErrors++; socketErrors >= socketErrorLimit {
				p.note("warn", "reading the call's audio failed repeatedly; no more audio is heard: "+err.Error())
				return
			}
			continue
		}
		socketErrors = 0
		p.withState(func(m *audio.Media) { m.Received(pkt.PayloadType, pkt.Payload, time.Now()) })
	}
}

// drainEarly discards what reached the socket before the answer: the
// carrier's ringing tone or announcement is not passed on. It runs when the
// 2xx arrives, before the ACK and before the reader starts.
func (p *mediaPath) drainEarly() {
	if err := p.sess.StopRTP(1, 5*time.Millisecond); err != nil {
		return
	}
	buf := make([]byte, media.RTPBufSize)
	for i := 0; i < drainPackets; i++ {
		if _, err := p.sess.ReadRTPRaw(buf); err != nil {
			break
		}
	}
	_ = p.sess.StartRTP(1)
}

// clock is the call's clock: one tick every 20 ms by absolute time, each
// sending one packet and reporting one heard frame.
func (p *mediaPath) clock(start time.Time) {
	defer close(p.clockDone)
	defer func() {
		if r := recover(); r != nil {
			p.fault(fmt.Sprintf("the call's clock failed: %v", r))
		}
	}()
	audio.Run(p.stop, start, call.Period, func(now time.Time, skipped int64) {
		var tk audio.Tick
		p.withState(func(m *audio.Media) { tk = m.Tick(now, skipped) })
		p.send(tk.Packet)
		if !p.emit(call.Heard{Frame: tk.Heard}) {
			return
		}
		for _, ev := range tk.Events {
			if !p.emit(ev) {
				return
			}
		}
	})
}

func (p *mediaPath) send(pkt audio.Packet) {
	err := p.sess.WriteRTP(&rtp.Packet{
		Header: rtp.Header{
			Version:        2,
			Marker:         pkt.Marker,
			PayloadType:    pkt.PayloadType,
			SequenceNumber: pkt.Seq,
			Timestamp:      pkt.Timestamp,
			SSRC:           p.ssrc,
		},
		Payload: pkt.Payload,
	})
	if err != nil && !p.writeFailed {
		p.writeFailed = true
		p.note("warn", "sending the call's audio failed: "+err.Error())
	}
}

// emit reports an event unless the media is stopping.
func (p *mediaPath) emit(ev call.Event) bool {
	select {
	case p.events <- ev:
		return true
	case <-p.stop:
		return false
	}
}

// close stops the clock and the reader, closes the sockets, and returns the
// events the media still owes: its last logs and a key_failed for every key
// not sent. It is idempotent.
func (p *mediaPath) close() []call.Event {
	p.stopOnce.Do(func() { close(p.stop) })
	// The clock first, so it never writes to a closed socket.
	if p.clockDone != nil {
		<-p.clockDone
	}
	_ = p.sess.Close()
	if p.recvDone != nil {
		<-p.recvDone
	}
	var evs []call.Event
	p.withState(func(m *audio.Media) { evs = m.Stop() })
	return evs
}

// checkOffer holds the library's offer to what this helper sends.
func checkOffer(offer []byte) string {
	info, refused := checkAnswer(offer)
	if refused != nil {
		return refused.detail
	}
	if info.eventPT != int(media.CodecTelephoneEvent8000.PayloadType) {
		return "no telephone-event"
	}
	return ""
}
