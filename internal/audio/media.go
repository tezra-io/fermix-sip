package audio

import (
	"fmt"
	"time"

	"github.com/tezra-io/fermix-sip/internal/call"
)

// The contract's bounds and this helper's choices (DEVIATIONS.md).
const (
	// PlayQueueFrames is the most frames held to play (2 s).
	PlayQueueFrames = 100
	// HeardQueueFrames is the most frames held between their arrival and the
	// tick that reports them (200 ms); older ones make way.
	HeardQueueFrames = 10
	// NoMediaAfter is the silence on the wire that sends no_media.
	NoMediaAfter = 5 * time.Second

	// PCMUPayloadType is G.711 mu-law's static RTP payload type.
	PCMUPayloadType = 0

	// A key is a 100 ms tone (5 packets), its end packet sent 3 times, then
	// at least 40 ms of audio before the next key.
	toneTicks   = 5
	endRepeats  = 3
	gapTicks    = 2
	toneVolume  = 10 // -10 dBm0
	samplesTick = call.FrameBytes
)

// Packet is one RTP packet to send, without the SSRC the adapter adds.
type Packet struct {
	PayloadType uint8
	Marker      bool
	Seq         uint16
	Timestamp   uint32
	Payload     []byte
}

// Tick is what one 20 ms tick produces: the frame heard (or silence), the
// packet to send, and any events that follow the heard frame.
type Tick struct {
	Heard  call.Frame
	Packet Packet
	Events []call.Event
}

type pendingKey struct {
	id   string
	code byte
}

type tone struct {
	pendingKey
	timestamp uint32
	sent      int
}

// Media is one answered call's media state. It is not safe for concurrent
// use; the adapter holds it under a lock.
type Media struct {
	play  *FrameQueue
	heard *FrameQueue

	// eventPT is the telephone-event payload type the answer named, or -1.
	eventPT int
	keys    []pendingKey
	tone    *tone
	gap     int

	seq       uint16
	timestamp uint32
	started   bool

	lastPacket  time.Time
	noMediaSent bool

	logs          []call.Event
	playDropped   bool
	heardDropped  bool
	oddSizeLogged bool
	skipLogged    bool
	stopped       bool
}

// NewMedia starts a call's media at answeredAt. eventPT is the
// telephone-event payload type from the answer, or -1 when the answer named
// none. seq and timestamp are the first RTP values, random per RFC 3550.
func NewMedia(answeredAt time.Time, eventPT int, seq uint16, timestamp uint32) *Media {
	return &Media{
		play:       NewFrameQueue(PlayQueueFrames),
		heard:      NewFrameQueue(HeardQueueFrames),
		eventPT:    eventPT,
		seq:        seq,
		timestamp:  timestamp,
		lastPacket: answeredAt,
	}
}

func (m *Media) log(level, msg string) {
	m.logs = append(m.logs, call.Log{Level: level, Message: msg})
}

// Log queues a diagnostic to go out after the next tick's heard frame, so
// every event of the media leaves in one order.
func (m *Media) Log(level, msg string) {
	if !m.stopped {
		m.log(level, msg)
	}
}

// Play queues a frame to play.
func (m *Media) Play(f call.Frame) {
	if m.stopped {
		return
	}
	if m.play.Push(f) && !m.playDropped {
		m.playDropped = true
		m.log("warn", "the play queue was full (2 s); a frame took the place of the oldest one")
	}
}

// Clear drops every frame queued to play.
func (m *Media) Clear() { m.play.Clear() }

// Key queues a keypad key. key is one of 0-9, *, #, A-D.
func (m *Media) Key(id string, key byte) {
	if m.stopped {
		return
	}
	m.keys = append(m.keys, pendingKey{id: id, code: eventCode(key)})
}

// eventCode is the RFC 4733 event code of a keypad key.
func eventCode(key byte) byte {
	switch {
	case key >= '0' && key <= '9':
		return key - '0'
	case key == '*':
		return 10
	case key == '#':
		return 11
	case key >= 'A' && key <= 'D':
		return 12 + key - 'A'
	}
	panic(fmt.Sprintf("audio: %q is not a keypad key", key))
}

// Received takes one packet from the carrier that passed SRTP
// authentication. Any packet counts as media; only PCMU is heard.
func (m *Media) Received(payloadType uint8, payload []byte, now time.Time) {
	if m.stopped {
		return
	}
	m.lastPacket = now
	if payloadType != PCMUPayloadType {
		return
	}
	if len(payload) == 0 || len(payload)%call.FrameBytes != 0 {
		if !m.oddSizeLogged {
			m.oddSizeLogged = true
			m.log("warn", fmt.Sprintf("the carrier sent PCMU in %d-byte packets; only whole 20 ms frames are heard", len(payload)))
		}
		return
	}
	for off := 0; off < len(payload); off += call.FrameBytes {
		var f call.Frame
		copy(f[:], payload[off:off+call.FrameBytes])
		if m.heard.Push(f) && !m.heardDropped {
			m.heardDropped = true
			m.log("warn", "the carrier's audio arrived ahead of the call's clock by more than 200 ms; the oldest frame was dropped")
		}
	}
}

// Tick advances the call by one period. skipped counts periods the clock
// missed and did not fire.
func (m *Media) Tick(now time.Time, skipped int64) Tick {
	var out Tick
	if skipped > 0 {
		m.timestamp += uint32(skipped) * samplesTick
		if !m.skipLogged {
			m.skipLogged = true
			m.log("warn", fmt.Sprintf("the call's clock fell %d ms behind and skipped ahead", skipped*20))
		}
	}
	heard, ok := m.heard.Pop()
	if !ok {
		heard = call.Silence
	}
	out.Heard = heard
	if m.eventPT < 0 {
		for _, k := range m.keys {
			out.Events = append(out.Events, call.KeyFailed{ID: k.id, Reason: call.KeyNotNegotiated})
		}
		m.keys = nil
	}
	out.Packet = m.nextPacket(&out.Events)
	if !m.noMediaSent && now.Sub(m.lastPacket) >= NoMediaAfter {
		m.noMediaSent = true
		out.Events = append(out.Events, call.NoMedia{})
	}
	out.Events = append(out.Events, m.logs...)
	m.logs = nil
	m.seq++
	m.timestamp += samplesTick
	return out
}

func (m *Media) nextPacket(events *[]call.Event) Packet {
	if m.tone == nil && m.gap == 0 && len(m.keys) > 0 {
		m.tone = &tone{pendingKey: m.keys[0], timestamp: m.timestamp}
		m.keys = m.keys[1:]
	}
	if t := m.tone; t != nil {
		t.sent++
		end := t.sent > toneTicks
		duration := min(t.sent, toneTicks) * samplesTick
		flags := byte(toneVolume)
		if end {
			flags |= 0x80
		}
		pkt := Packet{
			PayloadType: uint8(m.eventPT),
			Marker:      t.sent == 1,
			Seq:         m.seq,
			Timestamp:   t.timestamp,
			Payload:     []byte{t.code, flags, byte(duration >> 8), byte(duration)},
		}
		if t.sent == toneTicks+endRepeats {
			*events = append(*events, call.KeySent{ID: t.id})
			m.tone = nil
			m.gap = gapTicks
		}
		return pkt
	}
	if m.gap > 0 {
		m.gap--
	}
	frame, ok := m.play.Pop()
	if !ok {
		frame = call.Silence
	}
	pkt := Packet{
		PayloadType: PCMUPayloadType,
		Marker:      !m.started,
		Seq:         m.seq,
		Timestamp:   m.timestamp,
		Payload:     append([]byte(nil), frame[:]...),
	}
	m.started = true
	return pkt
}

// Stop ends the media. It returns the logs not yet sent and a key_failed
// call_ended for every key not sent in full, in order. Afterwards the media
// takes nothing.
func (m *Media) Stop() []call.Event {
	if m.stopped {
		return nil
	}
	m.stopped = true
	events := m.logs
	m.logs = nil
	if m.tone != nil {
		events = append(events, call.KeyFailed{ID: m.tone.id, Reason: call.KeyCallEnded})
		m.tone = nil
	}
	for _, k := range m.keys {
		events = append(events, call.KeyFailed{ID: k.id, Reason: call.KeyCallEnded})
	}
	m.keys = nil
	m.play.Clear()
	return events
}
