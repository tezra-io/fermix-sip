package audio

import (
	"bytes"
	"testing"
	"time"

	"github.com/tezra-io/fermix-sip/internal/call"
)

func frameOf(b byte) call.Frame {
	var f call.Frame
	for i := range f {
		f[i] = b
	}
	return f
}

func TestFrameQueueDropsTheOldestWhenFull(t *testing.T) {
	q := NewFrameQueue(3)
	for i := byte(1); i <= 3; i++ {
		if q.Push(frameOf(i)) {
			t.Fatalf("push %d dropped", i)
		}
	}
	if !q.Push(frameOf(4)) {
		t.Fatal("a push onto a full queue did not drop")
	}
	if q.Len() != 3 {
		t.Fatalf("len %d", q.Len())
	}
	for _, want := range []byte{2, 3, 4} {
		f, ok := q.Pop()
		if !ok || f[0] != want {
			t.Fatalf("pop: %v %d, want %d", ok, f[0], want)
		}
	}
	if _, ok := q.Pop(); ok {
		t.Fatal("pop from an empty queue")
	}
	q.Push(frameOf(9))
	q.Clear()
	if q.Len() != 0 {
		t.Fatal("clear left frames")
	}
}

func TestScheduleIsAbsoluteAndDoesNotDrift(t *testing.T) {
	start := time.Unix(1000, 0)
	s := Schedule{Start: start, Period: 20 * time.Millisecond}
	// A tick handled 15 ms late does not push the next one back.
	if w := s.Wait(start); w != 0 {
		t.Fatalf("first wait %v", w)
	}
	s.Advance(start.Add(15 * time.Millisecond))
	if w := s.Wait(start.Add(15 * time.Millisecond)); w != 5*time.Millisecond {
		t.Fatalf("wait after a late tick %v, want 5ms", w)
	}
	// After 10,000 ticks the schedule is exactly 200 s from start.
	for i := 0; i < 9999; i++ {
		s.Advance(s.due(s.next))
	}
	if got := s.due(s.next).Sub(start); got != 200*time.Second {
		t.Fatalf("drifted: %v", got)
	}
}

func TestScheduleSkipsAheadAfterALongStall(t *testing.T) {
	start := time.Unix(1000, 0)
	s := Schedule{Start: start, Period: 20 * time.Millisecond}
	s.Advance(start)
	// Within MaxLag every missed tick still fires, one after another.
	idx, skipped := s.Advance(start.Add(500 * time.Millisecond))
	if idx != 1 || skipped != 0 {
		t.Fatalf("idx %d skipped %d", idx, skipped)
	}
	// Past it, the ticks up to now are skipped.
	idx, skipped = s.Advance(start.Add(3 * time.Second))
	if skipped != 148 || idx != 150 {
		t.Fatalf("idx %d skipped %d", idx, skipped)
	}
}

func TestRunStopsAndTicksInOrder(t *testing.T) {
	stop := make(chan struct{})
	done := make(chan struct{})
	ticks := make(chan time.Time, 100)
	go func() {
		defer close(done)
		Run(stop, time.Now(), 2*time.Millisecond, func(now time.Time, _ int64) {
			select {
			case ticks <- now:
			default:
			}
		})
	}()
	var last time.Time
	for i := 0; i < 10; i++ {
		select {
		case now := <-ticks:
			if now.Before(last) {
				t.Fatal("ticks out of order")
			}
			last = now
		case <-time.After(10 * time.Second):
			t.Fatal("no tick")
		}
	}
	close(stop)
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after stop")
	}
}

func newTestMedia(eventPT int) (*Media, time.Time) {
	at := time.Unix(5000, 0)
	return NewMedia(at, eventPT, 100, 1000), at
}

func TestTicksPlayQueuedFramesThenSilence(t *testing.T) {
	m, at := newTestMedia(101)
	m.Play(frameOf(1))
	m.Play(frameOf(2))
	var payloads [][]byte
	for i := 0; i < 3; i++ {
		tk := m.Tick(at.Add(time.Duration(i)*call.Period), 0)
		if tk.Packet.PayloadType != 0 || tk.Packet.Seq != uint16(100+i) || tk.Packet.Timestamp != uint32(1000+160*i) {
			t.Fatalf("tick %d packet %+v", i, tk.Packet)
		}
		if tk.Packet.Marker != (i == 0) {
			t.Fatalf("tick %d marker %v", i, tk.Packet.Marker)
		}
		payloads = append(payloads, tk.Packet.Payload)
		if tk.Heard != call.Silence {
			t.Fatalf("heard something with nothing received")
		}
	}
	want := [][]byte{bytes.Repeat([]byte{1}, 160), bytes.Repeat([]byte{2}, 160), bytes.Repeat([]byte{0xFF}, 160)}
	for i := range want {
		if !bytes.Equal(payloads[i], want[i]) {
			t.Fatalf("payload %d = %x", i, payloads[i][:4])
		}
	}
}

func TestOneFramePlayedPerTickAndClearDropsTheRest(t *testing.T) {
	m, at := newTestMedia(101)
	for i := byte(1); i <= 5; i++ {
		m.Play(frameOf(i))
	}
	if tk := m.Tick(at, 0); tk.Packet.Payload[0] != 1 {
		t.Fatal("first frame not played first")
	}
	m.Clear()
	if tk := m.Tick(at.Add(call.Period), 0); tk.Packet.Payload[0] != 0xFF {
		t.Fatal("clear did not drop the queue")
	}
}

func TestPlayQueueOverflowLogsOnce(t *testing.T) {
	m, at := newTestMedia(101)
	for i := 0; i < PlayQueueFrames+10; i++ {
		m.Play(frameOf(byte(i)))
	}
	tk := m.Tick(at, 0)
	logs := 0
	for _, ev := range tk.Events {
		if _, ok := ev.(call.Log); ok {
			logs++
		}
	}
	if logs != 1 {
		t.Fatalf("%d logs for an overflowing queue", logs)
	}
	if tk.Packet.Payload[0] != 10 {
		t.Fatalf("the oldest frames were not the ones dropped: %d", tk.Packet.Payload[0])
	}
	for i := 0; i < 20; i++ {
		m.Play(frameOf(1))
	}
	if evs := m.Tick(at.Add(call.Period), 0).Events; len(evs) != 0 {
		t.Fatalf("a second overflow logged again: %v", evs)
	}
}

func TestHeardFramesInOrderAndSplitFromLongPackets(t *testing.T) {
	m, at := newTestMedia(101)
	m.Received(0, bytes.Repeat([]byte{7}, 160), at)
	two := append(bytes.Repeat([]byte{8}, 160), bytes.Repeat([]byte{9}, 160)...)
	m.Received(0, two, at)
	m.Received(101, []byte{1, 2, 3, 4}, at) // telephone event: not heard
	m.Received(13, []byte{1}, at)           // comfort noise: not heard
	m.Received(0, make([]byte, 240), at)    // 30 ms: logged once, not heard
	m.Received(0, make([]byte, 80), at)     // not again
	var got []byte
	logs := 0
	for i := 0; i < 4; i++ {
		tk := m.Tick(at.Add(time.Duration(i)*call.Period), 0)
		got = append(got, tk.Heard[0])
		for _, ev := range tk.Events {
			if _, ok := ev.(call.Log); ok {
				logs++
			}
		}
	}
	if !bytes.Equal(got, []byte{7, 8, 9, 0xFF}) || logs != 1 {
		t.Fatalf("heard %v, %d logs", got, logs)
	}
}

func TestHeardQueueKeepsTheNewest(t *testing.T) {
	m, at := newTestMedia(101)
	for i := 0; i < HeardQueueFrames+3; i++ {
		m.Received(0, bytes.Repeat([]byte{byte(i)}, 160), at)
	}
	if tk := m.Tick(at, 0); tk.Heard[0] != 3 {
		t.Fatalf("heard %d first", tk.Heard[0])
	}
}

func TestNoMediaOnceAfterFiveSilentSeconds(t *testing.T) {
	m, at := newTestMedia(101)
	count := 0
	tickAt := func(d time.Duration) {
		for _, ev := range m.Tick(at.Add(d), 0).Events {
			if _, ok := ev.(call.NoMedia); ok {
				count++
			}
		}
	}
	tickAt(4990 * time.Millisecond)
	if count != 0 {
		t.Fatal("no_media before 5 s")
	}
	tickAt(5 * time.Second)
	tickAt(20 * time.Second)
	if count != 1 {
		t.Fatalf("no_media %d times", count)
	}
	// Any packet resets the watch; a gap mid-call counts too.
	m2, _ := newTestMedia(101)
	m2.Received(13, []byte{0}, at.Add(3*time.Second))
	if evs := m2.Tick(at.Add(7*time.Second), 0).Events; len(evs) != 0 {
		t.Fatalf("no_media 4 s after a packet: %v", evs)
	}
	found := false
	for _, ev := range m2.Tick(at.Add(8*time.Second), 0).Events {
		_, found = ev.(call.NoMedia)
	}
	if !found {
		t.Fatal("no no_media 5 s after the last packet")
	}
}

func TestKeyIsAnRFC4733EventWithTheAnswersPayloadType(t *testing.T) {
	m, at := newTestMedia(96)
	m.Play(frameOf(1))
	m.Key("k1", '#')
	m.Key("k2", '7')
	var pkts []Packet
	var sent []string
	for i := 0; i < 20; i++ {
		tk := m.Tick(at.Add(time.Duration(i)*call.Period), 0)
		pkts = append(pkts, tk.Packet)
		for _, ev := range tk.Events {
			if ks, ok := ev.(call.KeySent); ok {
				sent = append(sent, ks.ID)
				if (ks.ID == "k1" && i != 7) || (ks.ID == "k2" && i != 17) {
					t.Fatalf("%s sent at tick %d", ks.ID, i)
				}
			}
		}
	}
	if len(sent) != 2 || sent[0] != "k1" || sent[1] != "k2" {
		t.Fatalf("sent %v", sent)
	}
	// Ticks 0-7: the first key; its timestamp is the tick it started on.
	for i := 0; i < 8; i++ {
		p := pkts[i]
		if p.PayloadType != 96 || p.Timestamp != 1000 || p.Seq != uint16(100+i) || p.Marker != (i == 0) {
			t.Fatalf("event packet %d: %+v", i, p)
		}
		duration := int(p.Payload[2])<<8 | int(p.Payload[3])
		wantDur := min(i+1, 5) * 160
		end := p.Payload[1]&0x80 != 0
		if p.Payload[0] != 11 || duration != wantDur || end != (i >= 5) || p.Payload[1]&0x3f != 10 {
			t.Fatalf("event payload %d: %x", i, p.Payload)
		}
	}
	// Ticks 8-9: audio again, the queued frame first, timestamps continuous.
	if pkts[8].PayloadType != 0 || pkts[8].Payload[0] != 1 || pkts[8].Timestamp != 1000+8*160 {
		t.Fatalf("audio after the key: %+v", pkts[8])
	}
	if pkts[9].PayloadType != 0 || pkts[10].PayloadType != 96 || pkts[10].Payload[0] != 7 || pkts[10].Timestamp != 1000+10*160 {
		t.Fatalf("second key did not follow a 40 ms gap")
	}
}

func TestKeysFailNotNegotiatedWithoutTelephoneEvent(t *testing.T) {
	m, at := newTestMedia(-1)
	m.Key("a", '1')
	m.Key("b", '2')
	tk := m.Tick(at, 0)
	if tk.Packet.PayloadType != 0 {
		t.Fatal("sent something other than audio")
	}
	var failed []string
	for _, ev := range tk.Events {
		if kf, ok := ev.(call.KeyFailed); ok && kf.Reason == call.KeyNotNegotiated {
			failed = append(failed, kf.ID)
		}
	}
	if len(failed) != 2 || failed[0] != "a" || failed[1] != "b" {
		t.Fatalf("failed %v", failed)
	}
}

func TestStopFailsEveryKeyNotSentInFull(t *testing.T) {
	m, at := newTestMedia(101)
	m.Key("a", '1')
	m.Key("b", '2')
	m.Key("c", '3')
	m.Tick(at, 0) // "a" starts
	evs := m.Stop()
	var ids []string
	for _, ev := range evs {
		kf, ok := ev.(call.KeyFailed)
		if !ok || kf.Reason != call.KeyCallEnded {
			t.Fatalf("unexpected %#v", ev)
		}
		ids = append(ids, kf.ID)
	}
	if len(ids) != 3 || ids[0] != "a" || ids[2] != "c" {
		t.Fatalf("failed %v", ids)
	}
	m.Play(frameOf(1))
	m.Key("d", '4')
	if m.Stop() != nil {
		t.Fatal("a stopped media took more")
	}
}

func TestSkippedTicksAdvanceTheTimestamp(t *testing.T) {
	m, at := newTestMedia(101)
	m.Tick(at, 0)
	tk := m.Tick(at.Add(2*time.Second), 90)
	if tk.Packet.Timestamp != 1000+160+90*160 {
		t.Fatalf("timestamp %d", tk.Packet.Timestamp)
	}
	if len(tk.Events) != 1 {
		t.Fatalf("events %v", tk.Events)
	}
}
