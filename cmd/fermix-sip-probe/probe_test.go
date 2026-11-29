package main

import (
	"bytes"
	"math"
	"strings"
	"testing"

	"github.com/tezra-io/fermix-sip/internal/protocol"
)

func TestUlawRoundTripsWithinItsStep(t *testing.T) {
	for _, s := range []int16{0, 1, -1, 100, -100, 1000, -1000, 8000, -8000, 32000, -32000, 32767, -32768} {
		got := decodeUlaw(encodeUlaw(s))
		tolerance := int(math.Abs(float64(s)))/16 + 8
		if d := int(got) - int(s); d > tolerance || d < -tolerance {
			t.Errorf("%d decodes as %d", s, got)
		}
	}
	if encodeUlaw(0) != 0xFF {
		t.Fatalf("zero is 0x%02x, not mu-law silence", encodeUlaw(0))
	}
}

func TestToneIs440HzAtAboutMinus10dBFS(t *testing.T) {
	tn := tone{hz: 440, amplitude: 0.3}
	var samples []int16
	for i := 0; i < 50; i++ {
		for _, b := range tn.frame() {
			samples = append(samples, decodeUlaw(b))
		}
	}
	crossings := 0
	for i := 1; i < len(samples); i++ {
		if (samples[i-1] < 0) != (samples[i] < 0) {
			crossings++
		}
	}
	if crossings < 870 || crossings > 890 { // 440 Hz: 880 sign changes a second
		t.Fatalf("%d zero crossings in 1 s", crossings)
	}
	if db := dBFS(peak(tn.frame())); db < -12 || db > -9 {
		t.Fatalf("peak %.1f dBFS", db)
	}
}

func TestDelayLinePlaysBackAfterTheDelay(t *testing.T) {
	d := delayLine{delay: 3}
	frame := func(b byte) []byte { return bytes.Repeat([]byte{b}, 160) }
	for i := byte(1); i <= 3; i++ {
		if out := d.push(frame(i)); !isSilence(out) {
			t.Fatalf("push %d played %x", i, out[0])
		}
	}
	for i := byte(4); i <= 6; i++ {
		if out := d.push(frame(i)); out[0] != i-3 {
			t.Fatalf("push %d played %d", i, out[0])
		}
	}
}

func TestProbePlaysToneThenEchoAndSendsKeys(t *testing.T) {
	var out bytes.Buffer
	p := newProbe(50, &out)
	if ops, _ := p.onKey('5'); ops != nil {
		t.Fatal("a key before answered was sent")
	}
	p.onEvent(protocol.Answered{})
	heard := bytes.Repeat([]byte{0x10}, 160)
	for i := 0; i < toneFrames; i++ {
		ops := p.onEvent(protocol.Heard{PCMU: heard})
		if len(ops) != 1 || isSilence(ops[0].(protocol.Play).PCMU) {
			t.Fatalf("frame %d: not the tone", i)
		}
	}
	// After the tone, what was heard 50 frames earlier.
	ops := p.onEvent(protocol.Heard{PCMU: heard})
	if !bytes.Equal(ops[0].(protocol.Play).PCMU, heard) {
		t.Fatal("not the echo after the tone")
	}
	ops, kill := p.onKey('#')
	if kill || len(ops) != 1 || ops[0].(protocol.Key).Key != "#" || ops[0].(protocol.Key).ID != "k1" {
		t.Fatalf("key ops %v", ops)
	}
	if ops, _ := p.onKey('b'); ops[0].(protocol.Key).Key != "B" {
		t.Fatal("lower-case b is not B")
	}
	if _, kill := p.onKey('k'); !kill {
		t.Fatal("k does not kill")
	}
	if ops, _ := p.onKey('h'); len(ops) != 1 {
		t.Fatal("h does not hang up")
	}
	if ops, _ := p.onKey('h'); ops != nil {
		t.Fatal("a second hangup")
	}
	if !strings.Contains(out.String(), "audio: 50 frames heard in the last second") {
		t.Fatalf("no per-second summary:\n%s", out.String())
	}
}

func TestDialOpIsValidAndKeepsTheServerDefaults(t *testing.T) {
	o := options{to: "+12125550100", from: "+14155550100", server: "sip.telnyx.com:5061", stun: "stun.telnyx.com:3478", max: 120e9}
	d, err := dialOp(o, "invented-user", "invented-password")
	if err != nil {
		t.Fatal(err)
	}
	if d.Server.Host != "sip.telnyx.com" || d.Server.Port != 5061 || d.Stun == nil || d.Stun.Port != 3478 || d.MaxCallMs != 120000 || d.Server.RootsPEM != nil {
		t.Fatalf("%+v", d)
	}
	o.stun = "none"
	if d, _ := dialOp(o, "u-1", "p"); d.Stun != nil {
		t.Fatal("stun none still asked")
	}
	o.server = "no-port"
	if _, err := dialOp(o, "u-1", "p"); err == nil {
		t.Fatal("a server with no port")
	}
}
