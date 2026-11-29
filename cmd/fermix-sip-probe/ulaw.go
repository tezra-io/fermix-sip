package main

import "math"

const (
	ulawBias = 0x84
	ulawClip = 32635
	rate     = 8000
	frameLen = 160
)

// encodeUlaw is G.711 mu-law for one 16-bit sample.
func encodeUlaw(sample int16) byte {
	s := int(sample)
	sign := 0
	if s < 0 {
		s, sign = -s, 0x80
	}
	if s > ulawClip {
		s = ulawClip
	}
	s += ulawBias
	exponent := 7
	for mask := 0x4000; s&mask == 0 && exponent > 0; mask >>= 1 {
		exponent--
	}
	mantissa := (s >> (exponent + 3)) & 0x0F
	return ^byte(sign | exponent<<4 | mantissa)
}

// decodeUlaw is the 16-bit sample of one mu-law byte.
func decodeUlaw(u byte) int16 {
	u = ^u
	exponent := int(u>>4) & 7
	s := ((int(u&0x0F) << 3) + ulawBias) << exponent
	s -= ulawBias
	if u&0x80 != 0 {
		s = -s
	}
	return int16(s)
}

// peak is the largest magnitude in a mu-law frame.
func peak(frame []byte) int {
	m := 0
	for _, b := range frame {
		v := int(decodeUlaw(b))
		if v < 0 {
			v = -v
		}
		m = max(m, v)
	}
	return m
}

// dBFS is a peak magnitude against full scale; silence is -inf.
func dBFS(p int) float64 {
	if p == 0 {
		return math.Inf(-1)
	}
	return 20 * math.Log10(float64(p)/32768)
}

// tone makes frames of a sine wave at hz, amplitude a fraction of full
// scale, its phase continuous from one frame to the next.
type tone struct {
	hz, amplitude float64
	n             int
}

func (t *tone) frame() []byte {
	f := make([]byte, frameLen)
	for i := range f {
		v := t.amplitude * 32767 * math.Sin(2*math.Pi*t.hz*float64(t.n)/rate)
		f[i] = encodeUlaw(int16(v))
		t.n++
	}
	return f
}

// delayLine hands back each frame it is given after a fixed number of
// frames, silence before then.
type delayLine struct {
	frames [][]byte
	delay  int
}

func (d *delayLine) push(f []byte) []byte {
	d.frames = append(d.frames, f)
	if len(d.frames) <= d.delay {
		return silenceFrame()
	}
	out := d.frames[0]
	d.frames = d.frames[1:]
	return out
}

func silenceFrame() []byte {
	f := make([]byte, frameLen)
	for i := range f {
		f[i] = 0xFF
	}
	return f
}
