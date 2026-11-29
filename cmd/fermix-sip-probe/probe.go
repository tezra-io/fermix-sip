package main

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
	"time"

	"github.com/tezra-io/fermix-sip/internal/protocol"
)

// toneFrames is how long the opening 440 Hz tone plays (1 s).
const toneFrames = 50

// probe is the probe's view of the call: what to play, what to print, and
// the summary at the end. It does no I/O but write lines.
type probe struct {
	out   io.Writer
	start time.Time

	answered bool
	tone     tone
	toneLeft int
	echo     delayLine

	keyN     int
	hungUp   bool
	killed   time.Time
	final    protocol.Event
	firstAt  map[string]time.Duration
	answerAt time.Time

	// One second's audio, summarized.
	secondHeard, secondPeak, secondPlayed int
	heard, voiced, played, overallPeak    int
	keysSent, keysFailed                  int
}

func newProbe(delayFrames int, out io.Writer) *probe {
	return &probe{
		out:      out,
		start:    time.Now(),
		tone:     tone{hz: 440, amplitude: 0.3},
		toneLeft: toneFrames,
		echo:     delayLine{delay: delayFrames},
		firstAt:  map[string]time.Duration{},
	}
}

// line prints one timestamped line; the terminal is raw, so it ends "\r\n".
func (p *probe) line(format string, args ...any) {
	fmt.Fprintf(p.out, "[%9.3f] %s\r\n", time.Since(p.start).Seconds(), fmt.Sprintf(format, args...))
}

// onEvent prints ev and returns what to send: one frame per heard frame
// once answered, the tone first, then what was heard a delay earlier.
func (p *probe) onEvent(ev protocol.Event) []protocol.Op {
	name := protocol.EventName(ev)
	if _, seen := p.firstAt[name]; !seen {
		p.firstAt[name] = time.Since(p.start)
	}
	switch e := ev.(type) {
	case protocol.Heard:
		return p.onHeard(e.PCMU)
	case protocol.Answered:
		p.answered, p.answerAt = true, time.Now()
		p.line("answered: playing a 440 Hz tone, then what is heard, %d ms later", p.echo.delay*20)
	case protocol.KeySent:
		p.keysSent++
		p.line("key_sent %s", e.ID)
	case protocol.KeyFailed:
		p.keysFailed++
		p.line("key_failed %s: %s", e.ID, e.Reason)
	case protocol.Failed, protocol.Ended:
		p.final = ev
		p.line("%s", describe(ev))
	default:
		p.line("%s", describe(ev))
	}
	return nil
}

func (p *probe) onHeard(frame []byte) []protocol.Op {
	p.heard++
	p.secondHeard++
	level := peak(frame)
	p.secondPeak = max(p.secondPeak, level)
	p.overallPeak = max(p.overallPeak, level)
	if !isSilence(frame) {
		p.voiced++
	}
	var play []byte
	if p.toneLeft > 0 {
		p.toneLeft--
		play = p.tone.frame()
		p.echo.push(frame)
	} else {
		play = p.echo.push(frame)
	}
	p.played++
	p.secondPlayed++
	if p.secondHeard == 50 {
		p.line("audio: %d frames heard in the last second, peak %.1f dBFS; %d played", p.secondHeard, dBFS(p.secondPeak), p.secondPlayed)
		p.secondHeard, p.secondPeak, p.secondPlayed = 0, 0, 0
	}
	if p.hungUp {
		return nil
	}
	return []protocol.Op{protocol.Play{PCMU: play}}
}

func isSilence(f []byte) bool {
	for _, b := range f {
		if b != 0xFF {
			return false
		}
	}
	return true
}

// onKey turns one key press into ops, or kill for k.
func (p *probe) onKey(k byte) (ops []protocol.Op, kill bool) {
	switch {
	case strings.IndexByte(protocol.Keys, upper(k)) >= 0:
		if !p.answered {
			p.line("keys are sent once the call is answered")
			return nil, false
		}
		p.keyN++
		id := fmt.Sprintf("k%d", p.keyN)
		p.line("key %s: %c", id, upper(k))
		return []protocol.Op{protocol.Key{ID: id, Key: string(upper(k))}}, false
	case k == 'h' || k == 'q' || k == 3:
		if p.hungUp {
			return nil, false
		}
		p.hungUp = true
		p.line("hanging up")
		return []protocol.Op{protocol.Hangup{}}, false
	case k == 'k':
		return nil, true
	}
	return nil, false
}

func upper(k byte) byte {
	if k >= 'a' && k <= 'd' {
		return k - 'a' + 'A'
	}
	return k
}

func describe(ev protocol.Event) string {
	switch e := ev.(type) {
	case protocol.Hello:
		return fmt.Sprintf("hello: protocol %d, helper %s", e.ProtocolVersion, e.HelperVersion)
	case protocol.Trying:
		return "trying: call id " + e.CallID
	case protocol.Failed:
		status := "no status"
		if e.Status != nil {
			status = fmt.Sprintf("status %d", *e.Status)
		}
		return fmt.Sprintf("failed: %s, %s, request sent %v: %s", e.Reason, status, e.Sent, e.Detail)
	case protocol.Ended:
		return fmt.Sprintf("ended by %s, acknowledged %v, %.1f s answered", e.By, e.Acknowledged, float64(e.DurationMs)/1000)
	case protocol.Log:
		return fmt.Sprintf("log %s: %s", e.Level, e.Message)
	case protocol.Error:
		return fmt.Sprintf("error %s: %s", e.Code, e.Message)
	}
	return protocol.EventName(ev)
}

// finish waits for the helper and prints the summary.
func (p *probe) finish(cmd *exec.Cmd) error {
	_ = cmd.Wait()
	p.line("--- summary ---")
	if p.final != nil {
		p.line("outcome: %s", describe(p.final))
	} else {
		p.line("outcome: the helper reported no end")
	}
	var marks []string
	for _, name := range []string{"trying", "ringing", "answered", "no_media"} {
		if at, ok := p.firstAt[name]; ok {
			marks = append(marks, fmt.Sprintf("%s +%.2f s", name, at.Seconds()))
		}
	}
	if len(marks) > 0 {
		p.line("timeline: %s", strings.Join(marks, ", "))
	}
	p.line("audio: %d frames heard (%d not silent, peak %.1f dBFS), %d played", p.heard, p.voiced, dBFS(p.overallPeak), p.played)
	p.line("keys: %d sent, %d failed", p.keysSent, p.keysFailed)
	if !p.killed.IsZero() {
		p.line("helper killed at +%.2f s", p.killed.Sub(p.start).Seconds())
	}
	p.line("helper exit: %s", cmd.ProcessState)
	return nil
}
