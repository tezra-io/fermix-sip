// Package audio is the call's media state, without any I/O: the queue of
// frames to play, the frames heard, keypad tones as RFC 4733 events, the
// no-media watch, and the schedule of the call's clock.
package audio

import "github.com/tezra-io/fermix-sip/internal/call"

// FrameQueue is a bounded FIFO of frames. A frame pushed onto a full queue
// takes the place of the oldest one.
type FrameQueue struct {
	buf  []call.Frame
	head int
	n    int
}

// NewFrameQueue holds at most capacity frames.
func NewFrameQueue(capacity int) *FrameQueue {
	if capacity < 1 {
		panic("audio: a frame queue holds at least one frame")
	}
	return &FrameQueue{buf: make([]call.Frame, capacity)}
}

// Push appends f and reports whether the oldest frame was dropped for it.
func (q *FrameQueue) Push(f call.Frame) (dropped bool) {
	if q.n == len(q.buf) {
		q.head = (q.head + 1) % len(q.buf)
		q.n--
		dropped = true
	}
	q.buf[(q.head+q.n)%len(q.buf)] = f
	q.n++
	return dropped
}

// Pop removes and returns the oldest frame.
func (q *FrameQueue) Pop() (call.Frame, bool) {
	if q.n == 0 {
		return call.Frame{}, false
	}
	f := q.buf[q.head]
	q.head = (q.head + 1) % len(q.buf)
	q.n--
	return f, true
}

// Clear drops every frame.
func (q *FrameQueue) Clear() {
	q.head, q.n = 0, 0
}

// Len is the number of frames held.
func (q *FrameQueue) Len() int { return q.n }

// Cap is the most frames the queue holds.
func (q *FrameQueue) Cap() int { return len(q.buf) }
