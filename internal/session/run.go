package session

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/tezra-io/fermix-sip/internal/call"
	"github.com/tezra-io/fermix-sip/internal/protocol"
)

// Bounds the driver keeps on its own queues and waits.
const (
	// OutQueueEvents is how many events may wait for stdout (30 s of
	// audio). A daemon that reads none for that long is treated as gone.
	OutQueueEvents = 1500
	// CallEventQueue absorbs the call's events between two turns of the
	// loop.
	CallEventQueue = 256
	// FlushBudget bounds writing the last events at a clean exit.
	FlushBudget = 2 * time.Second
	// errorFlushBy is the latest moment, after an error, that the last
	// events may still be written: inside the contract's 2 s.
	errorFlushBy = 1950 * time.Millisecond
)

// Config is what Run needs. Signals, when set, deliver the signals that
// end the call as end of stdin does.
type Config struct {
	In      io.Reader
	Out     io.Writer
	Start   call.Starter
	Signals <-chan os.Signal
}

type input interface{}

type opInput struct{ op protocol.Op }
type badInput struct{ err error }
type eofInput struct{}
type faultInput struct{ message string }

// Run serves one session on cfg.In and cfg.Out and returns the exit code.
// The goroutine reading cfg.In is left blocked in its read when Run returns;
// the process exits right after.
func Run(cfg Config) (code int) {
	d := &driver{
		cfg:    cfg,
		m:      New(),
		inputs: make(chan input, 16),
		events: make(chan call.Event, CallEventQueue),
		out:    newWriter(cfg.Out, OutQueueEvents),
	}
	defer func() {
		if r := recover(); r != nil {
			code = d.panicked(r)
		}
	}()
	go readInput(cfg.In, d.inputs)
	return d.loop()
}

type driver struct {
	cfg    Config
	m      *Machine
	inputs chan input
	events chan call.Event
	out    *writer
	call   call.Call

	limit    *time.Timer
	exitAt   *time.Timer
	errorAt  time.Time
	gone     <-chan struct{}
	signals  <-chan os.Signal
	finished bool
	code     int
}

func (d *driver) loop() int {
	d.gone = d.out.gone
	d.signals = d.cfg.Signals
	d.execute(d.m.Hello())
	for !d.finished {
		var limitC, exitC <-chan time.Time
		if d.limit != nil {
			limitC = d.limit.C
		}
		if d.exitAt != nil {
			exitC = d.exitAt.C
		}
		select {
		case in := <-d.inputs:
			d.execute(d.handleInput(in))
		case ev := <-d.events:
			d.execute(d.m.Call(ev))
		case <-limitC:
			d.limit = nil
			d.execute(d.m.LimitReached())
		case <-exitC:
			d.exitAt = nil
			d.execute(d.m.ExitDeadline())
		case <-d.gone:
			d.gone = nil
			d.execute(d.m.StdoutGone())
		case <-d.signals:
			d.signals = nil
			d.execute(d.m.EndOfInput())
		}
	}
	d.stopTimers()
	d.flush()
	return d.code
}

func (d *driver) handleInput(in input) []Output {
	switch in := in.(type) {
	case opInput:
		return d.m.Op(in.op)
	case badInput:
		return d.m.BadFrame(in.err)
	case eofInput:
		return d.m.EndOfInput()
	case faultInput:
		return d.m.InternalFault(in.message)
	}
	return nil
}

func (d *driver) execute(outs []Output) {
	for _, o := range outs {
		if d.finished {
			return
		}
		d.do(o)
	}
}

func (d *driver) do(o Output) {
	switch o := o.(type) {
	case Emit:
		if _, isError := o.Event.(protocol.Error); isError {
			d.errorAt = time.Now()
		}
		if !d.out.send(protocol.EncodeEvent(o.Event)) {
			// A daemon that stopped reading is gone.
			d.gone = nil
			d.execute(d.m.StdoutGone())
		}
	case Start:
		d.call = d.cfg.Start(o.Params, d.events)
	case HangupCall:
		d.call.Hangup(o.By, o.Budget)
	case PlayFrame:
		d.call.Play(o.Frame)
	case ClearQueue:
		d.call.Clear()
	case SendKey:
		d.call.Key(o.ID, o.Key)
	case ArmLimit:
		d.limit = time.NewTimer(o.After)
	case ArmExit:
		d.exitAt = time.NewTimer(o.After)
	case Exit:
		d.finished = true
		d.code = o.Code
	}
}

func (d *driver) stopTimers() {
	if d.limit != nil {
		d.limit.Stop()
	}
	if d.exitAt != nil {
		d.exitAt.Stop()
	}
}

// flush writes what is queued, within FlushBudget, or by errorFlushBy
// after an error.
func (d *driver) flush() {
	budget := FlushBudget
	if !d.errorAt.IsZero() {
		budget = min(budget, time.Until(d.errorAt.Add(errorFlushBy)))
	}
	d.out.close(budget)
}

// panicked reports a fault in the session's own goroutine: error internal,
// the call hung up, exit 1 within the error's 2 s.
func (d *driver) panicked(r any) int {
	// The same redactor as every other text, so a value in the panic is not
	// written either.
	d.out.send(protocol.EncodeEvent(protocol.Error{Code: protocol.CodeInternal, Message: d.m.redactor.Text(fmt.Sprintf("the session failed: %v", r))}))
	start := time.Now()
	if d.call != nil && !d.m.callDone {
		d.call.Hangup(call.ByLocal, ErrorBudget)
		wait := time.NewTimer(ErrorBudget)
		defer wait.Stop()
	drain:
		for {
			select {
			case ev := <-d.events:
				if _, ok := ev.(call.Failed); ok {
					break drain
				}
				if _, ok := ev.(call.Ended); ok {
					break drain
				}
			case <-wait.C:
				break drain
			}
		}
	}
	d.out.close(max(0, errorFlushBy-time.Since(start)))
	return 1
}

// readInput reads ops until end of input or the first line it refuses.
func readInput(in io.Reader, inputs chan<- input) {
	defer func() {
		if r := recover(); r != nil {
			inputs <- faultInput{message: fmt.Sprintf("reading stdin failed: %v", r)}
		}
	}()
	lines := protocol.NewLineReader(in)
	for {
		line, err := lines.Next()
		if errors.Is(err, io.EOF) {
			inputs <- eofInput{}
			return
		}
		var fe *protocol.FrameError
		if errors.As(err, &fe) {
			inputs <- badInput{err: err}
			return
		}
		if err != nil {
			inputs <- faultInput{message: "reading stdin failed: " + err.Error()}
			return
		}
		op, err := protocol.DecodeOp(line)
		if err != nil {
			inputs <- badInput{err: err}
			return
		}
		inputs <- opInput{op: op}
	}
}

// writer writes event lines to stdout on its own goroutine, so a slow
// daemon never stalls the call's clock.
type writer struct {
	q    chan []byte
	gone chan struct{}
	done chan struct{}
}

func newWriter(out io.Writer, capacity int) *writer {
	w := &writer{q: make(chan []byte, capacity), gone: make(chan struct{}), done: make(chan struct{})}
	go w.loop(out)
	return w
}

func (w *writer) loop(out io.Writer) {
	defer close(w.done)
	failed := false
	for line := range w.q {
		if failed {
			continue
		}
		if _, err := out.Write(line); err != nil {
			failed = true
			close(w.gone)
		}
	}
}

// send queues a line; false when the queue is full.
func (w *writer) send(line []byte) bool {
	select {
	case w.q <- line:
		return true
	default:
		return false
	}
}

// close stops taking lines and waits up to budget for the queue to drain.
func (w *writer) close(budget time.Duration) {
	close(w.q)
	t := time.NewTimer(max(budget, 0))
	defer t.Stop()
	select {
	case <-w.done:
	case <-t.C:
	}
}
