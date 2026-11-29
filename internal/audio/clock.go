package audio

import "time"

// MaxLag is how far the clock may fall behind before it skips ticks instead
// of firing every missed one at once.
const MaxLag = time.Second

// Schedule places tick n at Start + n*Period, by absolute time, so a late
// tick never delays the ones after it and the clock does not drift.
type Schedule struct {
	Start  time.Time
	Period time.Duration
	next   int64
}

// Wait is how long until the next tick is due; zero or less means now.
func (s *Schedule) Wait(now time.Time) time.Duration {
	return s.due(s.next).Sub(now)
}

func (s *Schedule) due(n int64) time.Time {
	return s.Start.Add(time.Duration(n) * s.Period)
}

// Advance consumes the next tick at now and returns its index. When now is
// more than MaxLag past it, the ticks up to now are skipped and counted.
func (s *Schedule) Advance(now time.Time) (index, skipped int64) {
	if lag := now.Sub(s.due(s.next)); lag > MaxLag {
		skipped = int64(lag / s.Period)
		s.next += skipped
	}
	index = s.next
	s.next++
	return index, skipped
}

// Run calls tick once per period from start, by the schedule, until stop
// closes. It returns only then. tick runs on Run's goroutine.
func Run(stop <-chan struct{}, start time.Time, period time.Duration, tick func(now time.Time, skipped int64)) {
	s := Schedule{Start: start, Period: period}
	timer := time.NewTimer(time.Hour)
	defer timer.Stop()
	for {
		now := time.Now()
		if wait := s.Wait(now); wait > 0 {
			timer.Reset(wait)
			select {
			case <-stop:
				return
			case <-timer.C:
			}
			now = time.Now()
		} else {
			select {
			case <-stop:
				return
			default:
			}
		}
		_, skipped := s.Advance(now)
		tick(now, skipped)
	}
}
