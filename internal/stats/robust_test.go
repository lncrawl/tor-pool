package stats

import (
	"sync"
	"testing"
	"time"
)

func TestUnsubscribingWhileEventsArriveDoesNotPanic(t *testing.T) {
	// A closed dashboard tab unsubscribes while the pool is recording. Sending
	// outside the lock raced the close, and a send on a closed channel takes the
	// whole process down with it — as PID 1, every tor included.
	l := NewEventLog(100)
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
					l.Add(Event{Type: EventRotate, Message: "x"})
				}
			}
		})
	}
	for range 20000 {
		_, release := l.Subscribe(1)
		release()
	}
	close(stop)
	wg.Wait()
}

func BenchmarkRecentAfterABusyMinute(b *testing.B) {
	c := NewCollector(time.Second, 5*time.Minute)
	now := time.Now().Add(-5 * time.Minute)
	for i := range 300 {
		bucket := c.fine.advance(now.Add(time.Duration(i) * time.Second))
		for j := range 100 {
			bucket.latencies = append(bucket.latencies, float64((j*7919)%1000))
		}
	}
	for b.Loop() {
		c.Recent()
	}
}

func BenchmarkCoarseHistoryUnsorted(b *testing.B) {
	for b.Loop() {
		b.StopTimer()
		c := NewCollector(time.Second, time.Minute)
		for i := range 20000 {
			c.RecordRequest(0, 0, 0, time.Duration((i*7919)%20000)*time.Microsecond, false)
		}
		b.StartTimer()
		c.History(true)
	}
}
