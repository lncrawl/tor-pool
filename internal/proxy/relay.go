package proxy

import (
	"errors"
	"io"
	"net"
	"os"
	"syscall"
	"time"
)

// relayLinger is how long a client may keep a tunnel open after the destination
// has closed it.
//
// Tor ends the whole stream when the far side closes, so nothing the client sends
// from then on can arrive. A client that never closes its half would otherwise
// hold a goroutine and two descriptors for as long as it lives. The pause exists
// so the client can finish reading what is already in flight.
const relayLinger = 30 * time.Second

// relayResult reports what a completed relay transferred and whether the
// transport failed.
type relayResult struct {
	BytesUp   int64 // client → target
	BytesDown int64 // target → client
	Err       error
}

// relay copies bytes both ways until either side finishes, then returns totals.
//
// A normal proxy connection ends with one side closing, so an EOF or a "use of
// closed connection" is success, not failure. Only an error that could have come
// from the instance counts against it, because misclassifying here would
// quarantine healthy instances for doing their job.
func relay(client, upstream net.Conn) relayResult {
	return relayWithin(client, upstream, relayLinger)
}

func relayWithin(client, upstream net.Conn, linger time.Duration) relayResult {
	var (
		up    int64
		upErr error
		done  = make(chan struct{})
	)
	go func() {
		defer close(done)
		up, upErr = copyStream(upstream, client)
		// Half-close so the target sees the client's EOF and can respond,
		// instead of waiting for a full close that may never come.
		closeWrite(upstream)
	}()

	down, downErr := copyStream(client, upstream)
	closeWrite(client)
	_ = client.SetReadDeadline(time.Now().Add(linger))
	<-done

	return relayResult{BytesUp: up, BytesDown: down, Err: errors.Join(upErr, downErr)}
}

// copyStream copies one direction to its end.
//
// No buffer is supplied on purpose: between two TCP connections io.Copy splices
// inside the kernel, and one passed in here would be allocated for every
// connection and never touched.
func copyStream(dst, src net.Conn) (int64, error) {
	n, err := io.Copy(dst, src)
	if isExpectedClose(err) {
		return n, nil
	}
	return n, err
}

// closeWrite half-closes a TCP connection when possible.
func closeWrite(conn net.Conn) {
	type closeWriter interface{ CloseWrite() error }
	if cw, ok := conn.(closeWriter); ok {
		_ = cw.CloseWrite()
		return
	}
	_ = conn.Close()
}

// isExpectedClose reports whether an error is the ordinary end of a proxied
// connection rather than a fault worth scoring.
func isExpectedClose(err error) bool {
	switch {
	case err == nil,
		errors.Is(err, io.EOF),
		errors.Is(err, net.ErrClosed),
		errors.Is(err, syscall.EPIPE),
		// A client that navigates away resets rather than closing cleanly.
		// That is the client's business, not the instance's fault.
		errors.Is(err, syscall.ECONNRESET),
		// relayLinger ran out on a client that never closed its half.
		errors.Is(err, os.ErrDeadlineExceeded),
		// The instance is on loopback, where none of these can happen: they are
		// the client's network going away, a laptop put to sleep mid-download.
		errors.Is(err, syscall.ETIMEDOUT),
		errors.Is(err, syscall.EHOSTUNREACH),
		errors.Is(err, syscall.ENETUNREACH):
		return true
	default:
		return false
	}
}
