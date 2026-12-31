package proxy

import (
	"context"
	"net"
	"time"

	"github.com/lncrawl/tor-pool/internal/tor"
)

// upstreamTimeout bounds a single SOCKS handshake with a tor instance. Building
// a circuit to a new destination can be slow, but not minutes-slow; a stuck
// handshake must surface as a transport failure so the instance gets scored.
const upstreamTimeout = 60 * time.Second

// dialThroughInstance opens a connection to target via a tor instance's SOCKS
// port.
func dialThroughInstance(ctx context.Context, socksAddr string, t target) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, upstreamTimeout)
	defer cancel()
	return tor.DialThrough(ctx, socksAddr, t.host, t.port)
}
