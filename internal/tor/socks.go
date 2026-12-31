package tor

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"time"
)

// The client half of SOCKS5, as far as talking to a tor child needs it. The
// server half, which faces the callers, is in internal/proxy.
const (
	socksVersion = 0x05
	socksNoAuth  = 0x00
	socksConnect = 0x01

	socksIPv4   = 0x01
	socksDomain = 0x03
	socksIPv6   = 0x04

	socksSucceeded = 0x00

	// maxSocksDomain is the protocol's own ceiling: the length is a single byte.
	maxSocksDomain = 255
)

// DialThrough opens a connection to host:port through a tor instance's SOCKS
// port. A deadline on ctx bounds the whole handshake and not what follows it.
//
// No credentials are sent upstream on purpose. Tor's IsolateSOCKSAuth is on by
// default, so passing the session key through would give every session its own
// circuit *inside* one instance — two callers pinned to the same instance would
// then see different exit IPs, which contradicts the model this pool is built
// on ("one instance is one exit identity") and would make the reported
// per-instance exit IP meaningless.
func DialThrough(ctx context.Context, socksAddr, host string, port int) (net.Conn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", socksAddr)
	if err != nil {
		return nil, fmt.Errorf("dial instance socks %s: %w", socksAddr, err)
	}

	// Cleared again before the caller takes over, so relaying is not bounded by it.
	if deadline, ok := ctx.Deadline(); ok {
		if err := conn.SetDeadline(deadline); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("set handshake deadline: %w", err)
		}
	}

	if err := clientHandshake(conn, host, port); err != nil {
		_ = conn.Close()
		return nil, err
	}

	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("clear handshake deadline: %w", err)
	}
	return conn, nil
}

// clientHandshake performs a no-auth SOCKS5 CONNECT against tor.
func clientHandshake(conn net.Conn, host string, port int) error {
	if _, err := conn.Write([]byte{socksVersion, 0x01, socksNoAuth}); err != nil {
		return fmt.Errorf("write socks greeting: %w", err)
	}

	resp := make([]byte, 2)
	if _, err := io.ReadFull(conn, resp); err != nil {
		return fmt.Errorf("read socks method selection: %w", err)
	}
	if resp[0] != socksVersion {
		return fmt.Errorf("instance replied with socks version %d", resp[0])
	}
	if resp[1] != socksNoAuth {
		return fmt.Errorf("instance demanded auth method %#x", resp[1])
	}

	req, err := encodeConnectRequest(host, port)
	if err != nil {
		return err
	}
	if _, err := conn.Write(req); err != nil {
		return fmt.Errorf("write socks connect: %w", err)
	}
	return readConnectReply(conn)
}

// encodeConnectRequest builds a CONNECT request, preserving a domain as a
// domain so that DNS resolution happens inside Tor.
func encodeConnectRequest(host string, port int) ([]byte, error) {
	buf := []byte{socksVersion, socksConnect, 0x00}

	switch ip := net.ParseIP(host); {
	case ip == nil:
		if len(host) > maxSocksDomain {
			return nil, fmt.Errorf("domain name too long (%d bytes)", len(host))
		}
		buf = append(buf, socksDomain, byte(len(host)))
		buf = append(buf, host...)
	case ip.To4() != nil:
		buf = append(buf, socksIPv4)
		buf = append(buf, ip.To4()...)
	default:
		buf = append(buf, socksIPv6)
		buf = append(buf, ip.To16()...)
	}

	return binary.BigEndian.AppendUint16(buf, uint16(port)), nil //nolint:gosec // range-checked by the wire format
}

// readConnectReply reads tor's reply and consumes the variable-length bound
// address so the stream is positioned at the start of the tunnelled data.
func readConnectReply(conn net.Conn) error {
	header := make([]byte, 4)
	if _, err := io.ReadFull(conn, header); err != nil {
		return fmt.Errorf("read socks reply: %w", err)
	}
	if header[0] != socksVersion {
		return fmt.Errorf("instance replied with socks version %d", header[0])
	}

	// The bound address must be drained even on failure, or a reused
	// connection would desynchronise. Length depends on the address type.
	var addrLen int
	switch header[3] {
	case socksIPv4:
		addrLen = net.IPv4len
	case socksIPv6:
		addrLen = net.IPv6len
	case socksDomain:
		length := make([]byte, 1)
		if _, err := io.ReadFull(conn, length); err != nil {
			return fmt.Errorf("read bound domain length: %w", err)
		}
		addrLen = int(length[0])
	default:
		return fmt.Errorf("instance replied with address type %#x", header[3])
	}
	if _, err := io.CopyN(io.Discard, conn, int64(addrLen)+2); err != nil {
		return fmt.Errorf("drain bound address: %w", err)
	}

	if header[1] != socksSucceeded {
		return &UpstreamError{Code: header[1]}
	}
	return nil
}

// UpstreamError is a non-success SOCKS reply from a tor instance. It means the
// instance could not reach the destination — a signal worth scoring against
// that instance, unlike a client-side protocol error.
type UpstreamError struct {
	Code byte
}

func (e *UpstreamError) Error() string {
	return fmt.Sprintf("tor refused the connection (socks reply %#x: %s)", e.Code, e.Reply())
}

// Reply names the reply code in words.
func (e *UpstreamError) Reply() string {
	switch e.Code {
	case 0x01:
		return "general failure"
	case 0x02:
		return "connection not allowed"
	case 0x03:
		return "network unreachable"
	case 0x04:
		return "host unreachable"
	case 0x05:
		return "connection refused"
	case 0x06:
		return "ttl expired"
	case 0x07:
		return "command not supported"
	case 0x08:
		return "address type not supported"
	default:
		return "unknown"
	}
}
