package tor

import (
	"bytes"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// newReplyPipe returns a connected pair whose far end has already been told what
// to send.
func newReplyPipe(t *testing.T, replies ...[]byte) net.Conn {
	t.Helper()
	client, server := net.Pipe()
	deadline := time.Now().Add(2 * time.Second)
	_ = client.SetDeadline(deadline)
	_ = server.SetDeadline(deadline)
	t.Cleanup(func() {
		_ = client.Close()
		_ = server.Close()
	})
	go func() {
		for _, reply := range replies {
			_, _ = server.Write(reply)
		}
	}()
	return client
}

func TestEncodeConnectRequestPreservesDomain(t *testing.T) {
	got, err := encodeConnectRequest("example.com", 443)
	if err != nil {
		t.Fatalf("encodeConnectRequest: %v", err)
	}
	want := []byte{socksVersion, socksConnect, 0x00, socksDomain, 11}
	want = append(want, "example.com"...)
	want = append(want, 0x01, 0xbb)
	if !bytes.Equal(got, want) {
		t.Errorf("encoded = %v\nwant     %v", got, want)
	}
}

func TestEncodeConnectRequestSendsAddressesAsAddresses(t *testing.T) {
	for host, want := range map[string][]byte{
		"192.0.2.7":   {socksVersion, socksConnect, 0x00, socksIPv4, 192, 0, 2, 7, 0, 80},
		"2001:db8::1": append(append([]byte{socksVersion, socksConnect, 0x00, socksIPv6}, net.ParseIP("2001:db8::1")...), 0, 80),
	} {
		got, err := encodeConnectRequest(host, 80)
		if err != nil {
			t.Fatalf("encodeConnectRequest(%s): %v", host, err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s encoded = %v\nwant %v", host, got, want)
		}
	}
}

func TestEncodeConnectRequestRejectsOverlongDomain(t *testing.T) {
	if _, err := encodeConnectRequest(strings.Repeat("a", 300), 80); err == nil {
		t.Fatal("expected an error: the wire format caps a domain at 255 bytes")
	}
}

func TestReadConnectReplySuccessDrainsBoundAddress(t *testing.T) {
	// Success, IPv4 bound address, then a byte of tunnelled payload.
	client := newReplyPipe(t,
		[]byte{socksVersion, socksSucceeded, 0x00, socksIPv4, 1, 2, 3, 4, 0x1f, 0x90}, []byte{'H'})

	if err := readConnectReply(client); err != nil {
		t.Fatalf("readConnectReply: %v", err)
	}

	// The stream must now sit exactly at the start of the payload; a bound
	// address left undrained would desynchronise everything after it.
	buf := make([]byte, 1)
	if _, err := io.ReadFull(client, buf); err != nil {
		t.Fatalf("reading payload: %v", err)
	}
	if buf[0] != 'H' {
		t.Errorf("payload = %q, want 'H' — bound address was not drained correctly", buf[0])
	}
}

func TestReadConnectReplyFailureIsTypedAndDrains(t *testing.T) {
	client := newReplyPipe(t, []byte{socksVersion, 0x04, 0x00, socksIPv4, 0, 0, 0, 0, 0, 0})

	err := readConnectReply(client)
	if err == nil {
		t.Fatal("expected an error for a host-unreachable reply")
	}

	// The error must be typed: an upstream refusal is scored against the
	// instance, unlike a client-side protocol error.
	var upstreamErr *UpstreamError
	if !errors.As(err, &upstreamErr) {
		t.Fatalf("error is %T, want *UpstreamError", err)
	}
	if upstreamErr.Code != 0x04 {
		t.Errorf("Code = %#x, want 0x04", upstreamErr.Code)
	}
	if !strings.Contains(upstreamErr.Error(), "host unreachable") {
		t.Errorf("error text should name the condition, got %q", upstreamErr.Error())
	}
}

func TestReadConnectReplyDomainBoundAddress(t *testing.T) {
	host := "relay.local"
	reply := []byte{socksVersion, socksSucceeded, 0x00, socksDomain, byte(len(host))}
	reply = append(reply, host...)
	reply = append(reply, 0, 80, 'X')
	client := newReplyPipe(t, reply)

	if err := readConnectReply(client); err != nil {
		t.Fatalf("readConnectReply: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(client, buf); err != nil || buf[0] != 'X' {
		t.Errorf("variable-length bound address not drained correctly (read %q, err %v)", buf, err)
	}
}
