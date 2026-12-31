// Package tortest is a stand-in for the tor binary, for tests of what happens to
// real processes: launched, stalled, killed and replaced.
//
// The test binary doubles as the fake. A TestMain that calls Main first turns into
// tor whenever it is launched with a torrc, so nothing has to be compiled or
// installed for the tests to run.
package tortest

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
)

// Faults a test can give the fake, as lines of extra torrc configuration.
const (
	// StallWithState stops bootstrap part-way whenever the DataDirectory holds
	// state from an earlier run, as a poisoned cached consensus does.
	StallWithState = "FakeStallWithState 1"
	// RefuseNewnym fails every NEWNYM.
	RefuseNewnym = "FakeRefuseNewnym 1"
	// ExitAtOnce makes tor exit as soon as it is launched.
	ExitAtOnce = "FakeExitAtOnce 1"
)

// OwnExit gives each fake an exit relay of its own, and another one after every
// NEWNYM. Without it all of them leave through the same relay for good.
const OwnExit = "FakeOwnExit 1"

// exitFingerprint is the relay every fake circuit leaves through, and exitAddress
// where it is.
const (
	exitFingerprint = "CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
	exitAddress     = "192.0.2.1"
)

// deadExit is the file that says a fake's current exit reaches nothing.
const deadExit = "dead-exit"

// KillExit makes every connection through one fake fail from now on, until it is
// given a new circuit or has its DataDirectory wiped, as with a real dead exit.
func KillExit(dataDirectory string) error {
	return os.WriteFile(filepath.Join(dataDirectory, deadExit), nil, 0o600)
}

// Connects reports how many connections one fake has been asked for.
func Connects(dataDirectory string) int {
	log, _ := os.ReadFile(filepath.Join(dataDirectory, connectLog))
	return len(log)
}

// connectLog holds one byte per CONNECT, which is all a test counts them by.
const connectLog = "connects"

// Main runs the fake and exits if this process was launched as tor. Otherwise it
// returns and the tests go ahead.
func Main() {
	if len(os.Args) != 3 || os.Args[1] != "-f" {
		return
	}
	if err := run(os.Args[2]); err != nil {
		fmt.Fprintf(os.Stderr, "Jan 01 00:00:00.000 [err] %v\n", err)
		os.Exit(1)
	}
	os.Exit(0)
}

// Binary is the path to give the fleet as its tor binary.
func Binary() string {
	path, err := os.Executable()
	if err != nil {
		panic(err)
	}
	return path
}

func run(torrc string) error {
	conf, err := os.ReadFile(torrc)
	if err != nil {
		return err
	}
	has := func(fault string) bool { return strings.Contains(string(conf), fault) }
	if has(ExitAtOnce) {
		return errors.New("told to exit at once")
	}
	options := make(map[string]string)
	for line := range strings.SplitSeq(string(conf), "\n") {
		if key, value, ok := strings.Cut(line, " "); ok {
			options[key] = value
		}
	}

	dir := options["DataDirectory"]
	state := filepath.Join(dir, "state")
	_, err = os.Stat(state)
	stalled := err == nil && has(StallWithState)
	if err := os.WriteFile(state, nil, 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(dir, "control_auth_cookie"), make([]byte, 32), 0o600); err != nil {
		return err
	}

	control, err := net.Listen("tcp", options["ControlPort"])
	if err != nil {
		return err
	}
	socks, err := net.Listen("tcp", options["SocksPort"])
	if err != nil {
		return err
	}
	f := &fake{dir: dir, stalled: stalled, refuseNewnym: has(RefuseNewnym)}
	if has(OwnExit) {
		// No two fakes that run at once have a port in common.
		f.ownExit = control.Addr().(*net.TCPAddr).Port
	}
	go serve(socks, f.echo)
	go serve(control, f.command)

	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM)
	<-stop
	return nil
}

// fake is one running stand-in for tor.
type fake struct {
	dir                   string
	stalled, refuseNewnym bool
	// ownExit tells this fake's exits from another's, or is 0 under a shared one.
	ownExit int
	newnyms atomic.Int64
	// streams counts the connections open right now, for stream-status.
	streams atomic.Int64
}

// exit is the relay new streams leave through.
func (f *fake) exit() (fingerprint, address string) {
	if f.ownExit == 0 {
		return exitFingerprint, exitAddress
	}
	n := f.newnyms.Load()
	return fmt.Sprintf("%040X", int64(f.ownExit)<<8|n&0xff),
		fmt.Sprintf("10.%d.%d.%d", f.ownExit>>8, f.ownExit&0xff, n&0xff)
}

func serve(ln net.Listener, handle func(net.Conn)) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		go func() {
			defer func() { _ = conn.Close() }()
			handle(conn)
		}()
	}
}

// echo accepts any SOCKS5 CONNECT to a domain and sends back what it receives.
func (f *fake) echo(conn net.Conn) {
	if _, err := io.ReadFull(conn, make([]byte, 3)); err != nil {
		return
	}
	_, _ = conn.Write([]byte{5, 0})
	head := make([]byte, 5)
	if _, err := io.ReadFull(conn, head); err != nil {
		return
	}
	if _, err := io.ReadFull(conn, make([]byte, int(head[4])+2)); err != nil {
		return
	}
	f.logConnect()
	if _, err := os.Stat(filepath.Join(f.dir, deadExit)); err == nil {
		_, _ = conn.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	f.streams.Add(1)
	defer f.streams.Add(-1)
	_, _ = conn.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	_, _ = io.Copy(conn, conn)
}

func (f *fake) logConnect() {
	log, err := os.OpenFile(filepath.Join(f.dir, connectLog), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = log.Write([]byte{'.'})
	_ = log.Close()
}

func (f *fake) command(conn net.Conn) {
	lines := bufio.NewScanner(conn)
	for lines.Scan() {
		verb, argument, _ := strings.Cut(lines.Text(), " ")
		reply := "250 OK\r\n"
		switch {
		case verb == "GETINFO":
			reply = f.info(argument)
		case argument == "NEWNYM" && f.refuseNewnym:
			reply = "551 told to refuse\r\n"
		case argument == "NEWNYM":
			_ = os.Remove(filepath.Join(f.dir, deadExit))
			f.newnyms.Add(1)
		}
		if _, err := io.WriteString(conn, reply); err != nil {
			return
		}
	}
}

func (f *fake) info(key string) string {
	fingerprint, address := f.exit()
	switch {
	case key == "status/bootstrap-phase":
		progress := 100
		if f.stalled {
			progress = 50
		}
		return fmt.Sprintf("250-%s=NOTICE BOOTSTRAP PROGRESS=%d\r\n250 OK\r\n", key, progress)
	case key == "circuit-status":
		created := time.Now().UTC().Format("2006-01-02T15:04:05.000000")
		return fmt.Sprintf("250+%s=\r\n1 BUILT $AAAA~g,$BBBB~m,$%s~e PURPOSE=GENERAL TIME_CREATED=%s\r\n.\r\n250 OK\r\n",
			key, fingerprint, created)
	case key == "stream-status" && f.streams.Load() > 0:
		return fmt.Sprintf("250-%s=1 SUCCEEDED 1 example.com:443\r\n250 OK\r\n", key)
	case strings.HasPrefix(key, "ns/id/"):
		return fmt.Sprintf("250+%s=\r\nr exit id digest 2026-01-01 00:00:00 %s 9001 0\r\n.\r\n250 OK\r\n", key, address)
	default:
		return fmt.Sprintf("250-%s=\r\n250 OK\r\n", key)
	}
}
