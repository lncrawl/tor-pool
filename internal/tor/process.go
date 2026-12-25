package tor

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

// LogFunc receives a line tor wrote to stderr, already stripped of its
// timestamp prefix.
type LogFunc func(level, message string)

// stopGrace is how long a tor process gets to exit on SIGTERM before it is
// killed. Tor flushes its state directory on shutdown; cutting that short is
// what produces a corrupt DataDirectory on the next start.
const stopGrace = 10 * time.Second

// logDrainGrace is how long after tor exits its log pipe may stay open. A
// pluggable transport inherits the pipe and can outlive the tor that started it,
// and waiting for it would leave a dead tor looking alive.
const logDrainGrace = 2 * time.Second

// ErrStopped means a process was stopped before it was ever launched.
var ErrStopped = errors.New("tor: process was stopped before it started")

// Process supervises one tor child process.
//
// Its zero value is unusable; construct with NewProcess. All methods are safe
// for concurrent use.
type Process struct {
	cfg    InstanceConfig
	binary string
	onLog  LogFunc

	mu      sync.Mutex
	cmd     *exec.Cmd
	done    chan struct{} // closed when the process has been reaped
	stopped bool
	exitErr error
}

// NewProcess prepares a supervisor for one instance. Nothing is started until
// Start is called.
func NewProcess(binary string, cfg InstanceConfig, onLog LogFunc) *Process {
	if onLog == nil {
		onLog = func(string, string) {}
	}
	return &Process{binary: binary, cfg: cfg, onLog: onLog}
}

// Config returns the instance configuration this process was built from.
func (p *Process) Config() InstanceConfig { return p.cfg }

// Start writes the torrc and launches tor. It returns as soon as the process is
// running; use Connect to find out when it is usable.
//
// It takes no context: cancelling one would SIGKILL tor and skip the graceful
// shutdown that keeps the DataDirectory intact. Stop owns termination.
func (p *Process) Start() error {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.cmd != nil {
		return errors.New("tor: process already started")
	}
	if p.stopped {
		// Stop came first. Launching now would leave a tor running that everyone
		// who could have stopped it believes is already gone.
		return ErrStopped
	}

	if err := os.MkdirAll(p.cfg.DataDirectory, 0o700); err != nil {
		return fmt.Errorf("create data directory: %w", err)
	}
	// Tor refuses to start if its DataDirectory is group- or world-readable.
	if err := os.Chmod(p.cfg.DataDirectory, 0o700); err != nil {
		return fmt.Errorf("tighten data directory permissions: %w", err)
	}
	if err := os.WriteFile(p.cfg.TorrcPath(), []byte(p.cfg.Torrc()), 0o600); err != nil {
		return fmt.Errorf("write torrc: %w", err)
	}

	cmd := exec.Command(p.binary, "-f", p.cfg.TorrcPath()) //nolint:gosec // binary comes from config, not user input
	// A dedicated process group means Stop can signal tor without the signal
	// leaking to torpool itself when it is PID 1.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}

	// Tor logs everything to stderr; stdout stays quiet. A writer rather than a
	// pipe read here, so that reaping waits for the last lines: those say why it
	// died.
	cmd.Stderr = &logWriter{onLog: p.onLog}
	cmd.Stdout = io.Discard
	cmd.WaitDelay = logDrainGrace

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start tor: %w", err)
	}

	p.cmd = cmd
	p.done = make(chan struct{})

	go p.reap(cmd, p.done)

	return nil
}

// maxLogLine is the longest line kept whole. A longer one is reported in pieces
// rather than refused: a reader that stops reading fills the pipe, and tor then
// blocks on its next log line.
const maxLogLine = 256 * 1024

// logWriter splits what tor writes into lines and hands them to onLog.
type logWriter struct {
	onLog   LogFunc
	partial []byte
}

func (w *logWriter) Write(b []byte) (int, error) {
	n := len(b)
	for {
		line, rest, found := bytes.Cut(b, []byte{'\n'})
		if !found {
			w.partial = append(w.partial, b...)
			if len(w.partial) >= maxLogLine {
				w.emit(nil)
			}
			return n, nil
		}
		w.emit(line)
		b = rest
	}
}

func (w *logWriter) emit(rest []byte) {
	line := string(append(w.partial, rest...))
	w.partial = w.partial[:0]
	if strings.TrimSpace(line) != "" {
		w.onLog(splitTorLog(line))
	}
}

// reap waits for the process and records its exit, then signals done. Every
// child must be reaped: torpool is PID 1 and nothing else will.
func (p *Process) reap(cmd *exec.Cmd, done chan struct{}) {
	err := cmd.Wait()
	p.mu.Lock()
	p.exitErr = err
	p.mu.Unlock()
	close(done)
}

// Running reports whether the process is currently alive.
func (p *Process) Running() bool {
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	if done == nil {
		return false
	}
	select {
	case <-done:
		return false
	default:
		return true
	}
}

// Pid returns the process id, or 0 if it is not running.
func (p *Process) Pid() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.cmd == nil || p.cmd.Process == nil {
		return 0
	}
	return p.cmd.Process.Pid
}

// whileRunning derives a context that also ends when the process does, for waits
// that nothing but this process can satisfy.
func (p *Process) whileRunning(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	if done == nil {
		cancel()
		return ctx, cancel
	}
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	return ctx, cancel
}

// Wait blocks until the process exits and returns its exit error, if any.
func (p *Process) Wait() error {
	p.mu.Lock()
	done := p.done
	p.mu.Unlock()
	if done == nil {
		return errors.New("tor: process was never started")
	}
	<-done
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.exitErr
}

// Stop terminates tor and blocks until it has actually exited.
//
// Callers that go on to delete the DataDirectory MUST wait for this to return:
// removing state under a live tor leaves the next start inheriting a
// half-deleted directory, which fails in ways that look like network problems.
func (p *Process) Stop() error {
	p.mu.Lock()
	p.stopped = true
	cmd, done := p.cmd, p.done
	p.mu.Unlock()

	if cmd == nil || done == nil {
		return nil
	}
	select {
	case <-done:
		return nil // already gone
	default:
	}

	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil && !errors.Is(err, os.ErrProcessDone) {
		return fmt.Errorf("signal tor: %w", err)
	}

	timer := time.NewTimer(stopGrace)
	defer timer.Stop()
	select {
	case <-done:
		return nil
	case <-timer.C:
		if err := cmd.Process.Kill(); err != nil && !errors.Is(err, os.ErrProcessDone) {
			return fmt.Errorf("kill tor: %w", err)
		}
		<-done
		return nil
	}
}

// splitTorLog turns a tor stderr line into a level and a message. Lines look
// like:
//
//	Jul 27 22:14:03.000 [notice] Bootstrapped 100% (done): Done
//
// Anything unrecognised is reported verbatim at notice level rather than
// dropped.
func splitTorLog(line string) (level, message string) {
	open := strings.IndexByte(line, '[')
	closeIdx := strings.IndexByte(line, ']')
	if open < 0 || closeIdx < open {
		return "notice", strings.TrimSpace(line)
	}
	level = line[open+1 : closeIdx]
	message = strings.TrimSpace(line[closeIdx+1:])
	if message == "" {
		message = strings.TrimSpace(line)
	}
	return level, message
}
