// Package pool decides which tor instance carries a caller's traffic, keeps
// callers pinned to their instance, and tracks how well each instance behaves.
package pool

import (
	"container/list"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

// Session is one caller's pinning to an instance.
//
// A session is an identity hint, not a security boundary: many callers may
// present the same key, and they then deliberately share an instance.
//
// That stayed true when the proxy gained credentials, and now needs saying out
// loud rather than being obvious. A token decides whether a caller may use the
// pool at all; it does not partition it. Any valid token may claim any key, so
// sessions separate exit identities, not tenants.
type Session struct {
	Key       string    `json:"key"`
	Instance  int       `json:"instance"`
	CreatedAt time.Time `json:"created_at"`
	LastSeen  time.Time `json:"last_seen"`
	Requests  int64     `json:"requests"`
	Failures  int64     `json:"failures"`
	BytesUp   int64     `json:"bytes_up"`
	BytesDown int64     `json:"bytes_down"`
	Active    int       `json:"active"`
}

// MaxSessionKeyLen is the longest key a session may have. It is the SOCKS5
// protocol's own ceiling, a username length being one byte, and every other way
// a key arrives is held to it so one caller has one key whichever way it came.
const MaxSessionKeyLen = 255

// BoundKey cuts a caller-supplied key to MaxSessionKeyLen.
//
// The table bounds how many keys there are; this bounds how much each one holds.
func BoundKey(key string) string {
	if len(key) > MaxSessionKeyLen {
		return key[:MaxSessionKeyLen]
	}
	return key
}

// unpinned is where a session without a pinning is.
const unpinned = -1

// entry is a session as the table holds it.
type entry struct {
	Session
	// idle is this entry's place in the eviction queue, nil while it has traffic
	// in flight.
	idle *list.Element
}

// sessions is the pinning table.
//
// Keys arrive from untrusted input (a SOCKS5 username), so the table is bounded:
// without a cap, a caller cycling keys would grow it without limit. The same
// caller also decides how often a full table has to make room, so that has to be
// cheap however large MAX_SESSIONS is: hence the queue and the running counts
// rather than a scan for either.
type sessions struct {
	mu    sync.Mutex
	byKey map[string]*entry
	// counts is how many sessions each instance carries.
	counts map[int]int
	// idle orders the sessions with nothing in flight, most recently used first.
	idle *list.List
	ttl  time.Duration
	max  int
}

func newSessions(ttl time.Duration, maxEntries int) *sessions {
	return &sessions{
		byKey:  make(map[string]*entry),
		counts: make(map[int]int),
		idle:   list.New(),
		ttl:    ttl,
		max:    maxEntries,
	}
}

// lookup returns a copy of the session for key, if one is pinned.
func (s *sessions) lookup(key string) (Session, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byKey[key]
	if !ok {
		return Session{}, false
	}
	return sess.Session, true
}

// instanceOf returns the instance key is pinned to, or unpinned.
func (s *sessions) instanceOf(key string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sess, ok := s.byKey[key]; ok {
		return sess.Instance
	}
	return unpinned
}

// pin assigns key to an instance, creating the session if needed. It reports
// whether the assignment changed.
func (s *sessions) pin(key string, instance int, now time.Time) (changed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pinLocked(key, instance, now)
}

// pinFrom is pin for a caller whose choice depends on where the session was. It
// does nothing, and reports false, if the session has moved since.
//
// Two first requests for one key each find it unpinned and each pick an instance.
// Letting both choices stand sent the pair through different exits, which is the
// one thing presenting the same key is supposed to rule out.
func (s *sessions) pinFrom(key string, from, to int, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	current := unpinned
	if sess, ok := s.byKey[key]; ok {
		current = sess.Instance
	}
	if current != from {
		return false
	}
	s.pinLocked(key, to, now)
	return true
}

func (s *sessions) pinLocked(key string, instance int, now time.Time) (changed bool) {
	sess, ok := s.byKey[key]
	if !ok {
		s.makeRoomLocked()
		sess = &entry{Session: Session{
			Key:       key,
			Instance:  instance,
			CreatedAt: now,
			LastSeen:  now,
		}}
		s.byKey[key] = sess
		s.counts[instance]++
		sess.idle = s.idle.PushFront(sess)
		return true
	}

	sess.LastSeen = now
	s.touchLocked(sess)
	if sess.Instance == instance {
		return false
	}
	s.uncountLocked(sess.Instance)
	s.counts[instance]++
	sess.Instance = instance
	return true
}

// touchLocked moves an idle session to the back of the eviction queue.
func (s *sessions) touchLocked(sess *entry) {
	if sess.idle != nil {
		s.idle.MoveToFront(sess.idle)
	}
}

func (s *sessions) uncountLocked(instance int) {
	s.counts[instance]--
	if s.counts[instance] <= 0 {
		delete(s.counts, instance)
	}
}

func (s *sessions) removeLocked(sess *entry) {
	delete(s.byKey, sess.Key)
	s.uncountLocked(sess.Instance)
	if sess.idle != nil {
		s.idle.Remove(sess.idle)
		sess.idle = nil
	}
}

// makeRoomLocked drops the least recently used idle session if the table is full.
//
// A session with traffic in flight goes only when every session has some, and
// then any one will do: the bound is what has to hold, and the caller is pinned
// again by its next request.
func (s *sessions) makeRoomLocked() {
	if len(s.byKey) < s.max {
		return
	}
	if oldest := s.idle.Back(); oldest != nil {
		s.removeLocked(oldest.Value.(*entry))
		return
	}
	for _, sess := range s.byKey {
		s.removeLocked(sess)
		return
	}
}

// begin marks the start of a request on a session, provided it is still pinned to
// instance.
//
// The check and the count are one step because the caller chose where to send the
// request before this: a session diverted in between would otherwise be charged
// for a request that goes out through an instance it no longer belongs to.
func (s *sessions) begin(key string, instance int, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byKey[key]
	if !ok || sess.Instance != instance {
		return false
	}
	sess.LastSeen = now
	sess.Requests++
	sess.Active++
	if sess.idle != nil {
		s.idle.Remove(sess.idle)
		sess.idle = nil
	}
	return true
}

// finish records the end of a request.
func (s *sessions) finish(key string, up, down int64, failed bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byKey[key]
	if !ok {
		return
	}
	if sess.Active > 0 {
		sess.Active--
	}
	if sess.Active == 0 && sess.idle == nil {
		sess.idle = s.idle.PushFront(sess)
	}
	sess.BytesUp += up
	sess.BytesDown += down
	if failed {
		sess.Failures++
	}
}

// recordFailure attributes a client-reported failure to a session.
func (s *sessions) recordFailure(key string) (instance int, ok bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byKey[key]
	if !ok {
		return 0, false
	}
	sess.Failures++
	sess.LastSeen = time.Now()
	s.touchLocked(sess)
	return sess.Instance, true
}

// drop removes a session's pinning.
func (s *sessions) drop(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byKey[key]
	if ok {
		s.removeLocked(sess)
	}
	return ok
}

// list returns a snapshot of all sessions, ordered by key.
//
// The order has to be stable for the same reason the fleet sorts its instances:
// this feeds a polled table. Go randomises map iteration, so an unsorted
// snapshot reshuffles the rows on every poll — and a caller who clicks "drop" on
// a row acts on whichever session landed there in the meantime.
func (s *sessions) list() []Session {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]Session, 0, len(s.byKey))
	for _, sess := range s.byKey {
		out = append(out, sess.Session)
	}
	slices.SortFunc(out, func(a, b Session) int { return strings.Compare(a.Key, b.Key) })
	return out
}

// countByInstance returns how many sessions are pinned to each instance. It is
// the input to load-based assignment.
func (s *sessions) countByInstance() map[int]int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return maps.Clone(s.counts)
}

// keysOn returns the sessions pinned to an instance.
func (s *sessions) keysOn(instance int) []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := make([]string, 0, s.counts[instance])
	for key, sess := range s.byKey {
		if sess.Instance == instance {
			keys = append(keys, key)
		}
	}
	return keys
}

// unpinInstance clears the pinning of every session on an instance, so their
// next request is reassigned. Returns how many were moved.
//
// Sessions are unpinned rather than reassigned immediately: picking now would
// crowd every displaced session onto whichever instance looks least loaded at
// this instant, while doing it lazily spreads them as they return.
func (s *sessions) unpinInstance(instance int) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	for _, sess := range s.byKey {
		if sess.Instance == instance {
			s.removeLocked(sess)
			n++
		}
	}
	return n
}

// sweep drops sessions idle for longer than the TTL and returns how many went.
func (s *sessions) sweep(now time.Time) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	var n int
	for _, sess := range s.byKey {
		// A session with traffic in flight is never idle, however old.
		if sess.Active == 0 && now.Sub(sess.LastSeen) > s.ttl {
			s.removeLocked(sess)
			n++
		}
	}
	return n
}

// count returns the number of live sessions.
func (s *sessions) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.byKey)
}
