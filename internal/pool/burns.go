package pool

import (
	"container/list"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/lncrawl/tor-pool/internal/stats"
	"github.com/lncrawl/tor-pool/internal/tor"
)

const (
	// maxBurns bounds the table. Hosts are named by callers, so nothing else does.
	maxBurns = 10000

	// maxSiteLen is the longest name DNS allows.
	maxSiteLen = 253

	// freshExitEvery is how often the pool gives an instance a new exit because a
	// site has refused all of them. A site that refuses every Tor exit would have the
	// pool spend them as fast as it is asked, and other sites are using them.
	freshExitEvery = 30 * time.Second
)

// burns remembers which exits a site has refused, so that the site is not sent
// back to them while every other site goes on using them.
//
// Kept by exit IP and not by instance. An instance gets another exit when it is
// rotated, and the same relay turns up again behind another instance.
type burns struct {
	mu  sync.Mutex
	ttl time.Duration
	max int
	// bySite holds a site's refused exits, each with its place in the queue.
	bySite map[string]map[string]*list.Element
	// sites is how many sites have refused an exit.
	sites map[string]int
	// queue is every burn in the order they expire. They all last equally long, so
	// that is the order they were last reported in.
	queue *list.List
}

type burn struct {
	site, exit string
	until      time.Time
}

func newBurns(ttl time.Duration, maxEntries int) *burns {
	return &burns{
		ttl:    ttl,
		max:    maxEntries,
		bySite: make(map[string]map[string]*list.Element),
		sites:  make(map[string]int),
		queue:  list.New(),
	}
}

// add records that site refused exit. It reports whether that is news, and how many
// exits the site has now refused. A burn that is already known lasts longer for
// being reported again.
func (b *burns) add(site, exit string, now time.Time) (isNew bool, refused int) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireLocked(now)

	until := now.Add(b.ttl)
	if known, ok := b.bySite[site][exit]; ok {
		known.Value.(*burn).until = until
		b.queue.MoveToBack(known)
		return false, len(b.bySite[site])
	}
	if b.queue.Len() >= b.max {
		b.removeLocked(b.queue.Front())
	}
	if b.bySite[site] == nil {
		b.bySite[site] = make(map[string]*list.Element)
	}
	b.bySite[site][exit] = b.queue.PushBack(&burn{site: site, exit: exit, until: until})
	b.sites[exit]++
	return true, len(b.bySite[site])
}

// has reports whether site has refused exit lately.
func (b *burns) has(site, exit string, now time.Time) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireLocked(now)
	_, ok := b.bySite[site][exit]
	return ok
}

// sitesRefusing reports how many sites have refused an exit lately.
func (b *burns) sitesRefusing(exit string, now time.Time) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.expireLocked(now)
	return b.sites[exit]
}

func (b *burns) expireLocked(now time.Time) {
	for first := b.queue.Front(); first != nil; first = b.queue.Front() {
		if now.Before(first.Value.(*burn).until) {
			return
		}
		b.removeLocked(first)
	}
}

func (b *burns) removeLocked(place *list.Element) {
	old := b.queue.Remove(place).(*burn)
	delete(b.bySite[old.site], old.exit)
	if len(b.bySite[old.site]) == 0 {
		delete(b.bySite, old.site)
	}
	b.sites[old.exit]--
	if b.sites[old.exit] == 0 {
		delete(b.sites, old.exit)
	}
}

// Site turns the host a caller sent into the name its burns are kept under.
//
// Empty for anything that is not a host, and always while BURN_TTL is off. Callers
// then behave as if none had been sent: a report is worth having either way.
func (p *Pool) Site(host string) string {
	host = strings.TrimSpace(host)
	// Looked for before the port is split off, which would read a URL as the host
	// "https" and make one site of them all.
	if p.cfg.BurnTTL <= 0 || strings.ContainsFunc(host, func(r rune) bool {
		return r <= ' ' || r == '/' || r == 0x7f
	}) {
		return ""
	}
	if name, _, err := net.SplitHostPort(host); err == nil {
		host = name
	}
	host = strings.TrimSuffix(strings.ToLower(strings.Trim(host, "[]")), ".")
	if len(host) > maxSiteLen {
		return ""
	}
	return host
}

// Burnt reports whether site has refused the exit an instance is using.
func (p *Pool) Burnt(site string, inst *tor.Instance) bool {
	exit := inst.ExitNode().Address
	return site != "" && exit != "" && p.burns.has(site, exit, time.Now())
}

// SitesRefusing reports how many sites have refused an exit lately.
func (p *Pool) SitesRefusing(exit string) int {
	return p.burns.sitesRefusing(exit, time.Now())
}

// refusedExit is the exit that a report of this kind says site refused, or empty if
// it names no site, is about something else, or the exit is not known for certain.
func (p *Pool) refusedExit(instance int, kind FailureKind, site string) string {
	if site == "" || !kind.refusal() {
		return ""
	}
	inst, ok := p.fleet.Get(instance)
	if !ok || !inst.ExitConfirmed() {
		return ""
	}
	return inst.ExitNode().Address
}

// recordRefusal remembers that a site refused an exit, and reports whether the
// instance has now failed enough to be quarantined.
//
// The report is scored only if this is the first exit the site has refused lately.
// Reported again, it says what is known. And a site that refuses one exit after
// another says more about itself than about any of them: scored each time, a strict
// site quarantined instances that every other site was content with. Either way the
// site is kept off the exit, so leaving it in service costs that site nothing.
func (p *Pool) recordRefusal(instance int, source FailureSource, kind FailureKind, site, exit string, now time.Time) (quarantine bool) {
	isNew, refused := p.burns.add(site, exit, now)
	if isNew {
		p.log.Info("exit is burnt on a site", "instance", instance, "exit", exit,
			"site", site, "kind", kind, "exits_refused", refused)
	}
	h := p.healthFor(instance)
	if !isNew || refused > 1 {
		h.count(source, kind)
		return false
	}
	return h.recordRefusal(source, kind, now, p.policy())
}

// notBurnt keeps the instances that would be a move for a site: neither the one it
// is leaving nor one whose exit it has refused.
func (p *Pool) notBurnt(site string, candidates []*tor.Instance, leaving int) []*tor.Instance {
	var fresh []*tor.Instance
	for _, inst := range candidates {
		if inst.Index() != leaving && !p.Burnt(site, inst) {
			fresh = append(fresh, inst)
		}
	}
	return fresh
}

// freshExit gives one instance a new exit, for a site that has nowhere left to go.
//
// Its refusals no longer quarantine anything by themselves, so nothing else would
// replace an exit for it before the burns expire. The instance is the one with the
// fewest sessions to disturb, other than the one the caller was just given.
func (p *Pool) freshExit(site string, given int) {
	var burnt []*tor.Instance
	for _, inst := range p.preferSettled(p.readyInstances()) {
		if p.Burnt(site, inst) {
			burnt = append(burnt, inst)
		}
	}
	inst := pick(burnt, p.sessions.countByInstance(), given)
	if inst == nil || !p.claimFreshExit(time.Now()) {
		return
	}
	instance := inst.Index()
	if err := p.StartRotateInstance(instance); err != nil {
		p.log.Warn("rotating an exit that is burnt failed", "instance", instance, "error", err)
		return
	}
	p.log.Info("every exit is burnt on a site, rotating one", "instance", instance, "site", site)
	p.events.Instance(stats.EventRotate, instance, "rotated because every exit is burnt on "+site, "")
}

// claimFreshExit reports whether it is time for another fresh exit, and takes the
// turn if so. Not while anything else is rotating: that one brings a new exit too.
func (p *Pool) claimFreshExit(now time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sweeping || now.Sub(p.lastFreshExit) < freshExitEvery {
		return false
	}
	for _, st := range p.states {
		if st.rotating > 0 {
			return false
		}
	}
	p.lastFreshExit = now
	return true
}
