package pool

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/lncrawl/tor-pool/internal/config"
	"github.com/lncrawl/tor-pool/internal/stats"
	"github.com/lncrawl/tor-pool/internal/tor"
	"github.com/lncrawl/tor-pool/internal/tortest"
)

// newBurnPool is a pool in which every instance has a confirmed exit of its own.
func newBurnPool(t *testing.T, size int) *Pool {
	t.Helper()
	p := newFakePool(t, size, func(cfg *config.Config) { cfg.ExtraTorConfig = tortest.OwnExit })
	if n := p.RoutableCount(); n != size {
		t.Fatalf("routable = %d, want %d", n, size)
	}
	for _, inst := range p.fleet.Instances() {
		confirmExit(t, p, inst)
	}
	return p
}

func confirmExit(t *testing.T, p *Pool, inst *tor.Instance) {
	t.Helper()
	if _, err := p.reach(t.Context(), inst); err != nil || !inst.ExitConfirmed() {
		t.Fatalf("instance %d: exit confirmed = %v, %v", inst.Index(), inst.ExitConfirmed(), err)
	}
}

// refuse has a site turn away the exit of one instance, through a session of its own.
func refuse(t *testing.T, p *Pool, instance int, site string, kind FailureKind) {
	t.Helper()
	key := "reporter of " + site
	p.sessions.pin(key, instance, time.Now())
	defer p.sessions.drop(key)
	if got, ok := p.ReportFailure(key, kind, site, "test"); !ok || got != instance {
		t.Fatalf("report counted against %d, %v; want %d", got, ok, instance)
	}
}

func rotatedTo(t *testing.T, p *Pool, key, site string) int {
	t.Helper()
	inst, err := p.RotateSession(key, false, site)
	if err != nil {
		t.Fatalf("rotate: %v", err)
	}
	return inst.Index()
}

func TestStrictSitesDoNotQuarantineThePool(t *testing.T) {
	// They refused every exit they were given, one after another, and the pool took
	// each of them away from the sites that were content with it.
	t.Parallel()
	const size = 3
	p := newBurnPool(t, size)
	for range 5 {
		for i := range size {
			refuse(t, p, i, "strict.test", KindCaptcha)
			refuse(t, p, (i+1)%size, "strict-too.test", KindBlocked)
		}
	}
	for instance := range size {
		if n := quarantines(p, instance); n != 0 {
			t.Errorf("instance %d quarantined %d time(s)", instance, n)
		}
		view := p.healthFor(instance).snapshot(time.Now(), p.policy())
		if view.FailuresByKind[KindCaptcha] != 5 || view.ClientFailures != 10 {
			t.Errorf("instance %d counted %v, want every report in the totals", instance, view.FailuresByKind)
		}
	}
}

func TestSitesThatBeginWithTheSameExitCostOnlyThatOne(t *testing.T) {
	t.Parallel()
	const size = 3
	p := newBurnPool(t, size)
	for instance := range size {
		for _, site := range []string{"a.test", "b.test"} {
			refuse(t, p, instance, site, KindCaptcha)
		}
	}
	for instance, want := range []int{1, 0, 0} {
		if n := quarantines(p, instance); n != want {
			t.Errorf("instance %d quarantined %d time(s), want %d", instance, n, want)
		}
	}
}
func TestAnExitThatSeveralSitesRefuseIsQuarantined(t *testing.T) {
	t.Parallel()
	p := newBurnPool(t, 2)
	refuse(t, p, 0, "one.test", KindCaptcha)
	refuse(t, p, 0, "one.test", KindCaptcha)
	if n := quarantines(p, 0); n != 0 {
		t.Fatalf("quarantined %d time(s) on the word of one site", n)
	}
	refuse(t, p, 0, "two.test", KindCaptcha)
	if n := quarantines(p, 0); n != 1 {
		t.Errorf("quarantined %d time(s), want 1: two sites that refuse nothing else agree", n)
	}
	for _, event := range p.events.Recent(0) {
		if event.Type == stats.EventQuarantine && !strings.Contains(event.Detail, "on two.test") {
			t.Errorf("detail = %q, want it to name the site", event.Detail)
		}
	}
}

func TestOneSiteDoesNotDecideAProbation(t *testing.T) {
	// The repair was not for its sake, and it may dislike every exit there is.
	t.Parallel()
	p := newBurnPool(t, 1)
	p.healthFor(0).remediated(time.Now())
	refuse(t, p, 0, "one.test", KindCaptcha)
	if got := stateOf(p, 0); got != StateProbation {
		t.Errorf("state = %s, want probation to go on", got)
	}
	refuse(t, p, 0, "two.test", KindCaptcha)
	if n := quarantines(p, 0); n != 1 {
		t.Errorf("quarantined %d time(s), want 1 once enough sites agree", n)
	}
}

func TestWhatIsNotARefusalIsScoredAsEver(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		kind    FailureKind
		site    string
		prepare func(*Pool)
	}{
		"no site named":      {kind: KindCaptcha},
		"not about the exit": {kind: KindOther, site: "one.test"},
		"the exit is only a guess": {kind: KindCaptcha, site: "one.test", prepare: func(p *Pool) {
			_ = p.RotateInstance(0)
			p.mu.Lock()
			p.stateLocked(0).quietUntil = time.Time{}
			p.mu.Unlock()
		}},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			p := newBurnPool(t, 1)
			if tc.prepare != nil {
				tc.prepare(p)
			}
			for range p.cfg.QuarantineConsecutive {
				if quarantines(p, 0) == 0 {
					refuse(t, p, 0, tc.site, tc.kind)
				}
			}
			if n := quarantines(p, 0); n != 1 {
				t.Errorf("quarantined %d time(s), want 1", n)
			}
		})
	}
}

func TestARotationAvoidsExitsBurntOnTheSite(t *testing.T) {
	t.Parallel()
	p := newBurnPool(t, 4)
	refuse(t, p, 0, "strict.test", KindCaptcha)
	refuse(t, p, 1, "strict.test", KindCaptcha)
	// Busy, so that load alone would never pick it.
	for i := range 5 {
		p.sessions.pin(fmt.Sprint("busy ", i), 3, time.Now())
	}

	for i := range 10 {
		key := fmt.Sprint("strict ", i)
		p.sessions.pin(key, 2, time.Now())
		if got := rotatedTo(t, p, key, "strict.test"); got != 3 {
			t.Errorf("a session for the site moved from 2 to %d, want 3, the only other exit it has not refused", got)
		}
		p.sessions.drop(key)
	}
	seen := map[int]bool{}
	for i := range 40 {
		key := fmt.Sprint("calm ", i)
		seen[rotatedTo(t, p, key, "calm.test")] = true
	}
	if !seen[0] || !seen[1] {
		t.Errorf("sessions for another site went to %v, want the burnt exits used as well", seen)
	}
	for instance := range 4 {
		if n := p.fleet.Instances()[instance].NewnymWait(); n != 0 {
			t.Errorf("instance %d was given a new exit while there was somewhere to go", instance)
		}
	}
}

func TestABurnFollowsTheExitAndNotTheInstance(t *testing.T) {
	t.Parallel()
	p := newBurnPool(t, 1)
	inst := instanceOf(t, p, 0)
	refuse(t, p, 0, "strict.test", KindBlocked)
	burnt := inst.ExitNode().Address
	if !p.Burnt("strict.test", inst) || p.Burnt("calm.test", inst) {
		t.Fatal("the exit has to be burnt on the site that refused it, and on no other")
	}
	if n := p.SitesRefusing(burnt); n != 1 {
		t.Errorf("sites refusing the exit = %d, want 1", n)
	}

	if err := p.RotateInstance(0); err != nil {
		t.Fatal(err)
	}
	if now := inst.ExitNode().Address; now == burnt || p.Burnt("strict.test", inst) {
		t.Errorf("exit %s after a rotation from %s is burnt = %v, want a clean one",
			now, burnt, p.Burnt("strict.test", inst))
	}
	if !p.burns.has("strict.test", burnt, time.Now()) {
		t.Error("the old exit was forgotten, and it may come back behind another instance")
	}
}

func TestASiteThatRefusedEveryExitIsGivenAFreshOne(t *testing.T) {
	// Its refusals quarantine nothing any more, and that is what used to bring it
	// new exits.
	t.Parallel()
	const size = 3
	p := newBurnPool(t, size)
	for instance := range size {
		refuse(t, p, instance, "strict.test", KindCaptcha)
	}
	// Instance 1 has the fewest sessions to disturb.
	for _, instance := range []int{0, 0, 0, 1, 2, 2, 2} {
		p.sessions.pin(fmt.Sprint("other ", p.SessionCount()), instance, time.Now())
	}
	p.sessions.pin("strict", 0, time.Now())

	// Moved to the emptiest one, so another has to be refreshed: that one is in use.
	given := rotatedTo(t, p, "strict", "strict.test")
	if given != 1 || !p.Burnt("strict.test", instanceOf(t, p, given)) {
		t.Fatalf("moved to %d, want 1 and burnt", given)
	}
	waitFor(t, "a clean exit", func() bool {
		return len(p.notBurnt("strict.test", p.readyInstances(), unpinned)) == 1
	})
	clean := p.notBurnt("strict.test", p.readyInstances(), unpinned)[0].Index()
	if clean == given {
		t.Error("the instance the caller was just sent to lost its circuits")
	}
	waitFor(t, "the rotation to end", func() bool { return !p.rotationWindow(clean, time.Now().Add(time.Minute)) })
	if got := rotatedTo(t, p, "strict", "strict.test"); got != clean {
		t.Errorf("moved to %d next, want %d with the clean exit", got, clean)
	}
}

func TestFreshExitsAreRationed(t *testing.T) {
	t.Parallel()
	p := newBurnPool(t, 1)
	now := time.Now()
	if !p.claimFreshExit(now) {
		t.Fatal("the first one was refused")
	}
	if p.claimFreshExit(now.Add(freshExitEvery - time.Second)) {
		t.Error("a second one was allowed at once: a strict site would spend every exit")
	}
	later := now.Add(freshExitEvery)
	p.beginRotation(0)
	if p.claimFreshExit(later) {
		t.Error("allowed while an instance is rotating, which would leave two without circuits")
	}
	p.endRotation(0)
	if !p.claimFreshExit(later) {
		t.Error("still refused after the wait")
	}
}

func TestAPoolOfOneIsRefreshedInPlace(t *testing.T) {
	t.Parallel()
	p := newBurnPool(t, 1)
	refuse(t, p, 0, "strict.test", KindCaptcha)
	// Under a key the pool has not seen, which is how scraper moves.
	if got := rotatedTo(t, p, "new", "strict.test"); got != 0 {
		t.Fatalf("moved to %d in a pool of one", got)
	}
	waitFor(t, "a clean exit", func() bool { return !p.Burnt("strict.test", instanceOf(t, p, 0)) })
	if got := p.sessions.instanceOf("new"); got != 0 {
		t.Errorf("session is on %d, want it still pinned", got)
	}
}

func TestBurnsExpireAndAreBounded(t *testing.T) {
	const size = 3
	now := time.Now()
	b := newBurns(time.Minute, size)
	b.add("a.test", "192.0.2.1", now)
	b.add("b.test", "192.0.2.1", now.Add(time.Second))
	if isNew, refused := b.add("a.test", "192.0.2.1", now.Add(30*time.Second)); isNew || refused != 1 {
		t.Errorf("add = %v, %d for a known burn, want false and 1", isNew, refused)
	}

	at := now.Add(62 * time.Second)
	if b.has("b.test", "192.0.2.1", at) {
		t.Error("a burn outlived its time")
	}
	if !b.has("a.test", "192.0.2.1", at) {
		t.Error("a burn that was reported again expired with its first report")
	}
	if n := b.sitesRefusing("192.0.2.1", at); n != 1 {
		t.Errorf("sites refusing = %d, want 1", n)
	}

	for i := range 100 {
		b.add(fmt.Sprintf("%d.test", i), "192.0.2.9", at)
	}
	if b.queue.Len() != size || len(b.bySite) != size || b.sites["192.0.2.9"] != size || len(b.sites) != 1 {
		t.Errorf("holding %d burns, %d sites, %v; want %d, however many hosts are named",
			b.queue.Len(), len(b.bySite), b.sites, size)
	}
	if !b.has("99.test", "192.0.2.9", at) || b.has("a.test", "192.0.2.1", at) {
		t.Error("want the oldest burn to make room, not the newest")
	}
	b.expireLocked(at.Add(time.Hour))
	if len(b.bySite) != 0 || len(b.sites) != 0 || b.queue.Len() != 0 {
		t.Errorf("%d sites and %d exits left behind", len(b.bySite), len(b.sites))
	}
}

func TestSite(t *testing.T) {
	p := &Pool{cfg: &config.Config{BurnTTL: time.Hour}}
	for host, want := range map[string]string{
		"example.com":            "example.com",
		" WWW.Example.COM.":      "www.example.com",
		"example.com:8443":       "example.com",
		"192.0.2.1:80":           "192.0.2.1",
		"[2001:db8::1]:443":      "2001:db8::1",
		"2001:db8::1":            "2001:db8::1",
		"":                       "",
		"https://example.com/a":  "", // would be the host "https" for every site
		"example.com/a":          "",
		"two words":              "",
		"line\nbreak":            "",
		strings.Repeat("a", 254): "",
	} {
		if got := p.Site(host); got != want {
			t.Errorf("Site(%q) = %q, want %q", host, got, want)
		}
	}
	p.cfg.BurnTTL = 0
	if got := p.Site("example.com"); got != "" {
		t.Errorf("Site = %q with BURN_TTL off, want nothing", got)
	}
}
