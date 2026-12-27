package server

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
)

// contentSecurityPolicy is what the dashboard is allowed to load.
//
// Inline styles stay allowed because the component library writes them at
// runtime. Everything else is the bundle this binary embeds, so nothing from
// another origin has a reason to run or to frame the page.
const contentSecurityPolicy = "default-src 'self'; style-src 'self' 'unsafe-inline'; " +
	"img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"

// protect wraps the routed handler with the checks that exist because a browser
// can be made to send requests its user never asked for.
//
// A Bearer header already keeps another site from acting as a signed-in operator:
// it cannot read the token, and it cannot attach the header without a preflight
// this server never answers. Two things are left over. The login endpoint takes
// no header, and under AUTH_DISABLED no endpoint does, so there the header was
// never the defence.
func (s *Server) protect(next http.Handler) http.Handler {
	cross := http.NewCrossOriginProtection()
	hosts := parseHosts(s.cfg.AllowedHosts)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Content-Security-Policy", contentSecurityPolicy)

		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}

		// A page on another site whose hostname has been re-pointed at this pool
		// is same-origin to the browser, so the cross-origin check below passes
		// it and it can read every answer. The Host header still carries the name
		// the page used. Only checked when nothing else stands in the way: with
		// authentication on, that page has no credential to send.
		if s.auth.Disabled() && !hosts.allows(r.Host) {
			http.Error(w, fmt.Sprintf(
				"host %q is not allowed while AUTH_DISABLED is set: add it to ALLOWED_HOSTS", r.Host),
				http.StatusForbidden)
			return
		}

		if err := cross.Check(r); err != nil && !hosts.trusts(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// hostList is ALLOWED_HOSTS, parsed.
type hostList struct {
	any   bool
	names map[string]bool
}

func parseHosts(value string) hostList {
	list := hostList{names: make(map[string]bool)}
	for name := range strings.SplitSeq(value, ",") {
		name = normalizeHost(name)
		switch name {
		case "":
		case "*":
			list.any = true
		default:
			list.names[name] = true
		}
	}
	return list
}

func normalizeHost(name string) string {
	return strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), ".")
}

// allows reports whether a Host header names this pool.
//
// An address literal, localhost and a name without a dot pass unlisted, because
// none of them is a name someone else controls: re-pointing needs a public DNS
// name. That keeps a compose service name and a published loopback port working
// with no configuration.
func (l hostList) allows(host string) bool {
	if l.any {
		return true
	}
	name := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		name = h
	}
	name = normalizeHost(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]"))
	if name == "" {
		return false
	}
	if _, err := netip.ParseAddr(name); err == nil {
		return true
	}
	return name == "localhost" || !strings.Contains(name, ".") || l.names[name]
}

// trusts reports whether a request the cross-origin check refused comes from a
// page served under a listed name.
//
// This is the reverse proxy that rewrites Host and serves plain HTTP: the browser
// sends no Sec-Fetch-Site outside a secure context, so Origin is compared with a
// Host the proxy has already replaced, and the dashboard's own requests look
// foreign. A request that does carry Sec-Fetch-Site was judged by the browser
// itself and gets no second opinion here.
func (l hostList) trusts(r *http.Request) bool {
	if r.Header.Get("Sec-Fetch-Site") != "" {
		return false
	}
	origin, err := url.Parse(r.Header.Get("Origin"))
	if err != nil {
		return false
	}
	return l.names[normalizeHost(origin.Hostname())]
}
