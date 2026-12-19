package server

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/takobas/vartadns/internal/cache"
	"github.com/takobas/vartadns/internal/dnsmsg"
	"github.com/takobas/vartadns/internal/upstream"
)

// ---- local names (DNS rewrites) ------------------------------------------------------
//
// A rewrite makes VartaDNS answer a name itself:
//
//	nas.home       A      192.168.11.5
//	nas.home       AAAA   fd00::5
//	files.home     CNAME  nas.home
//	*.lab.local    A      192.168.11.20   (every name under lab.local, not lab.local itself)
//
// Rewrites are answered before filtering, for every client and group.

// Rewrite is one local record as stored in state.json.
type Rewrite struct {
	Name  string `json:"name"`
	Type  string `json:"type"` // A, AAAA or CNAME
	Value string `json:"value"`
}

// RewriteTTL is the TTL of local answers: short enough that a changed
// address reaches clients within minutes.
const RewriteTTL = 300

// MaxRewrites limits the table size (router memory).
const MaxRewrites = 5000

type rewriteEntry struct {
	a, aaaa [][]byte
	cname   string
}

// Rewrites is a compiled, read-only rewrite table.
type Rewrites struct {
	m map[string]*rewriteEntry // key: name or "*.suffix"
	n int
}

// Len returns the number of records.
func (t *Rewrites) Len() int {
	if t == nil {
		return 0
	}
	return t.n
}

// NormalizeName lower-cases a domain name and removes the trailing dot.
func NormalizeName(s string) string {
	return strings.Trim(strings.ToLower(strings.TrimSpace(s)), ".")
}

// ValidDomain reports whether s (already normalized) is a usable domain
// name: 1..253 characters, labels of 1..63 letters, digits, '-' or '_'.
func ValidDomain(s string) bool {
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// NormalizeRewrite cleans one record and checks it.
func NormalizeRewrite(r *Rewrite) error {
	r.Name = NormalizeName(r.Name)
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	r.Value = strings.TrimSpace(r.Value)
	base := strings.TrimPrefix(r.Name, "*.")
	if !ValidDomain(base) || strings.Contains(base, "*") {
		return fmt.Errorf("%q: not a valid name (use host.example or *.example)", r.Name)
	}
	switch r.Type {
	case "A":
		ip, err := netip.ParseAddr(r.Value)
		if err != nil || !ip.Is4() {
			return fmt.Errorf("%s: %q is not an IPv4 address", r.Name, r.Value)
		}
		r.Value = ip.String()
	case "AAAA":
		ip, err := netip.ParseAddr(r.Value)
		if err != nil || !ip.Is6() || ip.Is4In6() {
			return fmt.Errorf("%s: %q is not an IPv6 address", r.Name, r.Value)
		}
		r.Value = ip.String()
	case "CNAME":
		r.Value = NormalizeName(r.Value)
		if !ValidDomain(r.Value) {
			return fmt.Errorf("%s: %q is not a valid target name", r.Name, r.Value)
		}
		if r.Value == r.Name {
			return fmt.Errorf("%s: CNAME points to itself", r.Name)
		}
	default:
		return fmt.Errorf("%s: type must be A, AAAA or CNAME", r.Name)
	}
	return nil
}

// CompileRewrites normalizes and checks the records (in place) and builds
// the lookup table. A name with a CNAME may not have other records, as in
// normal DNS.
func CompileRewrites(rs []Rewrite) (*Rewrites, error) {
	if len(rs) > MaxRewrites {
		return nil, fmt.Errorf("at most %d local names", MaxRewrites)
	}
	t := &Rewrites{m: map[string]*rewriteEntry{}}
	seen := map[Rewrite]bool{}
	for i := range rs {
		if err := NormalizeRewrite(&rs[i]); err != nil {
			return nil, err
		}
		r := rs[i]
		if seen[r] {
			continue // exact duplicate
		}
		seen[r] = true
		e := t.m[r.Name]
		if e == nil {
			e = &rewriteEntry{}
			t.m[r.Name] = e
		}
		switch r.Type {
		case "A":
			ip := netip.MustParseAddr(r.Value).As4()
			e.a = append(e.a, ip[:])
		case "AAAA":
			ip := netip.MustParseAddr(r.Value).As16()
			e.aaaa = append(e.aaaa, ip[:])
		case "CNAME":
			if e.cname != "" {
				return nil, fmt.Errorf("%s: only one CNAME per name", r.Name)
			}
			e.cname = r.Value
		}
		if e.cname != "" && (len(e.a) > 0 || len(e.aaaa) > 0) {
			return nil, errors.New(r.Name + ": a name with CNAME cannot also have A/AAAA records")
		}
		t.n++
	}
	return t, nil
}

// lookup finds the record set for name: an exact name first, then the
// closest wildcard (*.b.c before *.c).
func (t *Rewrites) lookup(name string) (*rewriteEntry, string) {
	if t == nil || len(t.m) == 0 || name == "" {
		return nil, ""
	}
	if e, ok := t.m[name]; ok {
		return e, name
	}
	for n := name; ; {
		dot := strings.IndexByte(n, '.')
		if dot < 0 {
			return nil, ""
		}
		n = n[dot+1:]
		if e, ok := t.m["*."+n]; ok {
			return e, "*." + n
		}
	}
}

// SetRewrites installs a compiled table (nil removes all local names).
func (r *Resolver) SetRewrites(t *Rewrites) { r.rewrites.Store(t) }

// answerRewrite builds the local answer for q, or returns nil when q.Name
// has no local record.
func (r *Resolver) answerRewrite(ctx context.Context, msg []byte, q dnsmsg.Query) ([]byte, string) {
	t := r.rewrites.Load()
	e, rule := t.lookup(q.Name)
	if e == nil {
		return nil, ""
	}
	if e.cname == "" {
		ips := e.a
		if q.Type == dnsmsg.TypeAAAA {
			ips = e.aaaa
		}
		// Other types (MX, TXT, HTTPS...) get an empty answer: the name exists.
		return dnsmsg.BuildAddresses(msg, q, ips, RewriteTTL), rule
	}
	if q.Type != dnsmsg.TypeA && q.Type != dnsmsg.TypeAAAA {
		return dnsmsg.BuildCNAME(msg, q, e.cname, RewriteTTL, nil), rule
	}
	// Follow the target through local names (a short chain), then upstream.
	target := e.cname
	for hop := 0; hop < 8; hop++ {
		te, _ := t.lookup(target)
		if te == nil {
			break
		}
		if te.cname == "" {
			ips := te.a
			if q.Type == dnsmsg.TypeAAAA {
				ips = te.aaaa
			}
			return dnsmsg.BuildCNAME(msg, q, e.cname, RewriteTTL, ips), rule
		}
		target = te.cname
	}
	ips, ttl, _ := r.addressesOf(ctx, target, q) // on error: CNAME only
	if ttl > RewriteTTL {
		ttl = RewriteTTL
	}
	return dnsmsg.BuildCNAME(msg, q, e.cname, ttl, ips), rule
}

// addressesOf resolves target (A or AAAA as in q) through the cache and the
// upstreams.
func (r *Resolver) addressesOf(ctx context.Context, target string, q dnsmsg.Query) ([][]byte, uint32, error) {
	tq := dnsmsg.Query{Name: target, Type: q.Type, Class: q.Class, UDPSize: 512}
	key := cache.Key(tq)
	var resp []byte
	if c := r.Cache.Get(key, 0); c != nil {
		resp = c
	} else {
		res, err := r.fetch(ctx, tq, key)
		if err != nil {
			return nil, RewriteTTL, err
		}
		resp = res.resp
	}
	info, err := dnsmsg.Inspect(resp)
	if err != nil {
		return nil, RewriteTTL, err
	}
	want := 4
	if q.Type == dnsmsg.TypeAAAA {
		want = 16
	}
	var ips [][]byte
	for _, a := range info.AnswerIPs {
		if len(a) == want {
			ips = append(ips, a)
		}
	}
	ttl := uint32(RewriteTTL)
	if info.HasTTL && info.MinTTL < ttl {
		ttl = info.MinTTL
	}
	return ips, ttl, nil
}

// ---- forwarding zones (conditional forwarding) ----------------------------------------

// SetConditional replaces the forwarding zones (zone -> servers) at runtime.
func (r *Resolver) SetConditional(m map[string]*upstream.Group) { r.cond.Store(&m) }
