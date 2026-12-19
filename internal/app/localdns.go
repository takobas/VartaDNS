package app

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/takobas/vartadns/internal/dnsmsg"
	"github.com/takobas/vartadns/internal/server"
	"github.com/takobas/vartadns/internal/upstream"
)

// ---- local names (rewrites) and forwarding zones ------------------------------------------

// ForwardZone sends every query for Zone and its subdomains to Servers
// (e.g. corp.local -> the Active Directory DNS servers).
type ForwardZone struct {
	Zone    string   `json:"zone"`
	Servers []string `json:"servers"`
}

const (
	maxZones          = 64
	maxServersPerZone = 2
)

// configZones returns the zones from config.json, sorted by name.
func (a *App) configZones() []ForwardZone {
	out := make([]ForwardZone, 0, len(a.cfg.Conditional))
	for zone, srv := range a.cfg.Conditional {
		out = append(out, ForwardZone{Zone: server.NormalizeName(zone), Servers: cleanList(strings.Split(srv, ","))})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Zone < out[j].Zone })
	return out
}

// normalizeZones cleans and checks the zones saved from the panel. Zones
// already set in config.json cannot be added again.
func normalizeZones(zs []ForwardZone, fromConfig []ForwardZone) error {
	if len(zs) > maxZones {
		return fmt.Errorf("at most %d forwarding zones", maxZones)
	}
	seen := map[string]bool{}
	for _, c := range fromConfig {
		seen[c.Zone] = true
	}
	for i := range zs {
		z := &zs[i]
		z.Zone = server.NormalizeName(z.Zone)
		if !server.ValidDomain(z.Zone) {
			return fmt.Errorf("zone %q: not a valid domain name", z.Zone)
		}
		if seen[z.Zone] {
			return fmt.Errorf("zone %s: already set (in the panel or in config.json)", z.Zone)
		}
		seen[z.Zone] = true
		z.Servers = cleanList(z.Servers)
		if len(z.Servers) == 0 || len(z.Servers) > maxServersPerZone {
			return fmt.Errorf("zone %s: give 1 or %d servers", z.Zone, maxServersPerZone)
		}
		if err := upstream.Validate(z.Servers); err != nil {
			return fmt.Errorf("zone %s: %w", z.Zone, err)
		}
	}
	return nil
}

// buildZones creates upstream groups for every zone (config first, then panel).
func (a *App) buildZones(zs []ForwardZone) (map[string]*upstream.Group, error) {
	out := map[string]*upstream.Group{}
	for _, z := range append(a.configZones(), zs...) {
		if z.Zone == "" {
			return nil, errors.New("conditional forwarding: empty zone")
		}
		g, err := upstream.NewGroup(z.Servers, a.timeout, a.Boot.Resolver())
		if err != nil {
			return nil, fmt.Errorf("conditional %s: %w", z.Zone, err)
		}
		out[z.Zone] = g // e.g. "corp.local" or "11.168.192.in-addr.arpa"
	}
	return out, nil
}

// applyLocalDNS installs the saved local names and forwarding zones.
func (a *App) applyLocalDNS(s State) error {
	rw := append([]server.Rewrite(nil), s.Rewrites...)
	tbl, err := server.CompileRewrites(rw)
	if err != nil {
		return fmt.Errorf("local names: %w", err)
	}
	zones, err := a.buildZones(s.ForwardZones)
	if err != nil {
		return err
	}
	a.Resolver.SetRewrites(tbl)
	a.Resolver.SetConditional(zones)
	return nil
}

func nzRewrites(rs []server.Rewrite) []server.Rewrite {
	if rs == nil {
		return []server.Rewrite{}
	}
	return rs
}

func nzZones(zs []ForwardZone) []ForwardZone {
	if zs == nil {
		return []ForwardZone{}
	}
	return zs
}

func (a *App) hRewritesGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"rewrites": nzRewrites(a.state.get().Rewrites),
		"max": server.MaxRewrites, "ttl": server.RewriteTTL})
}

func (a *App) hRewritesSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Rewrites []server.Rewrite `json:"rewrites"`
	}
	if err := readJSON(r, &req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	tbl, err := server.CompileRewrites(req.Rewrites) // also normalizes req.Rewrites
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.state.update(func(s *State) { s.Rewrites = req.Rewrites }); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Resolver.SetRewrites(tbl)
	a.hRewritesGet(w, r)
}

func (a *App) hZonesGet(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, map[string]any{"zones": nzZones(a.state.get().ForwardZones),
		"config_zones": a.configZones(), "max_servers": maxServersPerZone, "max": maxZones})
}

func (a *App) hZonesSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Zones []ForwardZone `json:"zones"`
	}
	if err := readJSON(r, &req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	if err := normalizeZones(req.Zones, a.configZones()); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	zones, err := a.buildZones(req.Zones)
	if err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := a.state.update(func(s *State) { s.ForwardZones = req.Zones }); err != nil {
		jsonErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	a.Resolver.SetConditional(zones)
	a.Cache.Flush() // answers cached from the old servers
	a.hZonesGet(w, r)
}

// ZoneResult is the outcome of asking one server for a zone's SOA record.
type ZoneResult struct {
	Server string  `json:"server"`
	OK     bool    `json:"ok"`
	Ms     float64 `json:"ms"`
	Rcode  string  `json:"rcode,omitempty"`
	Error  string  `json:"error,omitempty"`
}

var rcodeNames = map[int]string{dnsmsg.RcodeSuccess: "NOERROR", dnsmsg.RcodeFormErr: "FORMERR",
	dnsmsg.RcodeServFail: "SERVFAIL", dnsmsg.RcodeNXDomain: "NXDOMAIN", dnsmsg.RcodeNotImp: "NOTIMP",
	dnsmsg.RcodeRefused: "REFUSED"}

// testZone asks every server for the SOA of zone: a server that really
// serves the zone answers NOERROR with the record.
func (a *App) testZone(ctx context.Context, zone string, servers []string) []ZoneResult {
	var out []ZoneResult
	for i, s := range servers {
		res := ZoneResult{Server: s}
		u, err := upstream.New(s, a.Boot.Resolver())
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, a.timeout+time.Second)
		start := time.Now()
		resp, err := u.Exchange(cctx, dnsmsg.BuildQuery(uint16(i+1), zone, dnsmsg.TypeSOA))
		cancel()
		res.Ms = float64(time.Since(start).Microseconds()) / 1000
		if err != nil {
			res.Error = err.Error()
			out = append(out, res)
			continue
		}
		rc := dnsmsg.Rcode(resp)
		res.Rcode = rcodeNames[rc]
		if res.Rcode == "" {
			res.Rcode = fmt.Sprintf("RCODE %d", rc)
		}
		res.OK = rc == dnsmsg.RcodeSuccess
		out = append(out, res)
	}
	return out
}

func (a *App) hZonesTest(w http.ResponseWriter, r *http.Request) {
	var req ForwardZone
	if err := readJSON(r, &req); err != nil {
		jsonErr(w, http.StatusBadRequest, "bad request")
		return
	}
	zs := []ForwardZone{req}
	if err := normalizeZones(zs, nil); err != nil {
		jsonErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, map[string]any{"zone": zs[0].Zone, "results": a.testZone(r.Context(), zs[0].Zone, zs[0].Servers)})
}
