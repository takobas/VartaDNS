package app

import (
	"context"
	"encoding/json"
	"net"
	"net/netip"
	"testing"

	"github.com/takobas/vartadns/internal/dnsmsg"
)

// fakeZoneServer answers SOA queries for "corp.local" with NOERROR and
// everything else with REFUSED, like an authoritative-only server.
func fakeZoneServer(t *testing.T) string {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pc.Close() })
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q, err := dnsmsg.ParseQuery(buf[:n])
			if err != nil {
				continue
			}
			r := append([]byte(nil), buf[:q.QEnd]...)
			r[2] |= 0x80
			r[3] = 0x80
			if q.Name != "corp.local" {
				r[3] |= dnsmsg.RcodeRefused
			}
			r[10], r[11] = 0, 0 // no additional records
			_, _ = pc.WriteTo(r, addr)
		}
	}()
	return pc.LocalAddr().String()
}

func TestRewritesAPI(t *testing.T) {
	a, h, tok := newTestApp(t)
	body := `{"rewrites":[{"name":"NAS.home","type":"a","value":"192.168.11.5"},{"name":"*.lab.local","type":"A","value":"10.0.0.20"}]}`
	if w := call(t, h, tok, "PUT", "/api/rewrites", []byte(body)); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if got := a.state.get().Rewrites; len(got) != 2 || got[0].Name != "nas.home" || got[0].Type != "A" {
		t.Fatalf("saved = %+v", got)
	}
	resp := a.Resolver.Resolve(context.Background(), dnsmsg.BuildQuery(1, "nas.home", dnsmsg.TypeA),
		netip.MustParseAddr("192.168.11.10"), "udp")
	if info, _ := dnsmsg.Inspect(resp); len(info.AnswerIPs) != 1 || info.AnswerIPs[0][3] != 5 {
		t.Fatalf("nas.home not answered locally: %+v", info)
	}
	bad := `{"rewrites":[{"name":"x.home","type":"A","value":"fd00::1"}]}`
	if w := call(t, h, tok, "PUT", "/api/rewrites", []byte(bad)); w.Code != 400 {
		t.Fatalf("bad record accepted: %d", w.Code)
	}
	if len(a.state.get().Rewrites) != 2 {
		t.Fatal("rejected save changed the state")
	}
	viewer := a.sessions.create("viewer", RoleViewer, "127.0.0.1")
	if w := call(t, h, viewer, "PUT", "/api/rewrites", []byte(body)); w.Code != 403 {
		t.Fatalf("viewer could save: %d", w.Code)
	}
	if w := call(t, h, viewer, "GET", "/api/rewrites", nil); w.Code != 200 {
		t.Fatalf("viewer could not read: %d", w.Code)
	}
}

func TestZonesAPI(t *testing.T) {
	a, h, tok := newTestApp(t)
	srv := fakeZoneServer(t)
	body := `{"zones":[{"zone":"Corp.Local.","servers":["` + srv + `"]}]}`
	if w := call(t, h, tok, "PUT", "/api/zones", []byte(body)); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if z := a.state.get().ForwardZones; len(z) != 1 || z[0].Zone != "corp.local" {
		t.Fatalf("saved = %+v", z)
	}
	// Queries for the zone go to its server (the main upstream is dead).
	resp := a.Resolver.Resolve(context.Background(), dnsmsg.BuildQuery(2, "corp.local", dnsmsg.TypeSOA),
		netip.MustParseAddr("192.168.11.10"), "udp")
	if dnsmsg.Rcode(resp) != dnsmsg.RcodeSuccess {
		t.Fatalf("zone query rcode %d", dnsmsg.Rcode(resp))
	}

	w := call(t, h, tok, "POST", "/api/zones/test", []byte(`{"zone":"corp.local","servers":["`+srv+`"]}`))
	var res struct{ Results []ZoneResult }
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if w.Code != 200 || len(res.Results) != 1 || !res.Results[0].OK {
		t.Fatalf("test: %d %s", w.Code, w.Body)
	}
	w = call(t, h, tok, "POST", "/api/zones/test", []byte(`{"zone":"other.local","servers":["`+srv+`"]}`))
	res.Results = nil
	_ = json.Unmarshal(w.Body.Bytes(), &res)
	if len(res.Results) != 1 || res.Results[0].OK || res.Results[0].Rcode != "REFUSED" {
		t.Fatalf("refused zone reported OK: %s", w.Body)
	}

	for _, bad := range []string{
		`{"zones":[{"zone":"bad zone","servers":["10.0.0.1"]}]}`,
		`{"zones":[{"zone":"a.local","servers":[]}]}`,
		`{"zones":[{"zone":"a.local","servers":["10.0.0.1","10.0.0.2","10.0.0.3"]}]}`,
		`{"zones":[{"zone":"a.local","servers":["10.0.0.1"]},{"zone":"A.local","servers":["10.0.0.2"]}]}`,
		`{"zones":[{"zone":"a.local","servers":["ftp://x"]}]}`,
	} {
		if w := call(t, h, tok, "PUT", "/api/zones", []byte(bad)); w.Code != 400 {
			t.Fatalf("accepted %s: %d", bad, w.Code)
		}
	}
}

func TestConfigZonesStayAndConflict(t *testing.T) {
	dir := t.TempDir()
	cfg := DefaultConfig()
	cfg.DataDir = dir
	cfg.Upstreams = []string{"127.0.0.1:9"}
	cfg.Bootstrap = []string{"127.0.0.1"}
	cfg.Conditional = map[string]string{"lan": "192.168.88.1"}
	a, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := a.routes()
	tok := a.sessions.create("admin", RoleAdmin, "127.0.0.1")
	w := call(t, h, tok, "GET", "/api/zones", nil)
	var v struct {
		ConfigZones []ForwardZone `json:"config_zones"`
	}
	_ = json.Unmarshal(w.Body.Bytes(), &v)
	if len(v.ConfigZones) != 1 || v.ConfigZones[0].Zone != "lan" || v.ConfigZones[0].Servers[0] != "192.168.88.1" {
		t.Fatalf("config zones: %s", w.Body)
	}
	if w := call(t, h, tok, "PUT", "/api/zones", []byte(`{"zones":[{"zone":"lan","servers":["10.0.0.1"]}]}`)); w.Code != 400 {
		t.Fatalf("zone from config.json overridden: %d", w.Code)
	}
	// Saving panel zones keeps the config zone working.
	if w := call(t, h, tok, "PUT", "/api/zones", []byte(`{"zones":[{"zone":"corp.local","servers":["10.0.0.1"]}]}`)); w.Code != 200 {
		t.Fatalf("save: %d %s", w.Code, w.Body)
	}
	if a.Resolver == nil {
		t.Fatal("no resolver")
	}
}
