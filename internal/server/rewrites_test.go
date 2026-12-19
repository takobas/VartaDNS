package server

import (
	"context"
	"testing"
	"time"

	"github.com/takobas/vartadns/internal/dnsmsg"
	"github.com/takobas/vartadns/internal/stats"
	"github.com/takobas/vartadns/internal/upstream"
)

func mustRewrites(t *testing.T, rs ...Rewrite) *Rewrites {
	t.Helper()
	tbl, err := CompileRewrites(rs)
	if err != nil {
		t.Fatal(err)
	}
	return tbl
}

func TestRewriteValidation(t *testing.T) {
	bad := [][]Rewrite{
		{{Name: "nas.home", Type: "A", Value: "fd00::1"}},
		{{Name: "nas.home", Type: "AAAA", Value: "192.168.1.1"}},
		{{Name: "nas home", Type: "A", Value: "192.168.1.1"}},
		{{Name: "a.*.home", Type: "A", Value: "192.168.1.1"}},
		{{Name: "x.home", Type: "CNAME", Value: "x.home."}},
		{{Name: "x.home", Type: "MX", Value: "y.home"}},
		{{Name: "x.home", Type: "CNAME", Value: "y.home"}, {Name: "x.home", Type: "A", Value: "10.0.0.1"}},
		{{Name: "x.home", Type: "CNAME", Value: "y.home"}, {Name: "x.home", Type: "CNAME", Value: "z.home"}},
	}
	for i, rs := range bad {
		if _, err := CompileRewrites(rs); err == nil {
			t.Fatalf("case %d accepted: %+v", i, rs)
		}
	}
	rs := []Rewrite{{Name: " NAS.Home. ", Type: "a", Value: " 192.168.11.5 "}}
	tbl := mustRewrites(t, rs...)
	if rs[0].Name != "nas.home" || rs[0].Type != "A" || rs[0].Value != "192.168.11.5" || tbl.Len() != 1 {
		t.Fatalf("not normalized: %+v", rs[0])
	}
}

func TestRewritesAnswered(t *testing.T) {
	r, count := newTestResolver(t, Options{})
	r.SetRewrites(mustRewrites(t,
		Rewrite{Name: "nas.home", Type: "A", Value: "192.168.11.5"},
		Rewrite{Name: "nas.home", Type: "A", Value: "192.168.11.6"},
		Rewrite{Name: "nas.home", Type: "AAAA", Value: "fd00::5"},
		Rewrite{Name: "*.lab.local", Type: "A", Value: "10.0.0.20"},
		Rewrite{Name: "files.home", Type: "CNAME", Value: "nas.home"},
		Rewrite{Name: "web.home", Type: "CNAME", Value: "www.good.org"},
		Rewrite{Name: "ads.example.com", Type: "A", Value: "10.9.9.9"}, // local wins over blocklist
	))
	ctx := context.Background()
	ask := func(name string, typ uint16) ([]byte, dnsmsg.RRInfo) {
		resp := r.Resolve(ctx, dnsmsg.BuildQuery(7, name, typ), client, "udp")
		info, err := dnsmsg.Inspect(resp)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return resp, info
	}

	if _, info := ask("NAS.home", dnsmsg.TypeA); len(info.AnswerIPs) != 2 || info.AnswerIPs[0][3] != 5 {
		t.Fatalf("A nas.home = %v", info.AnswerIPs)
	}
	if _, info := ask("nas.home", dnsmsg.TypeAAAA); len(info.AnswerIPs) != 1 || len(info.AnswerIPs[0]) != 16 {
		t.Fatalf("AAAA nas.home = %v", info.AnswerIPs)
	}
	if resp, info := ask("nas.home", dnsmsg.TypeMX); dnsmsg.Rcode(resp) != 0 || len(info.AnswerIPs) != 0 {
		t.Fatal("MX nas.home should be empty NOERROR")
	}
	if _, info := ask("pve.lab.local", dnsmsg.TypeA); len(info.AnswerIPs) != 1 || info.AnswerIPs[0][3] != 20 {
		t.Fatal("wildcard not answered")
	}
	if _, info := ask("files.home", dnsmsg.TypeA); len(info.CNAMEs) != 1 || info.CNAMEs[0] != "nas.home" || len(info.AnswerIPs) != 2 {
		t.Fatalf("local CNAME chain: %+v", info)
	}
	if _, info := ask("ads.example.com", dnsmsg.TypeA); len(info.AnswerIPs) != 1 || info.AnswerIPs[0][0] != 10 {
		t.Fatal("local name was blocked")
	}
	if e := r.Stats.Log(stats.Filter{Limit: 1}); len(e) != 1 || e[0].Status != stats.StatusLocal || e[0].Source != "rewrite" {
		t.Fatalf("log entry: %+v", e)
	}
	if count.Load() != 0 {
		t.Fatalf("local names reached the upstream %d times", count.Load())
	}
	// CNAME to an outside name: target resolved upstream.
	if _, info := ask("web.home", dnsmsg.TypeA); len(info.CNAMEs) != 1 || len(info.AnswerIPs) != 1 || info.AnswerIPs[0][0] != 1 {
		t.Fatalf("CNAME to upstream name: %+v", info)
	}
	// lab.local itself is not covered by *.lab.local: forwarded.
	before := count.Load()
	if _, info := ask("lab.local", dnsmsg.TypeA); len(info.AnswerIPs) != 1 || info.AnswerIPs[0][0] != 1 || count.Load() == before {
		t.Fatal("wildcard matched its own base name")
	}
	r.SetRewrites(nil)
	if _, info := ask("nas.home", dnsmsg.TypeA); len(info.AnswerIPs) != 1 || info.AnswerIPs[0][0] != 1 {
		t.Fatal("removed local name still answered")
	}
}

func TestSetConditionalAtRuntime(t *testing.T) {
	r, mainCount := newTestResolver(t, Options{})
	zoneAddr, zoneCount := fakeUpstream(t)
	g, err := upstream.NewGroup([]string{zoneAddr}, time.Second, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	r.SetConditional(map[string]*upstream.Group{"corp.local": g})
	r.Resolve(ctx, dnsmsg.BuildQuery(1, "dc1.corp.local", dnsmsg.TypeA), client, "udp")
	if zoneCount.Load() != 1 || mainCount.Load() != 0 {
		t.Fatalf("zone=%d main=%d", zoneCount.Load(), mainCount.Load())
	}
	r.SetConditional(nil)
	r.Resolve(ctx, dnsmsg.BuildQuery(2, "dc2.corp.local", dnsmsg.TypeA), client, "udp")
	if mainCount.Load() != 1 {
		t.Fatal("zone removal not applied")
	}
}
