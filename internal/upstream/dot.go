package upstream

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"sync"
	"time"

	"github.com/takobas/vartadns/internal/dnsmsg"
)

// ---- DNS over TLS (RFC 7858) --------------------------------------------------------
//
// Spec: tls://host[:port][#server-name]
//
//	tls://dns.quad9.net             -> dns.quad9.net:853, certificate for dns.quad9.net
//	tls://9.9.9.9#dns.quad9.net     -> 9.9.9.9:853, certificate for dns.quad9.net
//	tls://1.1.1.1                   -> 1.1.1.1:853, certificate must list the IP
//
// Connections are kept open and reused (one query at a time per connection),
// so most queries skip the TLS handshake.

const (
	dotMaxIdle     = 4                // idle connections kept per server
	dotIdleTimeout = 20 * time.Second // servers close idle connections quickly
)

type dot struct {
	spec     string // canonical spec, also the display name
	addr     string // host:port to dial
	sni      string // TLS server name to verify
	resolver *net.Resolver
	roots    *x509.CertPool // nil = system roots (tests set their own CA)

	mu   sync.Mutex
	idle []dotConn
}

type dotConn struct {
	c    *tls.Conn
	used time.Time
}

func newDoT(spec string, resolver *net.Resolver) (*dot, error) {
	rest := strings.TrimPrefix(spec, "tls://")
	hostPort, sni, hasSNI := strings.Cut(rest, "#")
	if hostPort == "" || strings.ContainsAny(hostPort, "/?") {
		return nil, errors.New("dot: use tls://host[:port][#server-name]")
	}
	addr := hostPort
	if _, _, err := net.SplitHostPort(hostPort); err != nil {
		addr = net.JoinHostPort(strings.Trim(hostPort, "[]"), "853")
	}
	host, _, _ := net.SplitHostPort(addr)
	if !hasSNI || sni == "" {
		sni = host // a hostname, or an IP that must be in the certificate
	}
	canon := "tls://" + addr
	if hasSNI && sni != host {
		canon += "#" + sni
	}
	return &dot{spec: canon, addr: addr, sni: sni, resolver: resolver}, nil
}

func (d *dot) String() string { return d.spec }

// get returns an idle connection that is still fresh, or nil.
func (d *dot) get() *tls.Conn {
	d.mu.Lock()
	defer d.mu.Unlock()
	for len(d.idle) > 0 {
		last := d.idle[len(d.idle)-1]
		d.idle = d.idle[:len(d.idle)-1]
		if time.Since(last.used) < dotIdleTimeout {
			return last.c
		}
		_ = last.c.Close()
	}
	return nil
}

// put returns a healthy connection to the pool.
func (d *dot) put(c *tls.Conn) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if len(d.idle) >= dotMaxIdle {
		_ = c.Close()
		return
	}
	d.idle = append(d.idle, dotConn{c: c, used: time.Now()})
}

// CloseIdleConnections drops every pooled connection.
func (d *dot) CloseIdleConnections() {
	d.mu.Lock()
	defer d.mu.Unlock()
	for _, ic := range d.idle {
		_ = ic.c.Close()
	}
	d.idle = nil
}

func (d *dot) dial(ctx context.Context) (*tls.Conn, error) {
	dialer := &net.Dialer{Timeout: 5 * time.Second, Resolver: d.resolver}
	td := &tls.Dialer{NetDialer: dialer, Config: &tls.Config{ServerName: d.sni, RootCAs: d.roots, MinVersion: tls.VersionTLS12}}
	c, err := td.DialContext(ctx, "tcp", d.addr)
	if err != nil {
		return nil, err
	}
	return c.(*tls.Conn), nil
}

func (d *dot) Exchange(ctx context.Context, query []byte) ([]byte, error) {
	origID := dnsmsg.ID(query)
	q := append([]byte(nil), query...)
	dnsmsg.SetID(q, randomID())

	// A pooled connection may have been closed by the server in the
	// meantime: on failure retry once on a new connection.
	if c := d.get(); c != nil {
		if resp, err := d.exchangeOn(ctx, c, q); err == nil {
			dnsmsg.SetID(resp, origID)
			return resp, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	c, err := d.dial(ctx)
	if err != nil {
		return nil, err
	}
	resp, err := d.exchangeOn(ctx, c, q)
	if err != nil {
		return nil, err
	}
	dnsmsg.SetID(resp, origID)
	return resp, nil
}

// exchangeOn sends one query; the connection goes back to the pool on
// success and is closed on any error.
func (d *dot) exchangeOn(ctx context.Context, c *tls.Conn, q []byte) ([]byte, error) {
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	}
	resp, err := ExchangeStream(c, q)
	if err != nil {
		_ = c.Close()
		return nil, err
	}
	if !dnsmsg.IsResponse(resp) {
		_ = c.Close()
		return nil, errors.New("dot: invalid response")
	}
	_ = c.SetDeadline(time.Time{})
	d.put(c)
	return resp, nil
}
