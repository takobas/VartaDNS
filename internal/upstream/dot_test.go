package upstream

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/takobas/vartadns/internal/dnsmsg"
)

// startDoT runs a tiny DoT server on 127.0.0.1 that echoes each query back
// as a response. With closeAfter > 0 it closes a connection after that many
// answers. It returns the address, the CA pool and a connection counter.
func startDoT(t *testing.T, closeAfter int) (string, *x509.CertPool, *atomic.Int32) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dot.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"dot.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	conns := &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				for n := 0; closeAfter == 0 || n < closeAfter; n++ {
					var l [2]byte
					if _, err := io.ReadFull(c, l[:]); err != nil {
						return
					}
					msg := make([]byte, binary.BigEndian.Uint16(l[:]))
					if _, err := io.ReadFull(c, msg); err != nil {
						return
					}
					msg[2] |= 0x80 // QR: make it a response
					out := append(l[:0:0], l[:]...)
					if _, err := c.Write(append(out, msg...)); err != nil {
						return
					}
				}
			}(c)
		}
	}()
	return ln.Addr().String(), pool, conns
}

func TestDoTParse(t *testing.T) {
	cases := map[string]string{
		"tls://dns.quad9.net":               "tls://dns.quad9.net:853",
		"tls://9.9.9.9#dns.quad9.net":       "tls://9.9.9.9:853#dns.quad9.net",
		"tls://1.1.1.1:8853":                "tls://1.1.1.1:8853",
		"tls://[2620:fe::fe]#dns.quad9.net": "tls://[2620:fe::fe]:853#dns.quad9.net",
	}
	for in, want := range cases {
		u, err := New(in, nil)
		if err != nil {
			t.Fatalf("%s: %v", in, err)
		}
		if u.String() != want {
			t.Fatalf("%s -> %s, want %s", in, u.String(), want)
		}
	}
	if _, err := New("tls://", nil); err == nil {
		t.Fatal("empty tls:// accepted")
	}
	if err := Validate([]string{"tls://dns.quad9.net"}); err != nil {
		t.Fatal(err)
	}
}

func TestDoTExchangeReusesConnection(t *testing.T) {
	addr, pool, conns := startDoT(t, 0)
	u, err := newDoT("tls://"+addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	u.roots = pool
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		q := dnsmsg.BuildQuery(uint16(100+i), "example.com", dnsmsg.TypeA)
		resp, err := u.Exchange(ctx, q)
		cancel()
		if err != nil {
			t.Fatalf("exchange %d: %v", i, err)
		}
		if dnsmsg.ID(resp) != uint16(100+i) || !dnsmsg.IsResponse(resp) {
			t.Fatalf("bad response %d", i)
		}
	}
	if n := conns.Load(); n != 1 {
		t.Fatalf("connections = %d, want 1 (reuse)", n)
	}
	g := &Group{timeout: time.Second}
	list := []*member{{u: u, encrypted: isEncrypted(u)}}
	g.ms.Store(&list)
	if !g.Statuses()[0].Encrypted {
		t.Fatal("DoT not marked encrypted")
	}
}

func TestDoTRetriesClosedConnection(t *testing.T) {
	addr, pool, conns := startDoT(t, 1) // server closes after every answer
	u, _ := newDoT("tls://"+addr, nil)
	u.roots = pool
	for i := 0; i < 3; i++ {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, err := u.Exchange(ctx, dnsmsg.BuildQuery(uint16(i+1), "example.com", dnsmsg.TypeA))
		cancel()
		if err != nil {
			t.Fatalf("exchange %d after server closed: %v", i, err)
		}
	}
	if n := conns.Load(); n != 3 {
		t.Fatalf("connections = %d, want 3", n)
	}
}

func TestDoTWrongName(t *testing.T) {
	addr, pool, _ := startDoT(t, 0)
	u, _ := newDoT("tls://"+addr+"#other.test", nil)
	u.roots = pool
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := u.Exchange(ctx, dnsmsg.BuildQuery(1, "example.com", dnsmsg.TypeA)); err == nil {
		t.Fatal("certificate for a different name accepted")
	}
}
