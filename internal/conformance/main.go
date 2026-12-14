// Command conformance serves accesshttp over accesstest.MemStore for the
// browser client's conformance suites. It prints "CA <path>" for the
// certificate its TLS listeners present, then one "LISTEN <world> <url>"
// line per world, and serves until SIGINT or SIGTERM:
//
//   - single_owner and multi_user: over TLS, under each policy;
//   - plain: plain HTTP under the default client resolver, so every route
//     but the state refuses;
//   - loopback: plain HTTP under the resolver configuration.md documents
//     for a loopback origin.
//
// Each world also answers /__control/ requests that arrange its state.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "conformance:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	dir, err := os.MkdirTemp("", "access-conformance-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cert, caPath, err := certificate(dir)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stdout, "CA %s\n", caPath)
	specs := []spec{
		{name: "single_owner", policy: singleOwner, tls: true},
		{name: "multi_user", policy: multiUser, tls: true},
		{name: "plain", policy: multiUser},
		{name: "loopback", policy: multiUser, loopback: true},
	}
	errc := make(chan error, len(specs))
	var servers []*http.Server
	for _, sp := range specs {
		ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
		if err != nil {
			return err
		}
		scheme, host := "http", ln.Addr().String()
		if sp.tls {
			scheme = "https"
			host = rpID + ":" + portOf(ln.Addr())
			ln = tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
		}
		sp.origin = scheme + "://" + host
		sp.rpOrigin = scheme + "://" + rpID + ":" + portOf(ln.Addr())
		h, err := newHost(ctx, sp)
		if err != nil {
			return err
		}
		srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second, ErrorLog: slog.NewLogLogger(slog.DiscardHandler, slog.LevelError)}
		servers = append(servers, srv)
		go func() { errc <- srv.Serve(ln) }()
		fmt.Fprintf(os.Stdout, "LISTEN %s %s\n", sp.name, sp.origin)
	}
	select {
	case <-ctx.Done():
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	}
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(shut)
	}
	return nil
}

func portOf(a net.Addr) string {
	_, port, _ := net.SplitHostPort(a.String())
	return port
}

// certificate is a self-signed certificate for localhost and 127.0.0.1,
// written as PEM to dir for the suites' NODE_EXTRA_CA_CERTS.
func certificate(dir string) (tls.Certificate, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, "", err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "access conformance"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:        true, BasicConstraintsValid: true,
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	path := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		return tls.Certificate{}, "", err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, path, nil
}
