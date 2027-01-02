package mailsend_test

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeServer is a mail server that answers as a test tells it, one connection after
// the other. What it says is RFC 5321's; what a real one adds stands at the test.
type fakeServer struct {
	addr     *net.TCPAddr
	tls      *tls.Config
	ways     string            // what AUTH offers, "" for nothing
	replies  map[string]string // the answer to a verb in place of the usual one
	username string
	password string
	mu       sync.Mutex
	heard    []string // the verbs, each with its rest
	mails    []string
	implicit bool // TLS from the first byte
	starts   bool // STARTTLS is offered
	silent   bool // no greeting
	hangsUp  bool // the connection is closed at once
	overTLS  bool // the last mail came over TLS
}

func (f *fakeServer) start(t *testing.T) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f.addr = l.Addr().(*net.TCPAddr)
	var wg sync.WaitGroup
	wg.Go(func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			wg.Go(func() { defer conn.Close(); f.serve(conn) })
		}
	})
	t.Cleanup(func() { l.Close(); wg.Wait() })
}

func (f *fakeServer) serve(conn net.Conn) {
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))
	if f.hangsUp {
		return
	}
	secure := f.implicit
	if f.implicit {
		conn = tls.Server(conn, f.tls)
	}
	r := bufio.NewReader(conn)
	say := func(line string) { fmt.Fprintf(conn, "%s\r\n", line) }
	if f.silent {
		_, _ = r.ReadString('\n')
		return
	}
	say(f.answer("greeting", "220 mail.example.org ESMTP"))
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		line = strings.TrimRight(line, "\r\n")
		f.mu.Lock()
		f.heard = append(f.heard, line)
		f.mu.Unlock()
		verb, _, _ := strings.Cut(line, " ")
		verb, _, _ = strings.Cut(strings.ToUpper(verb), ":")
		switch verb {
		case "EHLO":
			say("250-mail.example.org")
			if f.starts && !secure {
				say("250-STARTTLS")
			}
			if f.ways != "" {
				say("250-AUTH " + f.ways)
			}
			say("250-SMTPUTF8")
			say("250 8BITMIME")
		case "STARTTLS":
			answer := f.answer(verb, "220 go ahead")
			say(answer)
			if !strings.HasPrefix(answer, "220") {
				continue
			}
			conn = tls.Server(conn, f.tls)
			r, secure = bufio.NewReader(conn), true
		case "AUTH":
			say(f.auth(line, r, say))
		case "DATA":
			answer := f.answer(verb, "354 go ahead")
			say(answer)
			if !strings.HasPrefix(answer, "354") {
				continue
			}
			var mail strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				mail.WriteString(l)
			}
			f.mu.Lock()
			f.mails, f.overTLS = append(f.mails, mail.String()), secure
			f.mu.Unlock()
			say(f.answer("mail", "250 2.0.0 queued"))
		case "QUIT":
			if a := f.answer(verb, "221 bye"); a != "" {
				say(a)
				return
			}
		default:
			say(f.answer(verb, "250 ok"))
		}
	}
}

func (f *fakeServer) answer(verb, usual string) string {
	if a, ok := f.replies[verb]; ok {
		return a
	}
	return usual
}

// auth plays the three ways to sign in: RFC 4616, LOGIN's two questions, RFC 2195.
func (f *fakeServer) auth(line string, r *bufio.Reader, say func(string)) string {
	if a, ok := f.replies["AUTH"]; ok {
		return a
	}
	const right, wrong = "235 2.7.0 welcome", "535 5.7.8 username and password not accepted"
	ask := func(question string) string {
		say("334 " + base64.StdEncoding.EncodeToString([]byte(question)))
		l, _ := r.ReadString('\n')
		b, _ := base64.StdEncoding.DecodeString(strings.TrimRight(l, "\r\n"))
		return string(b)
	}
	words := strings.Fields(line)
	switch words[1] {
	case "PLAIN":
		b, _ := base64.StdEncoding.DecodeString(words[2])
		if string(b) == "\x00"+f.username+"\x00"+f.password {
			return right
		}
	case "LOGIN":
		if name, secret := ask("User Name\x00"), ask("Password\x00"); name == f.username && secret == f.password {
			return right
		}
	case "CRAM-MD5":
		const challenge = "<1896.697170952@mail.example.org>"
		mac := hmac.New(md5.New, []byte(f.password))
		mac.Write([]byte(challenge))
		if ask(challenge) == f.username+" "+hex.EncodeToString(mac.Sum(nil)) {
			return right
		}
	}
	return wrong
}

func (f *fakeServer) verbs() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.heard)
}

func (f *fakeServer) mail(t *testing.T) string {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if len(f.mails) != 1 {
		t.Fatalf("%d mails came, want one", len(f.mails))
	}
	return f.mails[0]
}

// certificate is one a home server has: signed by itself, for the names given.
func certificate(t *testing.T, names ...string) (conf *tls.Config, authority string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail at home"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			c.IPAddresses = append(c.IPAddresses, ip)
		} else {
			c.DNSNames = append(c.DNSNames, n)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, c, c, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}
