package mailsend_test

import (
	"cmp"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/mailsend"
	"github.com/cplieger/go/core/masked"
)

func letter() *mailsend.Message {
	return &mailsend.Message{App: "Notes", To: "ben@example.org", Subject: "A new password for Notes", Text: "Hello Ben,\n\nopen this link:\nhttps://notes.example.org/#s=0123456789abcdef\n", Date: time.Date(2026, 12, 30, 22, 0, 0, 0, time.UTC)}
}

func (f *fakeServer) as(e mailsend.Encryption, authority string) *mailsend.Server {
	return &mailsend.Server{Host: "127.0.0.1", Port: f.addr.Port, Encryption: e, From: "notes@example.org", Greeting: "notes.example.org", Authority: authority}
}

func deliver(t *testing.T, s *mailsend.Server, m *mailsend.Message) error {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	return mailsend.Deliver(ctx, s, m)
}

func reasonOf(t *testing.T, err error) *mailsend.Error {
	t.Helper()
	e, ok := errors.AsType[*mailsend.Error](err)
	if !ok {
		t.Fatalf("Deliver = %v, want a *mailsend.Error", err)
	}
	return e
}

// TestDeliver: one mail over each kind of connection, and over each way to sign in
// that a server may offer alone.
func TestDeliver(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		e    mailsend.Encryption
		ways string
	}{
		{"in clear, no name", mailsend.None, ""},
		{"TLS from the first byte", mailsend.TLS, "PLAIN LOGIN"},
		{"STARTTLS", mailsend.STARTTLS, "PLAIN"},
		{"LOGIN alone", mailsend.TLS, "LOGIN"},
		{"CRAM-MD5 alone", mailsend.STARTTLS, "CRAM-MD5"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			conf, authority := certificate(t, "127.0.0.1")
			f := &fakeServer{tls: conf, ways: tc.ways, implicit: tc.e == mailsend.TLS, starts: tc.e == mailsend.STARTTLS, username: "notes", password: "relay-pässword"}
			f.start(t)
			s := f.as(tc.e, authority)
			if tc.e == mailsend.None {
				s.Authority = ""
			}
			if tc.ways != "" {
				s.Username, s.Password = f.username, masked.NewSecret(f.password)
			}
			if err := deliver(t, s, letter()); err != nil {
				t.Fatalf("Deliver = %v", err)
			}
			got := read(t, f.mail(t))
			if got.from != `"Notes" <notes@example.org>` || got.to != "<ben@example.org>" || got.subject != letter().Subject || got.text != strings.ReplaceAll(letter().Text, "\n", "\r\n") {
				t.Errorf("the mail that came is %+v", got)
			}
			if f.overTLS != (tc.e != mailsend.None) {
				t.Errorf("it came over TLS = %t", f.overTLS)
			}
			if first := f.verbs()[0]; first != "EHLO notes.example.org" {
				t.Errorf("the greeting is %q, want the app's own host", first)
			}
			if !slices.Contains(f.verbs(), "MAIL FROM:<notes@example.org>") {
				t.Errorf("the server heard %q, want the sender and no extension, which another server behind it may lack", f.verbs())
			}
		})
	}
}

type got struct{ from, to, subject, text string }

func read(t *testing.T, raw string) got {
	t.Helper()
	m, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatalf("the mail cannot be read: %v\n%s", err, raw)
	}
	for _, name := range []string{"Date", "Message-Id", "Mime-Version", "Auto-Submitted"} {
		if len(m.Header[name]) != 1 {
			t.Errorf("%s stands there %d times, want once", name, len(m.Header[name]))
		}
	}
	if c := m.Header.Get("Content-Type"); c != "text/plain; charset=utf-8" {
		t.Errorf("Content-Type = %q", c)
	}
	subject, err := (&mime.WordDecoder{}).DecodeHeader(m.Header.Get("Subject"))
	if err != nil {
		t.Fatal(err)
	}
	text, err := io.ReadAll(quotedprintable.NewReader(m.Body))
	if err != nil {
		t.Fatal(err)
	}
	return got{m.Header.Get("From"), m.Header.Get("To"), subject, string(text)}
}

// TestWhyAMailDoesNotGo: each refusal a server gives is one word the owner can act
// on. The answers are those of RFC 5321, 4954 and 3207, and of Postfix and Exchange
// where they word a refusal of the sender.
func TestWhyAMailDoesNotGo(t *testing.T) {
	t.Parallel()
	conf, authority := certificate(t, "127.0.0.1")
	closed := func(t *testing.T) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().(*net.TCPAddr).Port
	}
	for _, tc := range []struct {
		edit    func(t *testing.T, s *mailsend.Server)
		name    string
		want    mailsend.Reason
		f       *fakeServer
		e       mailsend.Encryption
		reply   int
		lasting bool
	}{
		{name: "a name nobody has", e: mailsend.None, want: mailsend.ReasonHostUnknown, edit: func(_ *testing.T, s *mailsend.Server) { s.Host = "mail.invalid" }},
		{name: "a closed port", e: mailsend.None, want: mailsend.ReasonUnreachable, edit: func(t *testing.T, s *mailsend.Server) { s.Port = closed(t) }},
		{name: "TLS where the port begins in clear", e: mailsend.TLS, f: &fakeServer{starts: true}, want: mailsend.ReasonEncryptionMismatch, lasting: true},
		{name: "STARTTLS is not offered", e: mailsend.STARTTLS, want: mailsend.ReasonEncryptionMismatch, lasting: true},
		{name: "STARTTLS is refused", e: mailsend.STARTTLS, f: &fakeServer{starts: true, replies: map[string]string{"STARTTLS": "501 5.5.1 no"}}, want: mailsend.ReasonEncryptionMismatch, reply: 501, lasting: true},
		{name: "a certificate nobody trusts", e: mailsend.STARTTLS, f: &fakeServer{starts: true}, want: mailsend.ReasonCertificate, lasting: true, edit: func(_ *testing.T, s *mailsend.Server) { s.Authority = "" }},
		{name: "a certificate for another name", e: mailsend.TLS, f: &fakeServer{implicit: true}, want: mailsend.ReasonCertificate, lasting: true, edit: func(_ *testing.T, s *mailsend.Server) { s.Host = "localhost" }},
		{name: "no way to sign in", e: mailsend.STARTTLS, f: &fakeServer{starts: true}, want: mailsend.ReasonSignInNotOffered, lasting: true, edit: signingIn("notes", "right")},
		{name: "only ways we do not know", e: mailsend.STARTTLS, f: &fakeServer{starts: true, ways: "XOAUTH2"}, want: mailsend.ReasonSignInNotOffered, lasting: true, edit: signingIn("notes", "right")},
		{name: "a wrong password", e: mailsend.STARTTLS, f: &fakeServer{starts: true, ways: "PLAIN", username: "notes", password: "right"}, want: mailsend.ReasonSignInRefused, reply: 535, lasting: true, edit: signingIn("notes", "wrong")},
		{name: "a wrong password by LOGIN", e: mailsend.STARTTLS, f: &fakeServer{starts: true, ways: "LOGIN", username: "notes", password: "right"}, want: mailsend.ReasonSignInRefused, reply: 535, lasting: true, edit: signingIn("notes", "wrong")},
		{name: "a name is asked for", e: mailsend.None, f: &fakeServer{replies: map[string]string{"MAIL": "530 5.7.0 Authentication required"}}, want: mailsend.ReasonRelayRefused, reply: 530, lasting: true},
		{name: "STARTTLS is asked for", e: mailsend.None, f: &fakeServer{replies: map[string]string{"MAIL": "530 5.7.0 Must issue a STARTTLS command first"}}, want: mailsend.ReasonEncryptionMismatch, reply: 530, lasting: true},
		{name: "the app may not send out", e: mailsend.None, f: &fakeServer{replies: map[string]string{"RCPT": "554 5.7.1 <ben@example.org>: Relay access denied"}}, want: mailsend.ReasonRelayRefused, reply: 554, lasting: true},
		{name: "a server that starts anew", e: mailsend.TLS, f: &fakeServer{hangsUp: true}, want: mailsend.ReasonUnreachable},
		{name: "the sender", e: mailsend.None, f: &fakeServer{replies: map[string]string{"MAIL": "553 5.7.1 not yours"}}, want: mailsend.ReasonSenderRefused, reply: 553, lasting: true},
		{name: "the sender, said at the recipient", e: mailsend.None, f: &fakeServer{replies: map[string]string{"RCPT": "553 5.7.1 <notes@example.org>: Sender address rejected: not owned by user notes"}}, want: mailsend.ReasonSenderRefused, reply: 553, lasting: true},
		{name: "the recipient", e: mailsend.None, f: &fakeServer{replies: map[string]string{"RCPT": "550 5.1.1 <ben@example.org>: Recipient address rejected: User unknown"}}, want: mailsend.ReasonRecipientRefused, reply: 550, lasting: true},
		{name: "a grey list", e: mailsend.None, f: &fakeServer{replies: map[string]string{"RCPT": "450 4.2.0 Greylisted, try again in 5 minutes"}}, want: mailsend.ReasonTryLater, reply: 450},
		{name: "a sender nobody knows for now", e: mailsend.None, f: &fakeServer{replies: map[string]string{"RCPT": "450 4.1.8 <notes@example.org>: Sender address rejected: Domain not found"}}, want: mailsend.ReasonTryLater, reply: 450},
		{name: "a server that closes", e: mailsend.None, f: &fakeServer{replies: map[string]string{"greeting": "421 4.3.2 shutting down"}}, want: mailsend.ReasonTryLater, reply: 421},
		{name: "the mail itself", e: mailsend.None, f: &fakeServer{replies: map[string]string{"mail": "554 5.7.1 looks like spam"}}, want: mailsend.ReasonFailed, reply: 554, lasting: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := cmp.Or(tc.f, &fakeServer{})
			f.tls = conf
			f.start(t)
			s := f.as(tc.e, authority)
			if tc.e == mailsend.None {
				s.Authority = ""
			}
			if tc.edit != nil {
				tc.edit(t, s)
			}
			e := reasonOf(t, deliver(t, s, letter()))
			if e.Reason != tc.want || e.Reply != tc.reply || e.Lasting() != tc.lasting {
				t.Errorf("reason %s, reply %d, lasting %t; want %s, %d, %t (%v)", e.Reason, e.Reply, e.Lasting(), tc.want, tc.reply, tc.lasting, e.Err)
			}
			if of := tc.name == "the recipient" || tc.name == "a grey list"; e.OfRecipient() != of {
				t.Errorf("it is about the recipient alone = %t, want %t", e.OfRecipient(), of)
			}
			if tc.reply != 0 && e.Said == "" {
				t.Error("the server's words are missing")
			}
			if strings.Contains(e.Error(), "example.org") || strings.Contains(e.Error(), "wrong") {
				t.Errorf("the text of the error is %q, want no address and no secret in it", e.Error())
			}
			if tc.want != mailsend.ReasonFailed && slices.ContainsFunc(f.verbs(), func(v string) bool { return v == "DATA" }) {
				t.Error("the mail went out all the same")
			}
		})
	}
}

func signingIn(name, secret string) func(*testing.T, *mailsend.Server) {
	return func(_ *testing.T, s *mailsend.Server) { s.Username, s.Password = name, masked.NewSecret(secret) }
}

// TestNothingIsSaidInClear: where STARTTLS is asked for and somebody between takes the
// offer out, neither the name nor the mail leaves the app (RFC 3207 §6).
func TestNothingIsSaidInClear(t *testing.T) {
	t.Parallel()
	f := &fakeServer{ways: "PLAIN LOGIN", username: "notes", password: "right"}
	f.start(t)
	s := f.as(mailsend.STARTTLS, "")
	signingIn("notes", "right")(t, s)
	if e := reasonOf(t, deliver(t, s, letter())); e.Reason != mailsend.ReasonEncryptionMismatch {
		t.Errorf("reason %s, want %s", e.Reason, mailsend.ReasonEncryptionMismatch)
	}
	for _, v := range f.verbs() {
		if !strings.HasPrefix(v, "EHLO ") && v != "QUIT" {
			t.Errorf("the server heard %q", v)
		}
	}
}

// TestASilentServer: a port that waits for TLS says nothing to somebody who does not
// begin it, and a server that hangs ends with the time that Deliver has.
func TestASilentServer(t *testing.T) {
	defer mailsend.ShortGreeting(50 * time.Millisecond)()
	f := &fakeServer{silent: true}
	f.start(t)
	if e := reasonOf(t, deliver(t, f.as(mailsend.None, ""), letter())); e.Reason != mailsend.ReasonEncryptionMismatch || e.Lasting() {
		t.Errorf("reason %s, lasting %t; want %s, and another try, since it may only be slow", e.Reason, e.Lasting(), mailsend.ReasonEncryptionMismatch)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if e := reasonOf(t, mailsend.Deliver(ctx, f.as(mailsend.None, ""), letter())); e.Reason != mailsend.ReasonUnreachable || !errors.Is(e, context.Canceled) {
		t.Errorf("after its end: %s, %v", e.Reason, e.Err)
	}
	ctx, cancel = context.WithTimeout(t.Context(), 10*time.Millisecond)
	defer cancel()
	if e := reasonOf(t, mailsend.Deliver(ctx, f.as(mailsend.None, ""), letter())); e.Reason != mailsend.ReasonUnreachable || !errors.Is(e, context.DeadlineExceeded) {
		t.Errorf("at its end: %s, %v", e.Reason, e.Err)
	}
}

// TestAnOldTLS: RFC 8996 has retired TLS 1.0 and 1.1, so a server that knows no newer one
// gets neither the password nor the mail.
func TestAnOldTLS(t *testing.T) {
	t.Parallel()
	conf, authority := certificate(t, "127.0.0.1")
	conf.MinVersion, conf.MaxVersion = tls.VersionTLS10, tls.VersionTLS11
	f := &fakeServer{tls: conf, implicit: true}
	f.start(t)
	if e := reasonOf(t, deliver(t, f.as(mailsend.TLS, authority), letter())); e.Reason != mailsend.ReasonEncryptionMismatch || len(f.verbs()) != 0 {
		t.Errorf("reason %s after %q, want %s before a word", e.Reason, f.verbs(), mailsend.ReasonEncryptionMismatch)
	}
}

// TestTheAppGreetsByAName: RFC 5321 section 4.1.1.1 wants a host's name after EHLO.
func TestTheAppGreetsByAName(t *testing.T) {
	t.Parallel()
	for greeting, want := range map[string]string{"notes.example.org": "EHLO notes.example.org", "": "EHLO localhost", "my notes": "EHLO localhost"} {
		f := &fakeServer{}
		f.start(t)
		s := f.as(mailsend.None, "")
		s.Greeting = greeting
		if err := deliver(t, s, letter()); err != nil || f.verbs()[0] != want {
			t.Errorf("with %q the server heard %q, %v; want %q", greeting, f.verbs(), err, want)
		}
	}
}

// TestThePasswordIsNotRepeated: what a server says goes to the page of an owner, and the
// stored password is never shown again, also in a form it crossed the network in.
func TestThePasswordIsNotRepeated(t *testing.T) {
	t.Parallel()
	const password = "sentinel-relay-password"
	conf, authority := certificate(t, "127.0.0.1")
	plain, alone := base64.StdEncoding.EncodeToString([]byte("\x00notes\x00"+password)), base64.StdEncoding.EncodeToString([]byte(password)) // PLAIN's and LOGIN's
	f := &fakeServer{tls: conf, implicit: true, ways: "PLAIN", username: "notes", password: password, replies: map[string]string{"MAIL": "550 5.5.1 heard " + password + " and " + plain + " and " + alone}}
	f.start(t)
	s := f.as(mailsend.TLS, authority)
	signingIn("notes", password)(t, s)
	err := deliver(t, s, letter())
	e := reasonOf(t, err)
	for _, secret := range []string{password, plain, alone} {
		if strings.Contains(e.Said, secret) || strings.Contains(fmt.Sprintf("%v %v", err, errors.Unwrap(err)), secret) {
			t.Errorf("the answer still has the password: %q", e.Said)
		}
	}
	if !strings.Contains(e.Said, "5.5.1 heard") {
		t.Errorf("said = %q, want the rest of the server's words", e.Said)
	}
}

// TestAServerThatNeverSaysGoodbye: a mail that was taken is out, and the next one does not
// wait for the last word of the server for long.
func TestAServerThatNeverSaysGoodbye(t *testing.T) {
	defer mailsend.ShortGoodbye(50 * time.Millisecond)()
	f := &fakeServer{replies: map[string]string{"QUIT": ""}}
	f.start(t)
	began := time.Now()
	if err := deliver(t, f.as(mailsend.None, ""), letter()); err != nil || time.Since(began) > 5*time.Second {
		t.Errorf("Deliver = %v after %s, want it done", err, time.Since(began))
	}
}

// TestNoHeaderOfItsOwn: a name or a subject with a line break stays one line (CWE-93).
func TestNoHeaderOfItsOwn(t *testing.T) {
	t.Parallel()
	const evil = "Notes\r\nBcc: eve@example.org\r\n\r\nhello"
	m := letter()
	m.App, m.Subject = evil, evil
	raw := string(mailsend.Encode(m, "notes@example.org"))
	parsed, err := mail.ReadMessage(strings.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(raw, "\n") != strings.Count(raw, "\r\n") { // RFC 5321 section 2.3.8
		t.Error("a line of the mail ends with a bare line feed")
	}
	if parsed.Header.Get("Bcc") != "" || len(parsed.Header) != 9 {
		t.Errorf("the head of the mail is %v, want the nine lines of ours", parsed.Header)
	}
	for _, to := range []string{"ben@example.org\r\nBcc: eve@example.org", "ben@example.org>", "Ben <ben@example.org>", "<ben@example.org>", "a@b.example, c@d.example", "bén@example.org", "", strings.Repeat("a", 250) + "@example.org"} {
		if mailsend.Sendable(to) {
			t.Errorf("a mail to %q can be sent", to)
		}
		bad := letter()
		bad.To = to
		if e := reasonOf(t, deliver(t, &mailsend.Server{Host: "mail.invalid", Port: 25, Encryption: mailsend.None, From: "notes@example.org"}, bad)); e.Reason != mailsend.ReasonRecipientRefused {
			t.Errorf("to %q: %s, want it refused before a server is asked", to, e.Reason)
		}
	}
}

func TestValidate(t *testing.T) {
	t.Parallel()
	_, authority := certificate(t, "mail.example.org")
	good := mailsend.Server{Host: "mail.example.org", Port: 465, Encryption: mailsend.TLS, Username: "notes", Password: masked.NewSecret("right"), From: "notes@example.org", Authority: authority}
	if err := good.Validate(); err != nil {
		t.Fatalf("Validate = %v", err)
	}
	for name, tc := range map[string]struct {
		edit  func(*mailsend.Server)
		field mailsend.Field
		clear bool
	}{
		"no host":                  {edit: func(s *mailsend.Server) { s.Host = "" }, field: mailsend.FieldHost},
		"a line break in the host": {edit: func(s *mailsend.Server) { s.Host = "mail\r\nQUIT" }, field: mailsend.FieldHost},
		"a space in the host":      {edit: func(s *mailsend.Server) { s.Host = "mail example" }, field: mailsend.FieldHost},
		"a port in the host":       {edit: func(s *mailsend.Server) { s.Host = "mail.example.org:25" }, field: mailsend.FieldHost},
		"port 0":                   {edit: func(s *mailsend.Server) { s.Port = 0 }, field: mailsend.FieldPort},
		"port 65536":               {edit: func(s *mailsend.Server) { s.Port = 65536 }, field: mailsend.FieldPort},
		"no encryption named":      {edit: func(s *mailsend.Server) { s.Encryption = "" }, field: mailsend.FieldEncryption},
		"a line break in the name": {edit: func(s *mailsend.Server) { s.Username = "notes\n" }, field: mailsend.FieldUsername},
		"a name without password":  {edit: func(s *mailsend.Server) { s.Password = masked.Secret{} }, field: mailsend.FieldPassword},
		"a password without name":  {edit: func(s *mailsend.Server) { s.Username = "" }, field: mailsend.FieldPassword},
		"a password in clear":      {edit: func(s *mailsend.Server) { s.Encryption, s.Authority = mailsend.None, "" }, field: mailsend.FieldPassword, clear: true},
		"no sender":                {edit: func(s *mailsend.Server) { s.From = "" }, field: mailsend.FieldFrom},
		"a sender with a name":     {edit: func(s *mailsend.Server) { s.From = "Notes <notes@example.org>" }, field: mailsend.FieldFrom},
		"an authority of nothing":  {edit: func(s *mailsend.Server) { s.Authority = "hello" }, field: mailsend.FieldAuthority},
		"an authority in clear": {edit: func(s *mailsend.Server) {
			s.Encryption, s.Username, s.Password = mailsend.None, "", masked.Secret{}
		}, field: mailsend.FieldAuthority},
	} {
		s := good
		tc.edit(&s)
		e, ok := errors.AsType[*mailsend.ServerError](s.Validate())
		if !ok || e.Field != tc.field || e.NeedsEncryption != tc.clear {
			t.Errorf("%s: Validate = %v, want %s refused", name, s.Validate(), tc.field)
		}
	}
	home := mailsend.Server{Host: "smtp_relay", Port: 25, Encryption: mailsend.None, From: "notes@home.example"}
	if err := home.Validate(); err != nil {
		t.Errorf("a relay at home by the name of its container: %v", err)
	}
}
