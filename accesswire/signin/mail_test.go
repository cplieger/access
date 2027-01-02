package signin_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access/accesswire/signin"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/mailsend"
	"github.com/cplieger/go/core/sealed"
	"github.com/cplieger/go/health/v2"
)

// relay is a mail server at home, which takes mail in clear and asks for no name.
type relay struct {
	listener net.Listener
	refuse   string // the answer to RCPT, for the address of nobody
	mails    []string
	mu       sync.Mutex
}

func newRelay(t *testing.T) *relay {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	r := &relay{listener: l, refuse: "250 2.1.5 Ok"}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go r.serve(c)
		}
	}()
	return r
}

func (r *relay) port() int { return r.listener.Addr().(*net.TCPAddr).Port }

func (r *relay) serve(c net.Conn) {
	defer func() { _ = c.Close() }()
	in := bufio.NewReader(c)
	say := func(s string) { _, _ = fmt.Fprint(c, s+"\r\n") }
	say("220 relay")
	for {
		line, err := in.ReadString('\n')
		if err != nil {
			return
		}
		switch verb := strings.ToUpper(strings.TrimSpace(line)); {
		case strings.HasPrefix(verb, "RCPT"):
			say(r.refuse)
		case verb == "DATA":
			say("354 go on")
			var mail strings.Builder
			for {
				l, err := in.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				mail.WriteString(l)
			}
			r.mu.Lock()
			r.mails = append(r.mails, strings.ReplaceAll(mail.String(), "=\r\n", ""))
			r.mu.Unlock()
			say("250 2.0.0 Ok")
		case verb == "QUIT":
			say("221 bye")
			return
		default:
			say("250 Ok")
		}
	}
}

// next waits for the mail number n.
func (r *relay) next(t *testing.T, n int) string {
	t.Helper()
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		r.mu.Lock()
		if len(r.mails) >= n {
			defer r.mu.Unlock()
			return r.mails[n-1]
		}
		r.mu.Unlock()
	}
	t.Fatalf("mail %d never came", n)
	return ""
}

func atHome(port int) map[string]any {
	return map[string]any{"enabled": true, "host": "127.0.0.1", "port": port, "from": "notes@example.org", "encryption": "none", "username": "", "certificate": ""}
}

func with(v, more map[string]any) map[string]any {
	out := maps.Clone(v)
	maps.Copy(out, more)
	return out
}

func asJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// saveMail saves the section with a password, which is typed while it is not empty.
func (w *world) saveMail(t *testing.T, value map[string]any, password string) reply {
	t.Helper()
	body := map[string]any{"value": value}
	if password != "" {
		body["secrets"] = map[string]any{"password": password}
	}
	return w.sendBody(t, "owner", at(home), http.MethodPut, "/mail", w.tag(t, "/mail"), asJSON(t, body))
}

func (w *world) testMail(t *testing.T, who string, value map[string]any, to string) reply {
	t.Helper()
	w.send(t, who, at(home), http.MethodGet, "/mail", "", nil) // the page is open
	return w.sendBody(t, who, at(home), http.MethodPost, "/mail/test", "", asJSON(t, map[string]any{"value": value, "to": to}))
}

// TestAnAppThatSendsMail is the whole way: an owner names a relay at home, and somebody
// who forgot their password gets the link, to the app's own address and page.
func TestAnAppThatSendsMail(t *testing.T) {
	w, r := setUp(t, at(home)), newRelay(t)
	if rules := must(w.set.Rules(t.Context(), nil)); rules.Mail {
		t.Fatal("before anybody named a server the app says it can send mail")
	}
	if got := w.saveMail(t, atHome(r.port()), ""); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	if rules := must(w.set.Rules(t.Context(), nil)); !rules.Mail {
		t.Error("once the save is answered the app says it cannot send mail")
	}
	alice := w.person(t, "alice@example.org")
	w.confirm(t, alice)
	if err := w.accounts.ForgotPassword(t.Context(), w.client(at(home)), "alice@example.org"); err != nil {
		t.Fatal(err)
	}
	if mail := r.next(t, 1); !strings.Contains(mail, "To: <alice@example.org>") || !strings.Contains(mail, home+"/signin#link=") {
		t.Errorf("the mail is\n%s\nwant one to alice with a link to %s/signin#link=", mail, home)
	}
	off := with(atHome(r.port()), map[string]any{"enabled": false})
	if got := w.saveMail(t, off, ""); got.code != http.StatusOK {
		t.Fatalf("switching it off = %d %s", got.code, got.raw)
	}
	if rules := must(w.set.Rules(t.Context(), nil)); rules.Mail {
		t.Error("switched off the app says it can send mail")
	}
}

// TestTheMailServerIsRefused holds what a save says at each field.
func TestTheMailServerIsRefused(t *testing.T) {
	w := setUp(t, at(home))
	full := with(atHome(587), map[string]any{"host": "smtp.example.org", "encryption": "starttls", "username": "notes"})
	for name, tc := range map[string]struct {
		change   map[string]any
		password string
		want     string // field:code, empty for a save
	}{
		"whole":                   {password: "secret-1"},
		"off_and_empty":           {change: map[string]any{"enabled": false, "host": "", "from": "", "username": ""}},
		"no_host":                 {change: map[string]any{"host": ""}, password: "secret-1", want: "value.host:required"},
		"a_host_with_a_path":      {change: map[string]any{"host": "smtp.example.org/x"}, password: "secret-1", want: "value.host:pattern"},
		"no_sender":               {change: map[string]any{"from": ""}, password: "secret-1", want: "value.from:required"},
		"a_sender_with_a_name":    {change: map[string]any{"from": "Notes <notes@example.org>"}, password: "secret-1", want: "value.from:pattern"},
		"a_password_in_clear":     {change: map[string]any{"encryption": "none"}, password: "secret-1", want: "value.encryption:" + string(signin.CodeMailInClear)},
		"no_certificate":          {change: map[string]any{"certificate": "hello"}, password: "secret-1", want: "value.certificate:pattern"},
		"a_name_with_no_password": {want: "secrets.password:" + string(signin.CodeMailNoPassword)},
		"a_password_of_two_lines": {password: "secret-1\n", want: "secrets.password:malformed"},
		"another_encryption":      {change: map[string]any{"encryption": "ssl"}, password: "secret-1", want: "value.encryption:enum"},
	} {
		t.Run(name, func(t *testing.T) {
			got := w.saveMail(t, with(full, tc.change), tc.password)
			if tc.want == "" {
				if got.code != http.StatusOK {
					t.Errorf("the save = %d %s, want it saved", got.code, got.raw)
				}
				w.forgetMail(t)
				return
			}
			field, code, _ := strings.Cut(tc.want, ":")
			if says := got.says(); got.code == http.StatusOK || says != field+"="+code {
				t.Errorf("the save = %d %s, want %s", got.code, says, tc.want)
			}
		})
	}
}

// TestMailNeedsTheAddress: an owner hears that no link can go out, where they switch mail on
// and where they take the address away.
func TestMailNeedsTheAddress(t *testing.T) {
	const number = "https://192.0.2.7"
	hears := func(check reply) bool {
		return strings.Contains(strings.Join(warned(check), " "), string(signin.CodeMailNoAddress))
	}
	w := setUp(t, at(number))
	if got, check := w.save(t, at(number), "/mail", atHome(587)); got.code != http.StatusOK || !hears(check) {
		t.Errorf("mail in an app without an address = %d %s, warned %v", got.code, got.raw, warned(check))
	}
	if rules := must(w.set.Rules(t.Context(), nil)); rules.HTTPSOrigin != "" {
		t.Errorf("the app has the address %q", rules.HTTPSOrigin)
	}
	if got, check := w.save(t, at(number), "/address", names("", moved)); got.code != http.StatusOK || !hears(check) {
		t.Errorf("another name for it = %d %s, warned %v", got.code, got.raw, warned(check))
	}
	if got, check := w.save(t, at(number), "/mail", with(atHome(587), map[string]any{"enabled": false})); got.code != http.StatusOK || hears(check) {
		t.Errorf("mail switched off = %d %s, warned %v", got.code, got.raw, warned(check))
	}
	w = setUp(t, at(home))
	if got, check := w.save(t, at(home), "/mail", atHome(587)); got.code != http.StatusOK || hears(check) {
		t.Errorf("mail in an app with an address = %d %s, warned %v", got.code, got.raw, warned(check))
	}
	if got, check := w.save(t, at(number), "/address", names("", home)); got.code != http.StatusOK || !hears(check) {
		t.Errorf("taking the address away = %d %s, warned %v", got.code, got.raw, warned(check))
	}
}

// TestTheMailPasswordIsNeverShown: it is sealed in the file, no answer has it, and the
// app gives it to what filters its log.
func TestTheMailPasswordIsNeverShown(t *testing.T) {
	const password = "correct-horse-relay"
	w := setUp(t, at(home))
	got := w.saveMail(t, with(atHome(587), map[string]any{"host": "smtp.example.org", "encryption": "starttls", "username": "notes"}), password)
	read := w.send(t, "owner", at(home), http.MethodGet, "/mail", "", nil)
	for what, body := range map[string]string{"the save": got.raw, "the read": read.raw, "the file": w.dump(t)} {
		if strings.Contains(body, password) {
			t.Errorf("%s has the password: %s", what, body)
		}
	}
	if !strings.Contains(read.raw, `"password":"usable"`) {
		t.Errorf("the read = %s, want it to say that there is a password", read.raw)
	}
	if s := w.set.Secrets(); len(s) != 1 || s[0].Reveal() != password {
		t.Errorf("Secrets has %d, want the password", len(s))
	}
}

// TestATestMail: the values on the page are tried as they are, nothing is saved, and the
// answer says what happened in the server's words.
func TestATestMail(t *testing.T) {
	w, r := setUp(t, at(home)), newRelay(t)
	closed := newRelay(t)
	gone := closed.port()
	_ = closed.listener.Close()
	outcome := func(got reply) (out signin.MailTested) {
		t.Helper()
		if got.code != http.StatusOK {
			t.Fatalf("the test = %d %s", got.code, got.raw)
		}
		if err := json.Unmarshal([]byte(got.raw), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	if out := outcome(w.testMail(t, "owner", with(atHome(r.port()), map[string]any{"enabled": false}), "owner@example.org")); out != (signin.MailTested{Outcome: "sent"}) {
		t.Errorf("a good server = %+v, want sent and nothing else", out)
	}
	if mail := r.next(t, 1); !strings.Contains(mail, "To: <owner@example.org>") || !strings.Contains(mail, "Notes can send mail") {
		t.Errorf("the mail is\n%s", mail)
	}
	if out := outcome(w.testMail(t, "owner", atHome(gone), "owner@example.org")); out.Outcome != "unreachable" || out.Help == "" || out.Reply != 0 {
		t.Errorf("a closed port = %+v, want unreachable with what helps", out)
	}
	r.refuse = "550 5.1.1 no such person here"
	if out := outcome(w.testMail(t, "owner", atHome(r.port()), "nobody@example.org")); out.Outcome != "recipient_refused" || out.Reply != 550 || !strings.Contains(out.Said, "no such person here") {
		t.Errorf("a refused address = %+v, want recipient_refused in the server's words", out)
	}
	if read := w.send(t, "owner", at(home), http.MethodGet, "/mail", "", nil); !strings.Contains(read.raw, `"host":""`) {
		t.Errorf("after the tests the section is %s, want nothing saved", read.raw)
	}
	for who, want := range map[string]int{"admin": http.StatusForbidden, "owner, old sign-in": http.StatusForbidden, "key": http.StatusForbidden} {
		if got := w.testMail(t, who, atHome(r.port()), "owner@example.org"); got.code != want {
			t.Errorf("%s = %d %s, want %d", who, got.code, got.raw, want)
		}
	}
	for field, got := range map[string]reply{
		"to":               w.testMail(t, "owner", atHome(r.port()), "nobody"),
		"value.host":       w.testMail(t, "owner", with(atHome(r.port()), map[string]any{"host": ""}), "owner@example.org"),
		"secrets.password": w.testMail(t, "owner", with(atHome(r.port()), map[string]any{"encryption": "tls", "username": "notes"}), "owner@example.org"),
	} {
		if got.code != http.StatusBadRequest || !strings.Contains(got.raw, `"`+field+`"`) {
			t.Errorf("a fault at %s = %d %s, want it named", field, got.code, got.raw)
		}
	}
	two := w.sendBody(t, "owner", at(home), http.MethodPost, "/mail/test", "", asJSON(t, map[string]any{"value": with(atHome(r.port()), map[string]any{"encryption": "tls", "username": "notes"}), "to": "owner@example.org", "secrets": map[string]any{"password": "secret-1\n"}}))
	if two.code != http.StatusBadRequest || !strings.Contains(two.raw, "secrets.password") || strings.Contains(two.raw, "secret-1") {
		t.Errorf("a password of two lines = %d %s, want it refused at its field", two.code, two.raw)
	}
	for range 7 {
		outcome(w.testMail(t, "owner", atHome(gone), "owner@example.org"))
	}
	if got := w.testMail(t, "owner", atHome(gone), "owner@example.org"); got.code != http.StatusTooManyRequests {
		t.Errorf("the eleventh test of the hour = %d %s, want 429", got.code, got.raw)
	}
}

// TestAMailServerThatFails raises the condition, with why.
func TestAMailServerThatFails(t *testing.T) {
	w, r := setUp(t, at(home)), newRelay(t)
	r.refuse = "250 Ok"
	conditions := func() []health.Condition {
		t.Helper()
		all, err := w.set.Conditions(t.Context())
		if err != nil {
			t.Fatal(err)
		}
		return all
	}
	if c := conditions(); len(c) != 0 {
		t.Fatalf("at first the conditions are %+v, want none", c)
	}
	bad := with(atHome(r.port()), map[string]any{"encryption": "starttls"}) // which it does not offer
	if got := w.saveMail(t, bad, ""); got.code != http.StatusOK {
		t.Fatalf("the save = %d %s", got.code, got.raw)
	}
	w.confirm(t, w.person(t, "alice@example.org"))
	if err := w.accounts.ForgotPassword(t.Context(), w.client(at(home)), "alice@example.org"); err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(20 * time.Second); len(conditions()) == 0; time.Sleep(time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("the condition never came")
		}
	}
	c := conditions()[0]
	if why, _ := c.Facts.Text("reason"); c.Code != "mail_failing" || why != "encryption_mismatch" {
		t.Errorf("the condition = %+v for %q, want mail_failing for encryption_mismatch", c, why)
	}
}

// TestAnAppThatForgetsTheMailer does not start: an owner who switched mail on would leave
// rules that nobody can sign in under.
func TestAnAppThatForgetsTheMailer(t *testing.T) {
	w := newWorld(t)
	set := must(signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings", Sealer: sealed.New([32]byte{9}), Pages: mailsend.Pages{Password: "/signin#link="}}))
	t.Cleanup(func() { _ = set.Shutdown(context.Background()) })
	if _, err := set.Adapter(w.accounts); err == nil || !strings.Contains(err.Error(), "Mailer") {
		t.Errorf("Adapter = %v, want it to name what is missing", err)
	}
	_ = set.Mailer()
	if _, err := set.Adapter(w.accounts); err != nil {
		t.Errorf("with it Adapter = %v", err)
	}
}

// TestAnAppWithoutPages has no section for a mail server and sends nothing.
func TestAnAppWithoutPages(t *testing.T) {
	set := must(signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings"}))
	if set.Mailer() != nil || len(set.Secrets()) != 0 {
		t.Error("an app that names no page has a Mailer or a secret")
	}
	if err := set.Shutdown(t.Context()); err != nil {
		t.Error(err)
	}
	if _, err := signin.New(signin.Config{App: "notes", Title: "Notes", ReadRight: "settings", Rules: account.Rules{Mail: true}}); err == nil {
		t.Error("Config.Rules with Mail was taken")
	}
}
