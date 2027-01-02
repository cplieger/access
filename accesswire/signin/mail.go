package signin

import (
	"bytes"
	"context"
	"errors"
	"net"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accessdb"
	"github.com/cplieger/access/accesswire"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/mailsend"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/httpwire"
	"github.com/cplieger/go/sqlitestore"
	"github.com/cplieger/go/sqlitestore/settings"
	"github.com/cplieger/go/storewire/settingsapi"
)

// Mail is the section "mail": the mail server for what signing in sends.
type Mail struct {
	Host MailHost    `json:"host"`
	From MailAddress `json:"from"` // the address the mails come from
	// Encryption is "tls" from the first byte, usually at port 465, "starttls",
	// usually at 587, or "none", for a relay at home. None takes no name.
	Encryption Encryption `json:"encryption"`
	// Username and the secret "password" are for a server that asks for them.
	Username MailUser `json:"username"`
	// Certificate is the certificate of an authority of one's own, as PEM, that has
	// signed the server's. Empty for one that every browser trusts.
	Certificate PEM  `json:"certificate"`
	Port        Port `json:"port"`
	// Enabled is whether the app sends mail at all.
	Enabled bool `json:"enabled"`
}

// MailSecrets are the secrets of the section "mail".
type MailSecrets struct {
	Password MailPassword `json:"password"`
}

// MailPassword is the password of a mail server: one line, since a line break ends a
// command there.
type MailPassword struct{ httpwire.Secret }

// UnmarshalText reads the text of a request.
func (p *MailPassword) UnmarshalText(b []byte) error {
	if bytes.ContainsFunc(b, unicode.IsControl) {
		return errors.New("signin: a control character in the mail password")
	}
	return p.Secret.UnmarshalText(b)
}

// MailHost is the name or the number of a mail server.
type MailHost string

// Bytes is the length of a name in the DNS.
func (MailHost) Bytes() (lo, hi int) { return 0, 253 }

// MailAddress is a mail address.
type MailAddress string

// Bytes is the length SMTP carries (RFC 5321 §4.5.3.1.3).
func (MailAddress) Bytes() (lo, hi int) { return 0, 254 }

// MailUser is a name at a mail server.
type MailUser string

// Bytes leaves room for an address and for the long keys of some providers.
func (MailUser) Bytes() (lo, hi int) { return 0, 512 }

// PEM is a certificate, or a chain of them, as text.
type PEM string

// Bytes is enough for a chain of three.
func (PEM) Bytes() (lo, hi int) { return 0, 16 << 10 }

// Port is a port.
type Port int64

// Range is every port.
func (Port) Range() (lo, hi int64) { return 1, 65535 }

// Encryption is mailsend's.
type Encryption string

// Values are mailsend's encryptions.
func (Encryption) Values() []string {
	return []string{string(mailsend.TLS), string(mailsend.STARTTLS), string(mailsend.None)}
}

// What a save of the mail server answers.
const (
	// CodeMailInClear: a name and a password would cross the network in clear.
	CodeMailInClear errcode.Code = "mail_password_needs_encryption"
	// CodeMailNoPassword: there is a name, and no password beside it.
	CodeMailNoPassword errcode.Code = "mail_password_missing"
	// CodeMailNoAddress warns that mail is on in an app without an address, which a link
	// begins with: nothing but the test goes out.
	CodeMailNoAddress errcode.Code = "mail_needs_address"
)

const (
	secretPassword = "password"
	testsAnHour    = 10
	testTime       = 30 * time.Second
)

func defaultMail() Mail {
	return Mail{Port: 587, Encryption: Encryption(mailsend.STARTTLS)}
}

// server is v as mailsend takes it, for an app at address.
func (v *Mail) server(password masked.Secret, address Origin) mailsend.Server {
	s := mailsend.Server{Host: string(v.Host), Port: int(v.Port), Encryption: mailsend.Encryption(v.Encryption), From: string(v.From), Username: string(v.Username), Authority: string(v.Certificate)}
	if s.Username != "" {
		s.Password = masked.NewSecret(password.Reveal())
	}
	if u, err := url.Parse(string(address)); err == nil {
		s.Greeting = u.Hostname()
	}
	return s
}

// checkMail is the section's own check. What is empty is refused only while mail is on.
func checkMail(f settings.Findings, v Mail) {
	s := v.server(masked.NewSecret("one is there"), "") // whether one is, is for the Rule
	for range 8 {                                       // Validate names the first field alone
		bad, is := errors.AsType[*mailsend.ServerError](s.Validate())
		if !is {
			return
		}
		switch bad.Field {
		case mailsend.FieldHost:
			refuseMail(f, "host", string(v.Host), v.Enabled)
			s.Host = "localhost"
		case mailsend.FieldFrom:
			refuseMail(f, "from", string(v.From), v.Enabled)
			s.From = "notes@localhost"
		case mailsend.FieldAuthority:
			f.Refuse("certificate", errcode.FieldPattern, "certificate", "encryption")
			s.Authority = ""
		case mailsend.FieldUsername:
			f.Refuse("username", errcode.FieldPattern, "username")
			s.Username, s.Password = "", masked.Secret{}
		case mailsend.FieldPassword: // it needs encryption
			f.Refuse("encryption", CodeMailInClear, "encryption", "username")
			s.Username, s.Password = "", masked.Secret{}
		default: // the types hold the rest
			return
		}
	}
}

func refuseMail(f settings.Findings, field, text string, on bool) {
	switch {
	case text != "":
		f.Refuse(field, errcode.FieldPattern, field)
	case on:
		f.Refuse(field, errcode.FieldRequired, field, "enabled")
	}
}

// mailRule judges what the section alone cannot see: whether the password is there, and
// the app's address.
func (c calls) mailRule(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, _ *Mail, now Mail) error {
	if !now.Enabled {
		return nil
	}
	if now.Username != "" && f.Secret(secretPassword) != settings.Usable {
		f.RefuseSecret(secretPassword, CodeMailNoPassword, "username", "enabled")
	}
	address, err := c.set.Address(ctx, q)
	if err == nil && address.Address == "" {
		f.Warn(CodeMailNoAddress)
	}
	return err
}

// mailWithout warns that an app that sends mail is left without the address its links begin with.
func (c calls) mailWithout(ctx context.Context, q sqlitestore.Queryer, f *settingsapi.Findings, address Origin) error {
	if c.set.mail == nil || address != "" {
		return nil
	}
	v, err := c.set.mail.section.Stored(ctx, q)
	if err == nil && v.Value.Enabled {
		f.Warn(CodeMailNoAddress)
	}
	return err
}

// mailer is what the section "mail" makes of an app: its Sender and its tests.
type mailer struct {
	given   atomic.Bool // the app has asked for the Sender
	sender  *mailsend.Sender
	section *settings.Section[Mail]
	tests   []time.Time // of the last hour, for whoever holds busy
	busy    sync.Mutex  // one test at a time
}

// Mailer is account.Config.Mailer; nil for an app that names no [Config.Pages].
func (s *Set) Mailer() account.Mailer {
	if s.mail == nil {
		return nil
	}
	s.mail.given.Store(true)
	return s.mail.sender
}

// Shutdown ends the sending of mails. What waits is lost, and whoever waits for it asks
// again.
func (s *Set) Shutdown(ctx context.Context) error {
	if s.mail == nil {
		return nil
	}
	return s.mail.sender.Shutdown(ctx)
}

// Secrets are the secrets of the settings as the app uses them now, for what keeps them
// out of its log.
func (s *Set) Secrets() []masked.Secret {
	if now := s.now.Load(); now != nil && !now.mail.Password.IsZero() {
		return []masked.Secret{now.mail.Password}
	}
	return nil
}

// mailServer is mailsend.Config.Server.
func (s *Set) mailServer() (mailsend.Server, bool) {
	if now := s.now.Load(); now != nil {
		return now.mail, now.mailOn
	}
	return mailsend.Server{}, false
}

// readMail puts into next what q has of the section.
func (s *Set) readMail(ctx context.Context, q sqlitestore.Queryer, next *state) error {
	if s.mail == nil {
		return nil
	}
	v, err := s.mail.section.Stored(ctx, q)
	if err != nil {
		return err
	}
	password, state, err := s.mail.section.Secret(ctx, q, secretPassword)
	if err != nil {
		return err
	}
	next.mail = v.Value.server(password, next.address.Address)
	next.mailOn = v.Value.Enabled && (v.Value.Username == "" || state == settings.Usable) && next.mail.Validate() == nil
	next.tags[3] = v.Tag
	return nil
}

// MailTest is the body of signin.mail.test: the values on the page, saved or not, and
// where the test goes.
type MailTest struct {
	To    MailAddress `json:"to"`
	Value Mail        `json:"value"`
	// Secrets has the password when it was typed. One left out is the stored one.
	Secrets MailSecrets `json:"secrets,omitzero"`
}

// MailTested is how a test went.
type MailTested struct {
	Outcome MailOutcome `json:"outcome"`
	// Help says in a sentence what helps, empty when the mail was sent.
	Help string `json:"help"`
	// Said is what the server answered, in its own words, and Reply the number before
	// them; empty and 0 where it said nothing.
	Said  string `json:"said"`
	Reply Reply  `json:"reply"`
}

// Reply is a number of an SMTP server (RFC 5321 §4.2), 0 for none.
type Reply int64

// Range is what three digits hold.
func (Reply) Range() (lo, hi int64) { return 0, 999 }

// MailOutcome is "sent" or one of mailsend's reasons.
type MailOutcome string

const mailSent MailOutcome = "sent"

// Values are the outcomes.
func (MailOutcome) Values() []string {
	reasons := mailsend.Reasons()
	out := append(make([]string, 0, 1+len(reasons)), string(mailSent))
	for _, r := range reasons {
		out = append(out, string(r))
	}
	return out
}

func mailHelp(r mailsend.Reason) string {
	switch r {
	case mailsend.ReasonHostUnknown:
		return "No mail server has this host name. Look for a typing mistake in the host name."
	case mailsend.ReasonUnreachable:
		return "No mail server answers at this host name and port. Check the port, and whether a firewall is in between."
	case mailsend.ReasonEncryptionMismatch:
		return "The server speaks another encryption at this port. Port 465 usually takes TLS, and 587 STARTTLS."
	case mailsend.ReasonCertificate:
		return "The mail server's certificate is not for this host name, has run out, or comes from an authority the app does not know. Use the host name in the certificate, or put your own authority into the field."
	case mailsend.ReasonSignInNotOffered:
		return "The server offers no way to sign in that the app knows. Leave the username empty if the mail server asks for none."
	case mailsend.ReasonSignInRefused:
		return "The mail server refuses this username and password. Many providers ask for an app password."
	case mailsend.ReasonRelayRefused:
		return "The mail server sends no mail for this app. Type the username and the password of your account there, or allow the app's IP address in the settings of the mail server."
	case mailsend.ReasonSenderRefused:
		return "The mail server does not let the app send from this address. The sender address usually has to be the address of the account that the app signs in with."
	case mailsend.ReasonRecipientRefused:
		return "The server does not take mail for the address the test went to."
	case mailsend.ReasonTryLater:
		return "The server asks to try again later. The app does that by itself with a real mail."
	default:
		return "The mail server refused the mail. Its answer says why."
	}
}

// testRow is signin.mail.test.
func (c calls) testRow(a *httpwire.Adapter, save httpwire.Access) {
	const row = name + ".mail.test"
	a.Endpoints = append(a.Endpoints, httpwire.Endpoint{
		Name: row, Method: "POST", Path: "/" + name + "/mail/test", Access: save, Adapter: a.Name,
		Owners:      []*httpwire.Owner{settingsapi.Owner(), owner.Owner},
		Codes:       append([]errcode.Code{httpwire.CodeInvalidBody, httpwire.CodeRateLimited, CodeMailInClear}, owner.codes()...),
		Summary:     "Send a test mail",
		Description: "Sends a fixed text to an address with the values on the page, saves nothing, and answers within half a minute how it went. One at a time, and ten an hour.",
		Request:     reflect.TypeFor[MailTest](), Response: reflect.TypeFor[MailTested](),
	})
	a.Bindings = append(a.Bindings, httpwire.Bind(row, func(ctx context.Context, in httpwire.Call[httpwire.None, httpwire.None, MailTest, httpwire.None]) (MailTested, error) {
		return c.test(ctx, &in.Body)
	}))
}

func (c calls) test(ctx context.Context, in *MailTest) (MailTested, error) {
	ctx, cancel := context.WithTimeout(ctx, testTime)
	defer cancel()
	if !mailsend.Sendable(string(in.To)) {
		return MailTested{}, invalid(errcode.Field{Path: "to", Code: errcode.FieldPattern})
	}
	m := c.set.mail
	if !m.busy.TryLock() {
		return MailTested{}, &httpwire.Error{Code: httpwire.CodeRateLimited, RetryAfter: testTime}
	}
	defer m.busy.Unlock()
	if wait := m.full(time.Now()); wait > 0 {
		return MailTested{}, &httpwire.Error{Code: httpwire.CodeRateLimited, RetryAfter: wait}
	}
	server, err := c.approved(ctx, in)
	if bad, is := errors.AsType[errcode.FieldErrors](err); is {
		return MailTested{}, inValue(bad)
	}
	if err != nil {
		return MailTested{}, err
	}
	m.tests = append(m.tests, time.Now())
	out := tested(mailsend.Try(ctx, &server, c.set.cfg.Title, string(in.To)))
	c.set.log().InfoContext(ctx, "access.mail.tested", "host", server.Host, "port", server.Port, "outcome", out.Outcome, "reply", out.Reply)
	if out.Outcome == mailSent {
		m.sender.Passed(&server)
	}
	return out, nil
}

// approved is the server of in with its password, once the security log says where that
// goes: who asks, the password and the line are one step of the store.
func (c calls) approved(ctx context.Context, in *MailTest) (server mailsend.Server, err error) {
	db, err := c.set.file()
	if err != nil {
		return server, err
	}
	err = db.Save(ctx, func(ctx context.Context, tx *sqlitestore.Tx) error {
		p, _ := accesswire.Principal(ctx)
		if ownErr := c.accounts.RequireRightIn(ctx, accessdb.In(tx), p, access.RightSignIn); ownErr != nil {
			return ownErr
		}
		address, readErr := c.set.Address(ctx, tx)
		if readErr != nil {
			return readErr
		}
		v := in.Value
		v.Enabled = true // what a test needs is what mail needs
		change := map[string]settings.SecretChange{secretPassword: settings.Replace(in.Secrets.Password.Secret.Secret)}
		_, secrets, tryErr := c.set.mail.section.Try(ctx, tx, settings.Input[Mail]{Value: v, Secrets: change})
		if tryErr != nil {
			return tryErr
		}
		server = v.server(secrets[secretPassword], address.Address)
		if server.Username != "" && server.Password.IsZero() {
			return invalid(errcode.Field{Path: "secrets." + secretPassword, Code: errcode.FieldRequired})
		}
		return c.log(ctx, tx, "mail_tested", serverAt(&v))
	})
	return server, err
}

// serverAt is a mail server in the security log, which takes 256 bytes.
func serverAt(v *Mail) string {
	at := net.JoinHostPort(string(v.Host), strconv.Itoa(int(v.Port))) + " (" + string(v.Encryption) + ")"
	if len(at) > 256 {
		return "a name too long to stand here"
	}
	return at
}

func tested(err error) MailTested {
	if err == nil {
		return MailTested{Outcome: mailSent}
	}
	out := MailTested{Outcome: MailOutcome(mailsend.ReasonFailed), Help: mailHelp(mailsend.ReasonFailed)}
	if e, is := errors.AsType[*mailsend.Error](err); is {
		out = MailTested{Outcome: MailOutcome(e.Reason), Help: mailHelp(e.Reason), Said: e.Said, Reply: Reply(e.Reply)}
	}
	return out
}

// full answers how long there is no test at now, and 0 when there is one.
func (m *mailer) full(now time.Time) time.Duration {
	m.tests = slices.DeleteFunc(m.tests, func(t time.Time) bool { return now.Sub(t) >= time.Hour })
	if len(m.tests) >= testsAnHour {
		return m.tests[0].Add(time.Hour).Sub(now)
	}
	return 0
}

func invalid(fields ...errcode.Field) error {
	return &httpwire.Error{Code: httpwire.CodeInvalidBody, Fields: fields}
}

// inValue is bad, which names the fields of the section, for a body that has them in its
// member value.
func inValue(bad errcode.FieldErrors) error {
	fields := slices.Clone([]errcode.Field(bad))
	for i := range fields {
		fields[i].Path = "value." + fields[i].Path
	}
	return invalid(fields...)
}
