package mailsend

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/smtp"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/cplieger/go/core/textsafe"
)

// Reason is why a mail did not go out, one word a page can explain.
type Reason string

// The reasons.
const (
	ReasonHostUnknown        Reason = "host_unknown"
	ReasonUnreachable        Reason = "unreachable"
	ReasonEncryptionMismatch Reason = "encryption_mismatch" // the port speaks the other encryption, or none
	ReasonCertificate        Reason = "certificate"         // not for this name, run out, or signed by nobody trusted
	ReasonSignInNotOffered   Reason = "sign_in_not_offered" // no way to sign in that the app knows
	ReasonSignInRefused      Reason = "sign_in_refused"
	ReasonRelayRefused       Reason = "relay_refused" // it sends for nobody who has not signed in, or whom it does not know
	ReasonSenderRefused      Reason = "sender_refused"
	ReasonRecipientRefused   Reason = "recipient_refused"
	ReasonTryLater           Reason = "try_later" // refused for now, such as by greylisting (RFC 6647)
	ReasonFailed             Reason = "failed"    // anything else; Said has the server's words
)

// Reasons returns every Reason.
func Reasons() []Reason {
	return []Reason{
		ReasonHostUnknown, ReasonUnreachable, ReasonEncryptionMismatch, ReasonCertificate, ReasonSignInNotOffered,
		ReasonSignInRefused, ReasonRelayRefused, ReasonSenderRefused, ReasonRecipientRefused, ReasonTryLater, ReasonFailed,
	}
}

// Error is a mail that did not go out.
type Error struct {
	Err    error
	Reason Reason
	// Said is what the server answered, for the owner who tries it: one line, cut
	// short, without the password. It often repeats an address, so it belongs into no log.
	Said string
	// Reply is the number the server answered (RFC 5321 §4.2), 0 where it did not.
	Reply int
	// recipient marks a refusal, for now or for good, that is about the recipient.
	recipient bool
	// silent marks a server that said nothing, which may only be slow.
	silent bool
}

func (e *Error) Error() string {
	if e.Reply != 0 {
		return "mailsend: " + string(e.Reason) + ": reply " + strconv.Itoa(e.Reply)
	}
	return "mailsend: " + string(e.Reason)
}

func (e *Error) Unwrap() error { return e.Err }

// Lasting reports whether another try can only fail again.
func (e *Error) Lasting() bool {
	switch e.Reason {
	case ReasonTryLater, ReasonUnreachable, ReasonHostUnknown:
		return false
	default:
		return !e.silent
	}
}

// OfRecipient reports whether e is about the recipient alone, such as a mistyped address,
// and says nothing about the server.
func (e *Error) OfRecipient() bool { return e.recipient || e.Reason == ReasonRecipientRefused }

// greetingWait is how long a server has for its first word. One that waits for TLS
// says nothing at all.
var greetingWait = 15 * time.Second

// goodbyeWait is how long a server that has taken a mail has for its last word.
var goodbyeWait = 5 * time.Second

// Deliver hands m to s and returns once the server has taken it, or an [Error]. It
// ends with ctx, which should have an end of its own: a server may take minutes.
func Deliver(ctx context.Context, s *Server, m *Message) error {
	if err := s.Validate(); err != nil {
		return err
	}
	if !Sendable(m.To) {
		return &Error{Reason: ReasonRecipientRefused, Err: errNotSendable}
	}
	conf, err := s.tlsConfig()
	if err != nil {
		return err
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", net.JoinHostPort(s.Host, strconv.Itoa(s.Port)))
	if err != nil {
		return dialError(err)
	}
	defer func() { _ = conn.Close() }()
	defer context.AfterFunc(ctx, func() { _ = conn.Close() })() // whatever the exchange waits for
	c, err := s.open(ctx, conn, conf)
	if err != nil {
		return ended(ctx, s.told(err))
	}
	if err := s.exchange(c, m); err != nil {
		return ended(ctx, s.told(err))
	}
	// The mail is taken, whatever the server answers now.
	if conn.SetDeadline(time.Now().Add(goodbyeWait)) == nil {
		_ = c.Quit()
	}
	return nil
}

// told is err with what the server said as one short line, without the password in any
// form it crossed the network in.
func (s *Server) told(err error) error {
	e, is := errors.AsType[*Error](err)
	if !is || e.Said == "" {
		return err
	}
	var secrets []string
	if password := s.Password.Reveal(); password != "" {
		secrets = []string{password, base64.StdEncoding.EncodeToString([]byte(password)), base64.StdEncoding.EncodeToString([]byte("\x00" + s.Username + "\x00" + password))}
	}
	e.Said = textsafe.SanitizeSingleLineBounded(e.Said, maxSaid, secrets...)
	return err
}

var errNotSendable = errors.New("mailsend: not one bare address in ASCII")

// ended is err, or unreachable once ctx has ended, which closed the connection under
// the exchange.
func ended(ctx context.Context, err error) error {
	end := ctx.Err()
	if at, limited := ctx.Deadline(); end == nil && limited && !time.Now().Before(at) {
		end = context.DeadlineExceeded // the connection's own time ran out first, and ctx's timer is late
	}
	if end == nil {
		return err
	}
	return &Error{Reason: ReasonUnreachable, Err: end}
}

func (s *Server) tlsConfig() (*tls.Config, error) {
	conf := &tls.Config{ServerName: s.Host, MinVersion: tls.VersionTLS12}
	if s.Authority == "" {
		return conf, nil
	}
	conf.RootCAs = x509.NewCertPool()
	if !conf.RootCAs.AppendCertsFromPEM([]byte(s.Authority)) {
		return nil, &ServerError{Field: FieldAuthority}
	}
	return conf, nil
}

// open greets the server over conn and answers a client whose connection is
// encrypted as s asks for.
func (s *Server) open(ctx context.Context, conn net.Conn, conf *tls.Config) (*smtp.Client, error) {
	if s.Encryption == TLS {
		secure := tls.Client(conn, conf)
		if err := secure.HandshakeContext(ctx); err != nil {
			return nil, tlsError(err)
		}
		conn = secure
	}
	if err := conn.SetReadDeadline(time.Now().Add(greetingWait)); err != nil {
		return nil, &Error{Reason: ReasonUnreachable, Err: err}
	}
	c, err := smtp.NewClient(conn, s.Host)
	if err != nil {
		if timeout, ok := errors.AsType[net.Error](err); ok && timeout.Timeout() {
			return nil, &Error{Reason: ReasonEncryptionMismatch, Err: err, silent: true}
		}
		return nil, replyError(err, ReasonFailed)
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return nil, &Error{Reason: ReasonUnreachable, Err: err}
	}
	name := s.Greeting
	if name == "" || !validHost(name) {
		name = "localhost"
	}
	if err := c.Hello(name); err != nil {
		return nil, replyError(err, ReasonFailed)
	}
	if s.Encryption != STARTTLS {
		return c, nil
	}
	if offered, _ := c.Extension("STARTTLS"); !offered {
		return nil, &Error{Reason: ReasonEncryptionMismatch, Err: errNotOffered}
	}
	if err := c.StartTLS(conf); err != nil {
		return nil, tlsError(err)
	}
	return c, nil
}

var errNotOffered = errors.New("mailsend: the server does not offer it")

// exchange signs in where s has a name, and hands m over.
func (s *Server) exchange(c *smtp.Client, m *Message) error {
	if s.Username != "" {
		if err := s.signIn(c); err != nil {
			return err
		}
	}
	if err := begin(c, s.From); err != nil {
		return replyError(err, ReasonSenderRefused)
	}
	if err := c.Rcpt(m.To); err != nil {
		return recipientError(err)
	}
	w, err := c.Data()
	if err != nil {
		return replyError(err, ReasonFailed)
	}
	if _, err := w.Write(m.encode(s.From)); err != nil {
		return replyError(err, ReasonFailed)
	}
	if err := w.Close(); err != nil { // the server's word on the mail
		return replyError(err, ReasonFailed)
	}
	return nil
}

// begin is c.Mail without the extensions, which that asks for wherever a server has them.
// The mail is ASCII throughout, and a relay that was asked for SMTPUTF8 gives it to no
// server that lacks it (RFC 6531 §3.5).
func begin(c *smtp.Client, from string) error {
	id, err := c.Text.Cmd("MAIL FROM:<%s>", from)
	if err != nil {
		return err
	}
	c.Text.StartResponse(id)
	defer c.Text.EndResponse(id)
	_, _, err = c.Text.ReadResponse(250)
	return err
}

func (s *Server) signIn(c *smtp.Client) error {
	_, offered := c.Extension("AUTH")
	ways := strings.Fields(strings.ToUpper(offered))
	secret := s.Password.Reveal()
	var auth smtp.Auth
	switch {
	case slices.Contains(ways, "PLAIN"):
		auth = smtp.PlainAuth("", s.Username, secret, s.Host)
	case slices.Contains(ways, "LOGIN"):
		auth = &loginAuth{username: s.Username, password: secret}
	case slices.Contains(ways, "CRAM-MD5"):
		auth = smtp.CRAMMD5Auth(s.Username, secret)
	default:
		return &Error{Reason: ReasonSignInNotOffered, Err: errNotOffered}
	}
	if err := c.Auth(auth); err != nil {
		return replyError(err, ReasonSignInRefused)
	}
	return nil
}

// loginAuth is the LOGIN mechanism, which many servers offer beside or in place of
// PLAIN (draft-murchison-sasl-login-00) and net/smtp has not.
type loginAuth struct {
	username, password string
	asked              int
}

func (*loginAuth) Start(server *smtp.ServerInfo) (proto string, toServer []byte, err error) {
	if !server.TLS {
		return "", nil, errors.New("mailsend: LOGIN over a connection in clear")
	}
	return "LOGIN", nil, nil
}

// Next answers the server's two questions in their order, since servers word them
// differently.
func (a *loginAuth) Next(_ []byte, more bool) ([]byte, error) {
	if !more {
		return nil, nil
	}
	a.asked++
	switch a.asked {
	case 1:
		return []byte(a.username), nil
	case 2:
		return []byte(a.password), nil
	default:
		return nil, errors.New("mailsend: a third question of LOGIN")
	}
}

func dialError(err error) error {
	if d, ok := errors.AsType[*net.DNSError](err); ok && d.IsNotFound {
		return &Error{Reason: ReasonHostUnknown, Err: err}
	}
	return &Error{Reason: ReasonUnreachable, Err: err}
}

// tlsError tells a certificate nobody trusts from a server that does not speak TLS.
func tlsError(err error) error {
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return &Error{Reason: ReasonCertificate, Err: err}
	}
	if _, ok := errors.AsType[*textproto.Error](err); ok { // STARTTLS itself was refused
		return replyError(err, ReasonEncryptionMismatch)
	}
	if t, ok := errors.AsType[net.Error](err); ok && t.Timeout() || broken(err) {
		return &Error{Reason: ReasonUnreachable, Err: err}
	}
	return &Error{Reason: ReasonEncryptionMismatch, Err: err}
}

// broken reports whether the other side closed the connection, as one that starts anew.
func broken(err error) bool {
	return errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}

// replyError is err with what the server answered: refused where it is a refusal for
// good (RFC 5321 §4.2.1), try_later for one of now, and unreachable where the
// connection broke.
func replyError(err error, refused Reason) *Error {
	said, ok := errors.AsType[*textproto.Error](err)
	if !ok {
		return &Error{Reason: ReasonUnreachable, Err: err}
	}
	e := &Error{Reason: refused, Reply: said.Code, Said: said.Msg}
	text := strings.ToLower(said.Msg)
	switch {
	case said.Code == 530 && strings.Contains(text, "starttls"): // RFC 3207 §4
		e.Reason = ReasonEncryptionMismatch
	case said.Code == 530: // authentication required (RFC 4954 §6)
		e.Reason = ReasonRelayRefused
	case said.Code >= 400 && said.Code < 500:
		e.Reason = ReasonTryLater
	}
	return e
}

// recipientError is err, an answer to RCPT, where a server also says what it has against
// the app or the sender: Postfix and others wait with that until then.
func recipientError(err error) *Error {
	e := replyError(err, ReasonRecipientRefused)
	text := strings.ToLower(e.Said)
	about := ReasonRecipientRefused
	switch {
	case strings.Contains(text, "relay"): // "Relay access denied", "Unable to relay"
		about = ReasonRelayRefused
	case strings.Contains(text, ".1.7 "), strings.Contains(text, ".1.8 "), strings.Contains(text, "sender"): // RFC 3463's codes for a bad sender
		about = ReasonSenderRefused
	}
	if e.Reason == ReasonRecipientRefused {
		e.Reason = about
	}
	e.recipient = about == ReasonRecipientRefused && (e.Reason == about || e.Reason == ReasonTryLater)
	return e
}

const maxSaid = 300

// oneLine refuses a text with a line break or another control character, which could
// end a command or a header and begin one of its own.
func oneLine(s string) error {
	if strings.ContainsFunc(s, func(c rune) bool { return c < ' ' || c == 0x7f }) {
		return fmt.Errorf("mailsend: a control character in %d bytes", len(s))
	}
	return nil
}
