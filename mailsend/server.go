package mailsend

import (
	"crypto/x509"
	"net/mail"
	"net/netip"
	"strings"

	"github.com/cplieger/go/core/masked"
)

// Encryption is how the connection to a mail server is protected.
type Encryption string

// The encryptions.
const (
	// TLS encrypts from the first byte, usually at port 465 (RFC 8314 §3.3).
	TLS Encryption = "tls"
	// STARTTLS begins in clear and changes over before anything is said, usually at
	// port 587 (RFC 3207). A server that does not offer it gets nothing.
	STARTTLS Encryption = "starttls"
	// None sends everything in clear, for a relay on the same machine or at home.
	None Encryption = "none"
)

// Server is a mail server and how the app signs in there.
type Server struct {
	Host       string
	Encryption Encryption
	// Username and Password are empty for a server that asks for none.
	Username string
	Password masked.Secret
	// From is the address the mails come from, such as notes@example.org.
	From string
	// Authority is the certificate, as PEM, of an authority of one's own that has
	// signed the server's. Empty means the ones the system trusts.
	Authority string
	// Greeting is the name the app gives itself there, the host of its own address.
	// Empty means localhost, which some servers do not take.
	Greeting string
	Port     int
}

// Field is a field of a [Server] that Validate refuses.
type Field string

// The fields.
const (
	FieldHost       Field = "host"
	FieldPort       Field = "port"
	FieldEncryption Field = "encryption"
	FieldUsername   Field = "username"
	FieldPassword   Field = "password"
	FieldFrom       Field = "from"
	FieldAuthority  Field = "authority"
)

// ServerError is Validate's refusal of one field.
type ServerError struct {
	Field Field
	// NeedsEncryption marks a password that would cross the network in clear.
	NeedsEncryption bool
}

func (e *ServerError) Error() string {
	if e.NeedsEncryption {
		return "mailsend: Server.Password would be sent in clear"
	}
	return "mailsend: Server." + string(e.Field) + " is not valid"
}

// Validate refuses the first field a mail cannot be sent with. It asks nobody.
func (s *Server) Validate() error {
	refuse := func(f Field) error { return &ServerError{Field: f} }
	switch {
	case !validHost(s.Host):
		return refuse(FieldHost)
	case s.Port < 1 || s.Port > 65535:
		return refuse(FieldPort)
	case s.Encryption != TLS && s.Encryption != STARTTLS && s.Encryption != None:
		return refuse(FieldEncryption)
	case oneLine(s.Username) != nil:
		return refuse(FieldUsername)
	case !s.Password.IsZero() && s.Encryption == None:
		return &ServerError{Field: FieldPassword, NeedsEncryption: true}
	case s.Password.IsZero() != (s.Username == ""), oneLine(s.Password.Reveal()) != nil:
		return refuse(FieldPassword)
	case !validAddress(s.From):
		return refuse(FieldFrom)
	case s.Authority != "" && (s.Encryption == None || !x509.NewCertPool().AppendCertsFromPEM([]byte(s.Authority))):
		return refuse(FieldAuthority)
	}
	return nil
}

// validHost reports whether h is an IP address or a name of letters, digits, dots,
// hyphens and underscores, which the names of containers have.
func validHost(h string) bool {
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	return h != "" && len(h) <= 253 && !strings.HasPrefix(h, ".") && !strings.Contains(h, "..") && !strings.ContainsFunc(h, func(c rune) bool {
		return (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && !strings.ContainsRune(".-_", c)
	})
}

// validAddress reports whether a is one mail address, bare, whose part before the @
// is ASCII: a server without SMTPUTF8 takes no other (RFC 6531).
func validAddress(a string) bool {
	p, err := mail.ParseAddress(a)
	return err == nil && p.Address == a && p.Name == "" && len(a) <= maxAddress && oneLine(a) == nil && !strings.ContainsFunc(a, func(c rune) bool { return c > '~' || c < '!' })
}

// maxAddress is the longest address SMTP carries (RFC 5321 §4.5.3.1.3).
const maxAddress = 254

// Sendable reports whether a mail can go to address: one bare address with nothing
// but ASCII in it.
func Sendable(address string) bool { return validAddress(address) }
