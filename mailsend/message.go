package mailsend

import (
	"bytes"
	"crypto/rand"
	"mime"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
)

// Message is one mail to one person, plain text alone.
type Message struct {
	Date time.Time
	// App is the name beside the sender's address, "Notes".
	App     string
	To      string
	Subject string
	Text    string
}

// encode is m as it goes over the wire (RFC 5322, RFC 2045). A line break in the
// subject or the app's name cannot begin a header of its own, since both are encoded.
func (m *Message) encode(from string) []byte {
	var b bytes.Buffer
	head := func(name, value string) { b.WriteString(name + ": " + value + "\r\n") }
	head("From", (&mail.Address{Name: m.App, Address: from}).String())
	head("To", (&mail.Address{Address: m.To}).String())
	head("Subject", mime.QEncoding.Encode("utf-8", m.Subject))
	head("Date", m.Date.Format(time.RFC1123Z))
	head("Message-ID", "<"+strings.ToLower(rand.Text())+"@"+from[strings.LastIndexByte(from, '@')+1:]+">")
	head("Auto-Submitted", "auto-generated") // RFC 3834 §5: no automatic answers, please
	head("MIME-Version", "1.0")
	head("Content-Type", "text/plain; charset=utf-8")
	head("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	w := quotedprintable.NewWriter(&b)
	_, _ = w.Write([]byte(strings.ReplaceAll(strings.ReplaceAll(m.Text, "\r\n", "\n"), "\n", "\r\n"))) // a buffer takes everything
	_ = w.Close()
	return b.Bytes()
}
