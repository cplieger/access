package capture

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/go/masked/maskedtest"
)

// Scan holds the dummy secrets a test used and the texts it read (log
// records, error texts, events, stored entries), and reports every text
// holding a secret in a form maskedtest.Leak names, or a code in a form Code
// names. A report names the text's sink and the secret's label, never either
// text, so a failure prints no secret. The zero value is ready.
type Scan struct {
	secrets map[string]string // the secret's text to its label
	codes   map[string]code   // the code's text to its label and forms
	texts   []scanned
}

type code struct {
	clear *regexp.Regexp
	label string
	forms []string
}

type scanned struct {
	what, text string
}

// Add records secret under label; an empty secret is ignored.
func (s *Scan) Add(label, secret string) {
	if secret == "" {
		return
	}
	if s.secrets == nil {
		s.secrets = map[string]string{}
	}
	s.secrets[secret] = label
}

// Code records a one-time code under label. Its digits match in clear
// only between non-digits, so a longer number holding them does not; its
// other forms are hex, base64 and every byte percent-encoded
// (RFC 3986 §2.1), escaping being a no-op on digits. maskedtest.Leak's HMAC
// pad forms are left out: a code is no key, and its digits XOR 0x5c are
// lowercase letters any text may hold.
func (s *Scan) Code(label, c string) {
	if s.codes == nil {
		s.codes = map[string]code{}
	}
	var upper, lower strings.Builder
	for _, b := range []byte(c) {
		fmt.Fprintf(&upper, "%%%02X", b)
		fmt.Fprintf(&lower, "%%%02x", b)
	}
	h := hex.EncodeToString([]byte(c))
	s.codes[c] = code{
		clear: regexp.MustCompile(`(^|\D)` + regexp.QuoteMeta(c) + `(\D|$)`),
		label: label,
		forms: append(base64Runs(c), h, strings.ToUpper(h), upper.String(), lower.String()),
	}
}

// base64Runs returns every run of base64 characters, standard and URL
// alphabets, that text alone determines at each of the three byte offsets
// it can start at inside a longer encoded value (RFC 4648 §4 and §5).
func base64Runs(text string) []string {
	var out []string
	for _, enc := range []*base64.Encoding{base64.RawStdEncoding, base64.RawURLEncoding} {
		for offset := range 3 {
			encoded := enc.EncodeToString(append(make([]byte, offset), text...))
			// A character covers 6 bits: skip those that hold a prefix bit and
			// stop before the one that would hold a bit of what follows text.
			start, end := (8*offset+5)/6, 8*(offset+len(text))/6
			if start < end {
				out = append(out, encoded[start:end])
			}
		}
	}
	return out
}

func (c *code) in(text string) bool {
	return c.clear.MatchString(text) || slices.ContainsFunc(c.forms, func(f string) bool { return strings.Contains(text, f) })
}

// Read records texts, named by what in a failure.
func (s *Scan) Read(what string, texts ...string) {
	for _, text := range texts {
		s.texts = append(s.texts, scanned{what: what, text: text})
	}
}

// Check fails tb once for each text and secret or code it holds, naming
// the text by its sink and its index among the texts read for that sink.
func (s *Scan) Check(tb testing.TB) {
	tb.Helper()
	read := map[string]int{}
	for _, x := range s.texts {
		n := read[x.what]
		read[x.what]++
		for _, secret := range slices.Sorted(maps.Keys(s.secrets)) {
			if maskedtest.Leak(x.text, secret) {
				tb.Errorf("%s %d holds %s", x.what, n, s.secrets[secret])
			}
		}
		for _, c := range slices.Sorted(maps.Keys(s.codes)) {
			if cd := s.codes[c]; cd.in(x.text) {
				tb.Errorf("%s %d holds %s", x.what, n, cd.label)
			}
		}
	}
}

// Records is every record of recs as slog's text and JSON handlers write
// it, so each attribute's LogValue resolves as an app's handler would.
func Records(tb testing.TB, recs ...*Recorder) []string {
	tb.Helper()
	var out []string
	for _, rec := range recs {
		records := rec.Records("")
		for i := range records {
			var text, js bytes.Buffer
			if err := slog.NewTextHandler(&text, nil).Handle(tb.Context(), records[i]); err != nil {
				tb.Fatalf("text handler: %v", err)
			}
			if err := slog.NewJSONHandler(&js, nil).Handle(tb.Context(), records[i]); err != nil {
				tb.Fatalf("JSON handler: %v", err)
			}
			out = append(out, text.String(), js.String())
		}
	}
	return out
}

// JSON is v marshalled, for a scan of a value's JSON form.
func JSON(tb testing.TB, v any) string {
	tb.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		tb.Fatalf("json.Marshal: %v", err)
	}
	return string(b)
}

// Tampered is v with its middle byte replaced by another letter, so a
// sealed, signed or checksummed value no longer opens while most of its
// text stays as it was.
func Tampered(v string) string {
	b := []byte(v)
	i := len(b) / 2
	if b[i] == 'A' {
		b[i] = 'B'
	} else {
		b[i] = 'A'
	}
	return string(b)
}
