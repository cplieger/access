package printcheck

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"regexp"
	"testing"

	"github.com/cplieger/access/internal/capture"
)

// Scan holds the dummy secrets a test used and the texts it read (log
// records, error texts, events), and reports every text holding a secret
// in a form Leak names. The zero value is ready.
type Scan struct {
	secrets map[string]string // the secret's text to its label
	codes   map[string]*regexp.Regexp
	texts   []scanned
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

// Code records a one-time code, matched as is between non-digits: Leak's
// encodings of six digits are short enough to match by chance.
func (s *Scan) Code(code string) {
	if s.codes == nil {
		s.codes = map[string]*regexp.Regexp{}
	}
	s.codes[code] = regexp.MustCompile(`(^|\D)` + regexp.QuoteMeta(code) + `(\D|$)`)
}

// Read records texts, named by what in a failure.
func (s *Scan) Read(what string, texts ...string) {
	for _, text := range texts {
		s.texts = append(s.texts, scanned{what: what, text: text})
	}
}

// Check fails tb once for each text and secret or code it holds.
func (s *Scan) Check(tb testing.TB) {
	tb.Helper()
	for _, x := range s.texts {
		for secret, label := range s.secrets {
			if Leak(x.text, secret) {
				tb.Errorf("%s holds %s: %s", x.what, label, x.text)
			}
		}
		for code, re := range s.codes {
			if re.MatchString(x.text) {
				tb.Errorf("%s holds the code %s: %s", x.what, code, x.text)
			}
		}
	}
}

// Records is every record of recs as slog's text and JSON handlers write
// it, so each attribute's LogValue resolves as an app's handler would.
func Records(tb testing.TB, recs ...*capture.Recorder) []string {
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
