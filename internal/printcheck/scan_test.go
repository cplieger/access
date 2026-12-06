package printcheck

import (
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"log/slog"
	"slices"
	"strings"
	"testing"

	"github.com/cplieger/access/internal/capture"
)

// reports is a testing.TB recording what Check reports.
type reports struct {
	testing.TB
	got []string
}

func (r *reports) Errorf(format string, args ...any) {
	r.got = append(r.got, fmt.Sprintf(format, args...))
}

// resolved is a slog.LogValuer whose value a handler shows only once it
// resolves it.
type resolved struct{}

func (resolved) LogValue() slog.Value { return slog.StringValue("pa\"ss<&>") }

// TestScan: a report names the sink and the secret's label and never
// prints the secret (OWASP Logging Cheat Sheet, "Data to exclude", applied
// to the test's own output), and a code matches in clear, hex (RFC 4648
// §8), base64 at any offset (RFC 4648 §4 and §5) and percent-encoded
// (RFC 3986 §2.1), never as its HMAC pad form.
func TestScan(t *testing.T) {
	t.Parallel()
	t.Run("check", func(t *testing.T) {
		t.Parallel()
		var s Scan
		s.Add("a password", `pa"ss<&>`)
		s.Add("an empty secret", "")
		s.Code("the code", "123456")
		s.Read("a record", `msg=x password="pa\"ss<&>"`, `{"password":"pa\"ss\u003c\u0026\u003e"}`)
		s.Read("a timestamp", "time=2026-12-02T12:34:56.1234567 id=1123456 pad=mnohij")
		s.Read("an error", "code 123456 refused", "code=123456")
		s.Read("an encoded code",
			base64.StdEncoding.EncodeToString([]byte("123456")),
			"t="+base64.RawURLEncoding.EncodeToString([]byte("x123456")),
			base64.StdEncoding.EncodeToString([]byte("code:123456!")),
			"hex="+hex.EncodeToString([]byte("123456")),
			"q=%31%32%33%34%35%36")
		r := &reports{TB: t}
		s.Check(r)
		want := []string{
			"a record 0 holds a password",
			"a record 1 holds a password",
			"an error 0 holds the code",
			"an error 1 holds the code",
			"an encoded code 0 holds the code",
			"an encoded code 1 holds the code",
			"an encoded code 2 holds the code",
			"an encoded code 3 holds the code",
			"an encoded code 4 holds the code",
		}
		if !slices.Equal(r.got, want) {
			t.Errorf("Check reported\n%q\nwant\n%q", r.got, want)
		}
		for _, line := range r.got {
			if Leak(line, `pa"ss<&>`) || strings.Contains(line, "123456") {
				t.Errorf("report %q prints the secret it found", line)
			}
		}
	})
	t.Run("records", func(t *testing.T) {
		t.Parallel()
		logger, rec := capture.New()
		logger.With("user_id", 7).WithGroup("g").Debug("account: refused", "v", resolved{})
		got := Records(t, rec)
		if len(got) != 2 || !strings.Contains(got[0], `user_id=7 g.v="pa\"ss<&>"`) || !strings.Contains(got[1], `"user_id":7,"g":{"v":"pa\"ss<&>"}`) {
			t.Errorf("Records = %q, want the record as text and JSON, the value resolved", got)
		}
	})
}
