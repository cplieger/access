package printcheck

import (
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

func TestScan(t *testing.T) {
	t.Parallel()
	t.Run("check", func(t *testing.T) {
		t.Parallel()
		var s Scan
		s.Add("a password", `pa"ss<&>`)
		s.Add("an empty secret", "")
		s.Code("123456")
		s.Read("a record", `msg=x password="pa\"ss<&>"`, `{"password":"pa\"ss\u003c\u0026\u003e"}`)
		s.Read("a timestamp", "time=2026-12-02T12:34:56.1234567 id=1123456")
		s.Read("an error", "code 123456 refused", "code=123456")
		r := &reports{TB: t}
		s.Check(r)
		want := []string{
			`a record holds a password: msg=x password="pa\"ss<&>"`,
			`a record holds a password: {"password":"pa\"ss\u003c\u0026\u003e"}`,
			"an error holds the code 123456: code 123456 refused",
			"an error holds the code 123456: code=123456",
		}
		if !slices.Equal(r.got, want) {
			t.Errorf("Check reported\n%q\nwant\n%q", r.got, want)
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
