package access

import (
	"errors"
	"math"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// FuzzNormalizeDisplayName_idempotent checks, on any input and limit, the
// refusal each sentinel names and the properties RFC 8266 gives an enforced
// nickname: it is stable under enforcement (RFC 8266 §2.1), mapped (§2.1 rules
// 2 and 4) and free of the code points RFC 8264's FreeformClass disallows.
func FuzzNormalizeDisplayName_idempotent(f *testing.F) {
	for _, s := range []string{
		"", "   ", "\u3000", "  Authelia  ", "Auth  elia", "Auth\u00a0elia", "Auth\xffelia",
		"Auth\u202eelia", "Auth\nelia", "Alice \u2764\ufe0f", "\U0001F468\u200D\U0001F469",
		"\u0915\u094d\u200d\u0937", "\uff26\uff55\uff4c\uff4c", "Ana\u0301", "\u00a8",
		"x \u00a8", "Richard \u2163", "\u03d4", strings.Repeat("e\u0301", 65),
	} {
		f.Add(s, uint8(64))
	}
	f.Fuzz(func(t *testing.T, name string, limit uint8) {
		got, err := NormalizeDisplayName(name, int(limit))
		spacesOnly := strings.TrimFunc(name, isSpaceSeparator) == ""
		switch {
		case spacesOnly != errors.Is(err, ErrDisplayNameEmpty):
			t.Fatalf("NormalizeDisplayName(%+q) error = %v; the input is spaces only: %v", name, err, spacesOnly)
		case errors.Is(err, ErrDisplayNameEmpty), errors.Is(err, ErrDisplayNameInvalid):
			return
		case errors.Is(err, ErrDisplayNameTooLong):
			if long, err := NormalizeDisplayName(name, math.MaxInt); err != nil || utf8.RuneCountInString(long) <= int(limit) {
				t.Fatalf("NormalizeDisplayName(%+q, %d) = ErrDisplayNameTooLong, but its form %+q, %v fits", name, limit, long, err)
			}
			return
		case err != nil:
			t.Fatalf("NormalizeDisplayName(%+q) error = %v, want one of the three sentinels", name, err)
		}
		if got == "" || utf8.RuneCountInString(got) > int(limit) || !utf8.ValidString(got) {
			t.Fatalf("NormalizeDisplayName(%+q, %d) = %+q: empty, invalid or over the limit", name, limit, got)
		}
		if again, err := NormalizeDisplayName(got, int(limit)); err != nil || again != got {
			t.Fatalf("NormalizeDisplayName(%+q) = %+q, then %+q, %v; want it stable", name, got, again, err)
		}
		if !norm.NFKC.IsNormalString(got) {
			t.Fatalf("NormalizeDisplayName(%+q) = %+q, not in NFKC (RFC 8266 §2.1 rule 4)", name, got)
		}
		if strings.HasPrefix(got, " ") || strings.HasSuffix(got, " ") || strings.Contains(got, "  ") {
			t.Fatalf("NormalizeDisplayName(%+q) = %+q, spaces not mapped (RFC 8266 §2.1 rule 2)", name, got)
		}
		for _, r := range got {
			if disallowedInNickname(r) {
				t.Fatalf("NormalizeDisplayName(%+q) = %+q, holds %U", name, got, r)
			}
		}
	})
}

func isSpaceSeparator(r rune) bool { return unicode.Is(unicode.Zs, r) }

// disallowedInNickname reports a code point no enforced nickname holds: a
// non-ASCII space (RFC 8266 §2.1 rule 2a), a control (RFC 8264 §9.12), a
// variation selector, default-ignorable or noncharacter (RFC 8264 §9.13), or a
// format, private-use or separator code point (RFC 8264 §8, no valid
// category). The join controls are the exception RFC 8264 §9.8 makes.
func disallowedInNickname(r rune) bool {
	switch {
	case r == '\u200c' || r == '\u200d':
		return false
	case r != ' ' && unicode.Is(unicode.Zs, r):
		return true
	}
	return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Zl, unicode.Zp,
		unicode.Variation_Selector, unicode.Other_Default_Ignorable_Code_Point, unicode.Noncharacter_Code_Point)
}
