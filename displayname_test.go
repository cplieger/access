package access

import (
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"golang.org/x/text/secure/precis"
)

// TestNormalizeDisplayName checks RFC 8266 §2.3 enforcement of the Nickname
// profile over RFC 8264's FreeformClass; each row names the rule it checks.
func TestNormalizeDisplayName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr error
	}{
		{name: "RFC 8266 §2.3 empty is refused", in: "", wantErr: ErrDisplayNameEmpty},
		{name: "RFC 8266 §2.1 rule 2b spaces only map to empty", in: "   ", wantErr: ErrDisplayNameEmpty},
		{name: "RFC 8266 §2.1 rule 2a an ideographic space alone maps to empty", in: "\u3000", wantErr: ErrDisplayNameEmpty},

		{name: "RFC 3629 §3 invalid UTF-8 is refused", in: "Auth\xffelia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.13 zero width space U+200B", in: "Auth\u200belia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.13 byte order mark U+FEFF", in: "Auth\ufeffelia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.13 tag character U+E0041", in: "Auth\U000E0041elia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.13 bidi override U+202E", in: "Auth\u202eelia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.12 line feed", in: "Auth\nelia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.12 tab", in: "Auth\telia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §8 private use U+E000 is in no valid category", in: "Auth\ue000elia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §8 line separator U+2028 is in no valid category", in: "Auth\u2028elia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.8 zero width joiner between Latin letters", in: "Auth\u200delia", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.13 variation selector U+FE0F in a heart emoji", in: "Alice \u2764\ufe0f", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.13 variation selector in the rainbow flag", in: "\U0001F3F3\uFE0F\u200D\U0001F308", wantErr: ErrDisplayNameInvalid},
		{name: "RFC 8264 §9.8 joiners between the emoji of a family", in: "\U0001F468\u200D\U0001F469\u200D\U0001F467", wantErr: ErrDisplayNameInvalid},

		{name: "RFC 8266 §2.1 rule 2b leading and trailing spaces are removed", in: "  Authelia  ", want: "Authelia"},
		{name: "RFC 8266 §2.1 rule 2b a trailing space is removed, not refused (RFC 8266 §4)", in: "admin ", want: "admin"},
		{name: "RFC 8266 §2.1 rule 2c interior spaces collapse to one", in: "Auth  elia", want: "Auth elia"},
		{name: "RFC 8266 §2.1 rule 2a a no-break space maps to U+0020", in: "Auth\u00a0elia", want: "Auth elia"},
		{name: "RFC 8266 §2.1 rule 4 NFKC folds fullwidth letters", in: "\uff26\uff55\uff4c\uff4c", want: "Full"},
		{name: "RFC 8266 §2.1 rule 4 NFKC composes a combining accent", in: "Ana\u0301", want: "An\u00e1"},

		{name: "RFC 8264 §4.3.1 Latin letters", in: "Authelia", want: "Authelia"},
		{name: "RFC 8264 §4.3.1 Latin letters and spaces", in: "Microsoft Entra ID", want: "Microsoft Entra ID"},
		{name: "RFC 8264 §4.3.1 a precomposed letter", in: "Zo\u00eb", want: "Zo\u00eb"},
		{name: "RFC 8264 §4.3.1 Cyrillic", in: "\u041a\u0435\u0439\u043a\u043b\u043e\u043a", want: "\u041a\u0435\u0439\u043a\u043b\u043e\u043a"},
		{name: "RFC 8264 §4.3.1 Han", in: "\u8a8d\u8a3c", want: "\u8a8d\u8a3c"},
		{name: "RFC 8264 §9.15 an emoji is a symbol", in: "Alice \U0001F600", want: "Alice \U0001F600"},
		{name: "RFC 8264 §9.15 a heart without a variation selector", in: "Alice \u2764", want: "Alice \u2764"},
		{name: "RFC 8264 §9.15 a skin tone modifier is a symbol", in: "\U0001F44D\U0001F3FD", want: "\U0001F44D\U0001F3FD"},
		{name: "RFC 8264 §9.8 a joiner after a virama passes RFC 5892 Appendix A.2", in: "\u0915\u094d\u200d\u0937", want: "\u0915\u094d\u200d\u0937"},
		{name: "RFC 8264 §4.3.1 letters digits and spaces", in: "Yubikey 5C NFC", want: "Yubikey 5C NFC"},
		{name: "RFC 8264 §9.11 printable ASCII punctuation", in: "iPhone (Alice)", want: "iPhone (Alice)"},
		{name: "RFC 8266 §2.3 enforcement keeps case", in: "StPeter", want: "StPeter"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeDisplayName(tt.in, 64)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Errorf("NormalizeDisplayName(%+q, 64) error = %v, want %v", tt.in, err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("NormalizeDisplayName(%+q, 64) = %+q, want %+q", tt.in, got, tt.want)
			}
		})
	}
}

// TestNormalizeDisplayNameRFC8266Examples runs RFC 8266 §3 Table 1, legal
// nicknames with their comparison output. Enforcement (RFC 8266 §2.3) applies
// no case mapping, so each enforced form keeps case, and lower-casing it as
// RFC 8266 §2.1 rule 3 does gives the table's output.
func TestNormalizeDisplayNameRFC8266Examples(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		in         string
		enforced   string
		comparison string
	}{
		{name: "1", in: "Foo", enforced: "Foo", comparison: "foo"},
		{name: "2", in: "foo", enforced: "foo", comparison: "foo"},
		{name: "3", in: "Foo Bar", enforced: "Foo Bar", comparison: "foo bar"},
		{name: "4", in: "foo bar", enforced: "foo bar", comparison: "foo bar"},
		{name: "5", in: "\u03a3", enforced: "\u03a3", comparison: "\u03c3"},
		{name: "6", in: "\u03c3", enforced: "\u03c3", comparison: "\u03c3"},
		{name: "7", in: "\u03c2", enforced: "\u03c2", comparison: "\u03c2"},
		{name: "8", in: "\u03d4", enforced: "\u03ab", comparison: "\u03cb"},
		{name: "9", in: "\u221e", enforced: "\u221e", comparison: "\u221e"},
		{name: "10", in: "Richard \u2163", enforced: "Richard IV", comparison: "richard iv"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeDisplayName(tt.in, 64)
			if err != nil {
				t.Fatalf("NormalizeDisplayName(%+q, 64) error = %v, want nil", tt.in, err)
			}
			if got != tt.enforced {
				t.Errorf("NormalizeDisplayName(%+q, 64) = %+q, want %+q", tt.in, got, tt.enforced)
			}
			if lower := strings.ToLower(got); lower != tt.comparison {
				t.Errorf("lower case of %+q = %+q, want the table's %+q", got, lower, tt.comparison)
			}
		})
	}
}

// TestNormalizeDisplayNameLimit checks the limit RFC 8266 §4 leaves to the
// application, counted in code points of the enforced form.
func TestNormalizeDisplayNameLimit(t *testing.T) {
	t.Parallel()
	composed := strings.Repeat("\u00e9", 64)
	tests := []struct {
		name    string
		in      string
		want    string
		wantErr error
	}{
		{name: "64 Han code points pass", in: strings.Repeat("\u8a8d", 64), want: strings.Repeat("\u8a8d", 64)},
		{name: "65 Han code points are too long", in: strings.Repeat("\u8a8d", 65), wantErr: ErrDisplayNameTooLong},
		{name: "the mapped form is counted", in: "  " + strings.Repeat("e\u0301", 64) + "  ", want: composed},
		{name: "65 composed letters are too long", in: strings.Repeat("e\u0301", 65), wantErr: ErrDisplayNameTooLong},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got, err := NormalizeDisplayName(tt.in, 64)
			if !errors.Is(err, tt.wantErr) || (tt.wantErr == nil && err != nil) {
				t.Errorf("NormalizeDisplayName(%d bytes, 64) error = %v, want %v", len(tt.in), err, tt.wantErr)
			}
			if got != tt.want {
				t.Errorf("NormalizeDisplayName(%d bytes, 64) = %+q, want %+q", len(tt.in), got, tt.want)
			}
		})
	}
}

func TestNormalizeDisplayNameErrorWraps(t *testing.T) {
	t.Parallel()
	const in = "Auth\u202eelia"
	_, cause := precis.Nickname.String(in)
	if cause == nil {
		t.Fatalf("precis.Nickname.String(%+q) error = nil, want the cause to wrap", in)
	}
	_, err := NormalizeDisplayName(in, 64)
	if !errors.Is(err, ErrDisplayNameInvalid) {
		t.Errorf("NormalizeDisplayName(%+q, 64) error = %v, want it to wrap ErrDisplayNameInvalid", in, err)
	}
	if !errors.Is(err, cause) {
		t.Errorf("NormalizeDisplayName(%+q, 64) error = %v, want it to wrap the cause %v", in, err, cause)
	}
}

// TestNormalizeDisplayNamePrecisI18n runs the NicknameCasePreserved vectors of
// precis_i18n, an independent RFC 8266 implementation; the file names its
// commit and the rows it leaves out.
func TestNormalizeDisplayNamePrecisI18n(t *testing.T) {
	t.Parallel()
	raw, err := os.ReadFile("testdata/precis/precis-i18n-nickname.json")
	if err != nil {
		t.Fatalf("read vectors: %v", err)
	}
	var doc struct {
		Cases []struct {
			Input  string  `json:"input"`
			Output *string `json:"output"`
			Error  *string `json:"error"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("decode vectors: %v", err)
	}
	if len(doc.Cases) == 0 {
		t.Fatal("no vectors")
	}
	const limit = 1 << 10
	for _, c := range doc.Cases {
		got, err := NormalizeDisplayName(c.Input, limit)
		switch {
		case c.Error == nil:
			if err != nil || c.Output == nil || got != *c.Output {
				t.Errorf("NormalizeDisplayName(%+q) = %+q, %v; want %+q", c.Input, got, err, deref(c.Output))
			}
		case *c.Error == "DISALLOWED/empty":
			if !errors.Is(err, ErrDisplayNameEmpty) {
				t.Errorf("NormalizeDisplayName(%+q) = %+q, %v; want ErrDisplayNameEmpty", c.Input, got, err)
			}
		default:
			if !errors.Is(err, ErrDisplayNameInvalid) {
				t.Errorf("NormalizeDisplayName(%+q) = %+q, %v; want ErrDisplayNameInvalid (%s)", c.Input, got, err, *c.Error)
			}
		}
	}
}

func deref(s *string) string {
	if s == nil {
		return "<none>"
	}
	return *s
}
