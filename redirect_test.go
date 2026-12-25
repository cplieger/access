package access

import (
	"strings"
	"testing"
)

func TestValidateRedirectURI_table(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		uri  string
		want string
	}{
		{"empty", "", "/"},
		{"root", "/", "/"},
		{"relative path", "/dashboard", "/dashboard"},
		{"two-char path", "/a", "/a"},
		{"absolute http", "http://evil.com", "/"},
		{"protocol-relative", "//evil.com", "/"},
		{"scheme in path", "/foo://bar", "/"},
		{"no leading slash", "evil.com", "/"},
		{"dot segments in fragment kept", "/settings#/../../admin", "/settings#/../../admin"},
		{"CR after fragment", "/#/../\r/evil.com", "/"},
		{"NUL in path", "/a\x00", "/"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ValidateRedirectURI(tt.uri); got != tt.want {
				t.Errorf("ValidateRedirectURI(%q) = %q, want %q", tt.uri, got, tt.want)
			}
		})
	}
}

func TestValidateRedirectURILength(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		n    int
		want bool
	}{
		{"2048 bytes accepted", 2048, true},
		{"2049 bytes refused", 2049, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			uri := "/" + strings.Repeat("a", tt.n-1)
			want := "/"
			if tt.want {
				want = uri
			}
			if got := ValidateRedirectURI(uri); got != want {
				t.Errorf("ValidateRedirectURI(%d-byte path) = %d bytes, want %d", tt.n, len(got), len(want))
			}
		})
	}
}

func TestValidateRedirectURI_rejects_backslash_and_malformed(t *testing.T) {
	t.Parallel()
	// Backslash-bearing and malformed-escape URIs are open-redirect vectors
	// (browsers fold "/\" to "//"); each must collapse to the safe root path.
	for _, tt := range []struct {
		name string
		uri  string
	}{
		{"backslash prefix", "/\\evil.com"},
		{"backslash in path", "/foo\\bar"},
		{"backslash before slash", "/\\/evil.com"},
		{"invalid percent-escape", "/%zz"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := ValidateRedirectURI(tt.uri); got != "/" {
				t.Errorf("ValidateRedirectURI(%q) = %q, want %q", tt.uri, got, "/")
			}
		})
	}
}

func TestValidateRedirectURIRefusesControlBytes(t *testing.T) {
	t.Parallel()
	controls := []byte{0x7f}
	for c := range byte(0x20) {
		controls = append(controls, c)
	}
	for _, c := range controls {
		for _, uri := range []string{"/a" + string(c) + "b", "/a?q=" + string(c), "/a#" + string(c)} {
			if got := ValidateRedirectURI(uri); got != "/" {
				t.Errorf("ValidateRedirectURI(%q) = %q, want %q", uri, got, "/")
			}
		}
	}
	if got := ValidateRedirectURI("/a#b c"); got != "/a#b c" {
		t.Errorf("ValidateRedirectURI(%q) = %q, want it kept", "/a#b c", got)
	}
}

func FuzzValidateRedirectURI(f *testing.F) {
	f.Add("/")
	f.Add("/dashboard")
	f.Add("//evil.com")
	f.Add("https://evil.com")
	f.Add("")
	f.Add("/path?q=1#frag")
	f.Add("javascript:alert(1)")
	f.Add("/\\evil.com")
	f.Add("/path\\to\\file")
	f.Add("/%zz")
	f.Add("/" + strings.Repeat("a", 2048))

	f.Fuzz(func(t *testing.T, uri string) {
		result := ValidateRedirectURI(uri)
		if result == "" {
			t.Error("returned empty string")
		}
		if len(result) > 0 && result[0] != '/' {
			t.Errorf("result %q does not start with /", result)
		}
		if len(result) > 1 && result[1] == '/' {
			t.Errorf("result %q starts with // (open redirect)", result)
		}
		if len(result) > 2048 {
			t.Errorf("result is %d bytes, want at most 2048", len(result))
		}
		// A non-root result is the input accepted unchanged and must never
		// carry an open-redirect vector: no backslash (browsers fold "/\" to
		// "//") and no scheme separator.
		if result != "/" {
			if result != uri {
				t.Errorf("ValidateRedirectURI(%q) = %q, want either \"/\" or the input unchanged", uri, result)
			}
			if strings.Contains(result, "\\") {
				t.Errorf("accepted redirect %q contains a backslash (open-redirect vector)", result)
			}
			if strings.Contains(result, "://") {
				t.Errorf("accepted redirect %q contains a scheme separator", result)
			}
		}
	})
}
