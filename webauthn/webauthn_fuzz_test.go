package webauthn

import (
	"bytes"
	"context"
	"errors"
	"io"
	"regexp"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/urlform"
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// FuzzFormatAAGUID pins two invariants of formatAAGUID: a 16-byte input always
// formats to a canonical lowercase UUID that parses back to the original bytes,
// and any other length yields the empty string.
func FuzzFormatAAGUID(f *testing.F) {
	f.Add([]byte{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15})
	f.Add([]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff})
	f.Add([]byte{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Add([]byte{1, 2, 3})
	f.Add(make([]byte, 17))

	f.Fuzz(func(t *testing.T, input []byte) {
		result := formatAAGUID(input)

		if len(input) != 16 {
			if result != "" {
				t.Fatalf("formatAAGUID(%d-byte input) = %q, want empty string", len(input), result)
			}
			return
		}

		if !uuidRe.MatchString(result) {
			t.Fatalf("formatAAGUID(% x) = %q, want canonical UUID format", input, result)
		}
		if got := parseAAGUID(result); !bytes.Equal(got, input) {
			t.Fatalf("parseAAGUID(formatAAGUID(% x)) = % x, want round-trip to original", input, got)
		}
	})
}

// countingReader serves body and counts the bytes a reader of it consumed.
type countingReader struct {
	body []byte
	read int
}

func (c *countingReader) Read(p []byte) (int, error) {
	if c.read == len(c.body) {
		return 0, io.EOF
	}
	n := copy(p, c.body[c.read:])
	c.read += n
	return n, nil
}

// FuzzWebAuthnFinishBody: a body of any size up to 1 MiB is parsed or, past
// access.MaxPasskeyResponseBytes, refused with
// access.ErrPasskeyResponseTooLarge, and neither Finish leg ever reads more
// than access.MaxPasskeyResponseBytes+1 bytes of it. The body is seed repeated
// to size bytes, so a short seed reaches every length.
func FuzzWebAuthnFinishBody(f *testing.F) {
	f.Add([]byte(`{"id":"AQID","rawId":"AQID","type":"public-key","response":{}}`), uint32(60))
	f.Add([]byte("x"), uint32(access.MaxPasskeyResponseBytes))
	f.Add([]byte("x"), uint32(access.MaxPasskeyResponseBytes+1))
	f.Add([]byte(" "), uint32(1<<20))
	f.Add([]byte{}, uint32(0))

	rp, err := New(RPConfig{ID: "example.com", DisplayName: "Example"})
	if err != nil {
		f.Fatal(err)
	}
	origin, err := urlform.ParseOrigin("https://example.com")
	if err != nil {
		f.Fatal(err)
	}
	ops, now := testSet(f, rp), time.Now()
	user := &access.User{ID: 7, Username: "alex", WebAuthnHandle: access.GenerateWebAuthnHandle()}
	_, registration, err := ops.BeginRegistration(user, nil, origin, now)
	if err != nil {
		f.Fatal(err)
	}
	_, login, err := beginLogin(f, ops, origin, now)
	if err != nil {
		f.Fatal(err)
	}
	none := func(context.Context, []byte, []byte) (*access.User, access.PasskeyCredential, bool, error) {
		return nil, access.PasskeyCredential{}, false, nil
	}

	f.Fuzz(func(t *testing.T, seed []byte, size uint32) {
		size %= 1<<20 + 1
		if len(seed) == 0 {
			seed = []byte{'{'}
		}
		body := bytes.Repeat(seed, int(size)/len(seed)+1)[:size]
		legs := map[string]func(io.Reader) error{
			"FinishRegistration": func(r io.Reader) error {
				_, err := ops.FinishRegistration(user, registration, r, now)
				return err
			},
			"FinishAssertion": func(r io.Reader) error {
				_, err := ops.FinishAssertion(t.Context(), login, r, none, now)
				return err
			},
		}
		for name, leg := range legs {
			r := &countingReader{body: body}
			err := leg(r)
			if r.read > access.MaxPasskeyResponseBytes+1 {
				t.Errorf("%s read %d bytes of a %d-byte body, want at most %d", name, r.read, size, access.MaxPasskeyResponseBytes+1)
			}
			if tooLarge := errors.Is(err, access.ErrPasskeyResponseTooLarge); tooLarge != (size > access.MaxPasskeyResponseBytes) {
				t.Errorf("%s(%d-byte body) error = %v, want access.ErrPasskeyResponseTooLarge exactly when over %d", name, size, err, access.MaxPasskeyResponseBytes)
			}
		}
	})
}
