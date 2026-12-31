package webauthn

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/go/core/urlform"
)

// parseAAGUID parses a UUID string into 16 bytes.
func parseAAGUID(s string) []byte {
	u, err := uuid.Parse(s)
	if err != nil {
		return nil
	}
	return u[:]
}

func TestPasskeyFriendlyName(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name     string
		aaguid   string
		want     string
		existing []string
	}{
		{"known", "adce0002-35bc-c60a-648b-0b25f1f05503", "Chrome on Mac", nil},
		{"unknown", "ffffffff-ffff-ffff-ffff-ffffffffffff", "Passkey 1", nil},
		{"dup second", "adce0002-35bc-c60a-648b-0b25f1f05503", "Chrome on Mac 2", []string{"Chrome on Mac"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			aaguid := parseAAGUID(tc.aaguid)
			got := passkeyFriendlyName(aaguid, tc.existing)
			if got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestFormatAAGUID_edge_cases(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		want  string
		input []byte
	}{
		{"nil", "", nil},
		{"empty", "", []byte{}},
		{"too_short", "", []byte{0x01, 0x02}},
		{"too_long", "", make([]byte, 17)},
		{"valid_zeros", "00000000-0000-0000-0000-000000000000", make([]byte, 16)},
		{"valid_known", "adce0002-35bc-c60a-648b-0b25f1f05503", parseAAGUID("adce0002-35bc-c60a-648b-0b25f1f05503")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := formatAAGUID(tt.input)
			if got != tt.want {
				t.Errorf("formatAAGUID(%x) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestNew_valid_config(t *testing.T) {
	wa, err := New(RPConfig{ID: "example.com", DisplayName: "Example", Origins: []string{"https://example.com"}})
	if err != nil {
		t.Fatalf("New error: %v", err)
	}
	if wa == nil {
		t.Fatal("New returned nil")
	}
}

// New rejects an RPConfig with an empty ID at construction, naming the
// field, rather than failing every ceremony on an rpIdHash mismatch.
func TestNew_empty_rp_id_rejected(t *testing.T) {
	t.Parallel()
	wa, err := New(RPConfig{DisplayName: "Example", Origins: []string{"https://example.com"}})
	if err == nil {
		t.Fatal("New(RPConfig{ID: \"\"}) error = nil, want error naming RPConfig.ID")
	}
	if !strings.Contains(err.Error(), "RPConfig.ID") {
		t.Errorf("New(RPConfig{ID: \"\"}) error = %q, want it to name RPConfig.ID", err)
	}
	if wa != nil {
		t.Errorf("New(RPConfig{ID: \"\"}) = %v, want nil", wa)
	}
}

func TestPasskeyFriendlyName_unknown_numbered(t *testing.T) {
	t.Parallel()
	aaguid := parseAAGUID("ffffffff-ffff-ffff-ffff-ffffffffffff")
	got := passkeyFriendlyName(aaguid, []string{"Passkey 1", "Passkey 2"})
	if got != "Passkey 3" {
		t.Errorf("passkeyFriendlyName(unknown, [Passkey 1, Passkey 2]) = %q, want %q", got, "Passkey 3")
	}
}

// TestPasskeyFriendlyName_numbering_gap_no_collision pins the max-suffix fix: the
// numeric suffix is one past the highest existing suffix, not a count of
// matches, so a non-tail deletion that leaves a gap cannot produce a duplicate
// label. The old count-based logic returned "Passkey 2" / "Chrome on Mac 2"
// for the first two cases, colliding with the survivor.
func TestPasskeyFriendlyName_numbering_gap_no_collision(t *testing.T) {
	t.Parallel()
	unknown := parseAAGUID("ffffffff-ffff-ffff-ffff-ffffffffffff")
	chrome := parseAAGUID("adce0002-35bc-c60a-648b-0b25f1f05503") // "Chrome on Mac"
	tests := []struct {
		name     string
		aaguid   []byte
		existing []string
		want     string
	}{
		{"unknown after non-tail delete", unknown, []string{"Passkey 2"}, "Passkey 3"},
		{"known after non-tail delete", chrome, []string{"Chrome on Mac 2"}, "Chrome on Mac 3"},
		{"known bare counts as suffix 1", chrome, []string{"Chrome on Mac", "Chrome on Mac 3"}, "Chrome on Mac 4"},
		{"non-numeric suffix ignored", unknown, []string{"Passkey two"}, "Passkey 1"},
		{"a number nobody counts to", unknown, []string{"Passkey 9223372036854775807", "Passkey 1"}, "Passkey 2"},
		// A known base ("YubiKey 5") that is a space-prefix of another known
		// base ("YubiKey 5 NFC"): an existing "YubiKey 5 NFC" must NOT be
		// counted as a "YubiKey 5" variant, so the first plain YubiKey 5 stays
		// bare instead of becoming "YubiKey 5 1".
		{"known-prefix sibling not counted", parseAAGUID("2fc0579f-8113-47ea-b116-bb5a8db9202a"), []string{"YubiKey 5 NFC"}, "YubiKey 5"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := passkeyFriendlyName(tc.aaguid, tc.existing)
			if got != tc.want {
				t.Errorf("passkeyFriendlyName(%v) = %q, want %q", tc.existing, got, tc.want)
			}
			if slices.Contains(tc.existing, got) {
				t.Errorf("passkeyFriendlyName returned %q, which collides with an existing name", got)
			}
		})
	}
}

// TestPasskeyFriendlyName_single_numbered_entry pins the lower suffix boundary
// of nameSuffix: a sole "base N" entry with N==1 (reached through the numbered
// "base N" parse path, not the bare name==base path) must count as suffix 1, so
// the next generated label is "base 2" and never re-collides with the existing
// "base 1". The existing numbering tests only pair a "base 1" with a higher
// "base 2", where the larger suffix dominates and masks a regression at the
// N==1 boundary.
func TestPasskeyFriendlyName_single_numbered_entry(t *testing.T) {
	t.Parallel()
	unknown := parseAAGUID("ffffffff-ffff-ffff-ffff-ffffffffffff")
	chrome := parseAAGUID("adce0002-35bc-c60a-648b-0b25f1f05503") // "Chrome on Mac"
	tests := []struct {
		name     string
		aaguid   []byte
		existing []string
		want     string
	}{
		{"unknown sole numbered one", unknown, []string{"Passkey 1"}, "Passkey 2"},
		{"known sole numbered one", chrome, []string{"Chrome on Mac 1"}, "Chrome on Mac 2"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got := passkeyFriendlyName(tc.aaguid, tc.existing)
			if got != tc.want {
				t.Errorf("passkeyFriendlyName(%v) = %q, want %q", tc.existing, got, tc.want)
			}
			if slices.Contains(tc.existing, got) {
				t.Errorf("passkeyFriendlyName returned %q, which collides with an existing name", got)
			}
		})
	}
}

// beginFunc begins one kind of ceremony at o through the operation set and
// returns the challenge its options carry and the ceremony it sealed.
type beginFunc func(t *testing.T, o urlform.Origin) (challenge []byte, c wiring.Ceremony, err error)

// begins is every begin of rp's operation set at now, for u and creds (which
// must hold a passkey for the reauthentication).
func begins(t *testing.T, rp *RelyingParty, u *access.User, creds []access.PasskeyCredential, now time.Time) map[string]beginFunc {
	t.Helper()
	set := testSet(t, rp)
	read := func(begin func(urlform.Origin) (json.RawMessage, wiring.Ceremony, error)) beginFunc {
		return func(t *testing.T, o urlform.Origin) ([]byte, wiring.Ceremony, error) {
			t.Helper()
			options, c, err := begin(o)
			if err != nil {
				return nil, c, err
			}
			var dict struct {
				Challenge string `json:"challenge"`
			}
			if err := json.Unmarshal(options, &dict); err != nil {
				t.Fatalf("options %s: %v", options, err)
			}
			challenge, err := base64.RawURLEncoding.Strict().DecodeString(dict.Challenge)
			if err != nil {
				t.Fatalf("challenge %q is not unpadded base64url: %v", dict.Challenge, err)
			}
			return challenge, c, nil
		}
	}
	return map[string]beginFunc{
		"registration": read(func(o urlform.Origin) (json.RawMessage, wiring.Ceremony, error) {
			return set.BeginRegistration(u, creds, o, now)
		}),
		"login": read(func(o urlform.Origin) (json.RawMessage, wiring.Ceremony, error) { return beginLogin(t, set, o, now) }),
		"reauthentication": read(func(o urlform.Origin) (json.RawMessage, wiring.Ceremony, error) {
			return set.BeginReauthentication(u, creds, o, now)
		}),
	}
}

// TestBegin_WebAuthn13_4_3_challenge checks that every begin sends a fresh
// 32-byte challenge (WebAuthn §13.4.3 asks for at least 16 random bytes), the
// one its ceremony verifies, expiring access.PasskeyCeremonyTimeout after the
// now it was handed, and that the ceremony shares no byte with the user or
// the passkeys it was handed, so neither can change it after the begin.
func TestBegin_WebAuthn13_4_3_challenge(t *testing.T) {
	t.Parallel()
	now := time.Date(2001, 2, 3, 4, 5, 6, 0, time.UTC)
	u, creds := optionsUser()
	for name, begin := range begins(t, testRelyingParty(t), u, creds, now) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			first, c, err := begin(t, exampleOrigin(t))
			if err != nil {
				t.Fatalf("Begin: %v", err)
			}
			second, _, err := begin(t, exampleOrigin(t))
			if err != nil {
				t.Fatalf("second Begin: %v", err)
			}
			if len(first) != 32 || len(second) != 32 || bytes.Equal(first, second) {
				t.Errorf("challenges %x and %x, want two different 32-byte challenges", first, second)
			}
			st := opened(c)
			if st == nil || !bytes.Equal(st.challenge, first) {
				t.Fatalf("ceremony %+v, want one verifying the options' challenge %x", st, first)
			}
			if want := now.Add(access.PasskeyCeremonyTimeout); !st.expires.Equal(want) {
				t.Errorf("ceremony expires %v, want %v", st.expires, want)
			}
		})
	}
	t.Run("user_handle_copied", func(t *testing.T) {
		t.Parallel()
		u, creds := optionsUser()
		bs := begins(t, testRelyingParty(t), u, creds, now)
		for _, name := range []string{"registration", "reauthentication"} {
			_, c, err := bs[name](t, exampleOrigin(t))
			st := opened(c)
			if err != nil || st == nil {
				t.Fatalf("%s Begin = %+v, %v; want a ceremony", name, st, err)
			}
			handle := slices.Clone(u.WebAuthnHandle)
			u.WebAuthnHandle[0] ^= 0xff
			if !bytes.Equal(st.userHandle, handle) {
				t.Errorf("%s ceremony's user handle %x moved with the user's, want %x", name, st.userHandle, handle)
			}
			u.WebAuthnHandle[0] ^= 0xff
		}
		_, c, err := bs["reauthentication"](t, exampleOrigin(t))
		if err != nil {
			t.Fatalf("BeginReauthentication: %v", err)
		}
		creds[0].CredentialID[0] ^= 0xff
		if st := opened(c); len(st.allowed) != 2 || !bytes.Equal(st.allowed[0], []byte{1, 2, 3}) {
			t.Errorf("reauthentication ceremony's allowed IDs %x moved with the user's passkeys, want 010203 first", st.allowed)
		}
	})
}

// TestBeginReauthentication_WebAuthn5_5_noPasskeys checks that a user holding
// no passkey cannot begin a reauthentication: its allowCredentials would be
// empty, which WebAuthn §5.5 reads as a discoverable ceremony any credential
// answers.
func TestBeginReauthentication_WebAuthn5_5_noPasskeys(t *testing.T) {
	t.Parallel()
	u, _ := optionsUser()
	options, c, err := testSet(t, testRelyingParty(t)).BeginReauthentication(u, nil, exampleOrigin(t), time.Now())
	if !errors.Is(err, errNoPasskeys) || options != nil || c != (wiring.Ceremony{}) {
		t.Errorf("BeginReauthentication(no passkeys) = %s, %+v, %v; want errNoPasskeys and no ceremony", options, c, err)
	}
}

// TestBegin_WebAuthn5_4_3_userHandle checks that the begins that carry a user
// handle refuse one outside 1 to 64 bytes (WebAuthn §5.4.3: "maximum size of 64
// bytes", and not empty).
func TestBegin_WebAuthn5_4_3_userHandle(t *testing.T) {
	t.Parallel()
	for _, size := range []int{0, 1, 64, 65} {
		u, creds := optionsUser()
		u.WebAuthnHandle = bytes.Repeat([]byte{7}, size)
		refused := size == 0 || size > 64
		bs := begins(t, testRelyingParty(t), u, creds, time.Now())
		for _, name := range []string{"registration", "reauthentication"} {
			t.Run(name+"_"+strconv.Itoa(size)+"_bytes", func(t *testing.T) {
				t.Parallel()
				_, _, err := bs[name](t, exampleOrigin(t))
				if refused != errors.Is(err, errUserHandleSize) || (!refused && err != nil) {
					t.Errorf("Begin with a %d-byte user handle = %v, want refused %v", size, err, refused)
				}
			})
		}
	}
}

// TestFinish_WebAuthn7_ceremonyKind checks that each finish takes only the
// ceremony kinds it answers (WebAuthn §7.1, §7.2 pkOptions): a registration
// for FinishRegistration, a login or a reauthentication for FinishAssertion.
// A matching kind passes on to the response, which "{}" fails at its type
// (WebAuthn §5.1) before the finder is asked.
func TestFinish_WebAuthn7_ceremonyKind(t *testing.T) {
	t.Parallel()
	rp := testRelyingParty(t)
	set := testSet(t, rp)
	u, creds := optionsUser()
	now := time.Now()
	finishes := map[string]func(*testing.T, wiring.Ceremony) error{
		"FinishRegistration": func(_ *testing.T, c wiring.Ceremony) error {
			_, err := set.FinishRegistration(u, c, strings.NewReader("{}"), now)
			return err
		},
		"FinishAssertion": func(t *testing.T, c wiring.Ceremony) error {
			_, err := set.FinishAssertion(t.Context(), c, strings.NewReader("{}"), unaskedFinder(t), now)
			return err
		},
	}
	takes := map[string]string{
		"registration":     "FinishRegistration",
		"login":            "FinishAssertion",
		"reauthentication": "FinishAssertion",
	}
	for kind, begin := range begins(t, rp, u, creds, now) {
		_, c, err := begin(t, exampleOrigin(t))
		if err != nil {
			t.Fatalf("%s Begin: %v", kind, err)
		}
		for name, finish := range finishes {
			t.Run(kind+"_to_"+name, func(t *testing.T) {
				t.Parallel()
				err := finish(t, c)
				if takes[kind] == name {
					if !errors.Is(err, errCredentialType) {
						t.Errorf("%s(%s ceremony, {}) = %v, want the response refused at its type", name, kind, err)
					}
				} else if !errors.Is(err, errCeremonyKind) {
					t.Errorf("%s(%s ceremony) = %v, want errCeremonyKind", name, kind, err)
				}
			})
		}
	}
}

// unaskedFinder fails the test when a finish asks it for a credential.
func unaskedFinder(t *testing.T) wiring.PasskeyFinder {
	return func(context.Context, []byte, []byte) (*access.User, access.PasskeyCredential, bool, error) {
		t.Error("the finder was asked before the response was read")
		return nil, access.PasskeyCredential{}, false, nil
	}
}

// TestBegin_GHSA_22w3_693w_x895 checks GHSA-22w3-693w-x895's class at the
// begins: under AllowSubdomains for RP ID example.com, https://evilexample.com
// shares the suffix without the dot and is refused (the registrable domain
// suffix rule of WebAuthn §5.1.3 and §5.1.4.1), while a subdomain on any port
// begins.
func TestBegin_GHSA_22w3_693w_x895(t *testing.T) {
	t.Parallel()
	rp := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example", AllowSubdomains: true})
	u, creds := optionsUser()
	for name, begin := range begins(t, rp, u, creds, time.Now()) {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, _, err := begin(t, mustParseOrigin(t, "https://evilexample.com"))
			if oe, ok := errors.AsType[*access.OriginError](err); !ok || oe.Reason != access.OriginRejectHostNotCovered {
				t.Errorf("Begin at https://evilexample.com = %v, want an *access.OriginError %q", err, access.OriginRejectHostNotCovered)
			}
			sub := mustParseOrigin(t, "https://sub.example.com:8443")
			_, c, err := begin(t, sub)
			if st := opened(c); err != nil || st == nil || st.origin != sub {
				t.Errorf("Begin at %v = %+v, %v; want a ceremony bound to it", sub, st, err)
			}
		})
	}
}
