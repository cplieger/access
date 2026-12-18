package webauthn

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
)

// beginLogin is set's BeginLogin with its state opened at origin, as account
// opens it at the finish.
func beginLogin(t testing.TB, set wiring.PasskeyOps, origin access.Origin, now time.Time) (json.RawMessage, wiring.Ceremony, error) {
	t.Helper()
	options, state, err := set.BeginLogin(origin, now)
	if err != nil {
		return options, wiring.Ceremony{}, err
	}
	c, err := set.OpenLogin(state, origin)
	if err != nil {
		t.Fatalf("OpenLogin of a BeginLogin state = %v", err)
	}
	return options, c, nil
}

// TestLoginState checks a sign-in ceremony's encoding: what BeginLogin
// writes opens to the ceremony it began, under the same relying-party ID
// (WebAuthn §7.2 step 15) and at the same origin, and no other bytes open.
func TestLoginState(t *testing.T) {
	t.Parallel()
	rp := mustNew(t, RPConfig{ID: vectorRPID})
	origin := mustParseOrigin(t, vectorOrigin)
	now := time.Date(2026, 3, 1, 12, 0, 0, 123, time.UTC)
	_, st, err := rp.assertionOptions(origin, ceremonyLogin, nil, nil, now)
	if err != nil {
		t.Fatalf("assertionOptions = %v", err)
	}
	encoded := encodeLogin(st, now)
	t.Run("round_trip", func(t *testing.T) {
		t.Parallel()
		if len(encoded) != loginStateLen || loginStateLen > access.MaxSealPayload {
			t.Errorf("encoded %d bytes, want the fixed %d, at most access.MaxSealPayload", len(encoded), loginStateLen)
		}
		got, issued, err := decodeLogin(encoded, rp, origin)
		if err != nil {
			t.Fatalf("decodeLogin = %v", err)
		}
		if !issued.Equal(now) || !got.expires.Equal(st.expires) {
			t.Errorf("issued %s, expires %s; want %s and %s", issued, got.expires, now, st.expires)
		}
		if got.kind != ceremonyLogin || got.origin != st.origin || got.rpID != st.rpID || !bytes.Equal(got.challenge, st.challenge) || got.userHandle != nil || got.allowed != nil {
			t.Errorf("decoded %+v, want the begun %+v", got, st)
		}
	})
	t.Run("ops", func(t *testing.T) {
		t.Parallel()
		set := rp.ops()
		_, state, err := set.BeginLogin(origin, now)
		if err != nil {
			t.Fatalf("BeginLogin = %v", err)
		}
		if c, err := set.OpenLogin(state, origin); err != nil || !c.Issued().Equal(now) || opened(c) == nil || opened(c).kind != ceremonyLogin {
			t.Errorf("OpenLogin = %+v, %v; want the login ceremony issued at %s", c, err, now)
		}
		if _, err := set.OpenLogin([]byte("{}"), origin); !errors.Is(err, access.ErrCeremonyInvalid) {
			t.Errorf("OpenLogin of other bytes = %v, want ErrCeremonyInvalid", err)
		}
	})
	t.Run("another_rp_id", func(t *testing.T) {
		t.Parallel()
		other := mustNew(t, RPConfig{ID: "sub." + vectorRPID})
		if _, _, err := decodeLogin(encoded, other, origin); !errors.Is(err, errCeremonyRP) {
			t.Errorf("decodeLogin under %s = %v, want errCeremonyRP", other.id, err)
		}
	})
	t.Run("another_origin", func(t *testing.T) {
		t.Parallel()
		if _, _, err := decodeLogin(encoded, rp, mustParseOrigin(t, "https://sub."+vectorRPID)); !errors.Is(err, errLoginOrigin) {
			t.Errorf("decodeLogin at another origin = %v, want errLoginOrigin", err)
		}
	})
	for name, edit := range map[string]func([]byte) []byte{
		"empty":           func([]byte) []byte { return nil },
		"another_version": func(b []byte) []byte { b[0] = loginStateVersion + 1; return b },
		"one_byte_short":  func(b []byte) []byte { return b[:len(b)-1] },
		"one_byte_long":   func(b []byte) []byte { return append(b, 0) },
	} {
		t.Run("refuses_"+name, func(t *testing.T) {
			t.Parallel()
			if _, _, err := decodeLogin(edit(slices.Clone(encoded)), rp, origin); !errors.Is(err, access.ErrCeremonyInvalid) {
				t.Errorf("decodeLogin = %v, want ErrCeremonyInvalid", err)
			}
		})
	}
}
