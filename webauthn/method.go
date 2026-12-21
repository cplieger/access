package webauthn

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/ceremonyfail"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/webauthn/internal/cose"
)

// Method answers the passkey method for account.Config.Passkeys, an
// account.PasskeyMethod. account resolves it once per operation, running the
// operation on the relying party current answers then, so a party rebuilt
// from the same RPConfig finishes a ceremony its predecessor began; a nil
// answer is passkeys off for that operation. A nil current wires nothing.
func Method(current func() *RelyingParty) wiring.Passkeys {
	if current == nil {
		return wiring.NewPasskeys(nil)
	}
	return wiring.NewPasskeys(func() (set wiring.PasskeyOps, on bool) {
		rp := current()
		if rp == nil {
			return set, false
		}
		return rp.ops(), true
	})
}

// ops is rp's operation set. Every begin and finish takes the caller's now,
// so the options' timeout, the ceremony's expiry and the caller's own
// ceremony cache read one clock.
func (rp *RelyingParty) ops() wiring.PasskeyOps {
	return wiring.PasskeyOps{
		ID:          rp.id,
		CheckOrigin: rp.CheckOrigin,
		BeginRegistration: func(u *access.User, creds []access.PasskeyCredential, origin access.Origin, now time.Time) (json.RawMessage, wiring.Ceremony, error) {
			options, st, err := rp.registrationOptions(u, creds, origin, now)
			return sealed(options, st, now, err)
		},
		BeginReauthentication: func(u *access.User, creds []access.PasskeyCredential, origin access.Origin, now time.Time) (json.RawMessage, wiring.Ceremony, error) {
			options, st, err := rp.assertionOptions(origin, ceremonyReauthentication, u, creds, now)
			return sealed(options, st, now, err)
		},
		BeginLogin: func(origin access.Origin, now time.Time) (json.RawMessage, []byte, error) {
			options, st, err := rp.assertionOptions(origin, ceremonyLogin, nil, nil, now)
			if err != nil {
				return nil, nil, err
			}
			return encodeJSON(options), encodeLogin(st, now), nil
		},
		OpenLogin: func(state []byte, origin access.Origin) (wiring.Ceremony, error) {
			st, issued, err := decodeLogin(state, rp, origin)
			if err != nil {
				return wiring.Ceremony{}, err
			}
			return wiring.SealCeremony(st, issued), nil
		},
		FinishRegistration: func(u *access.User, c wiring.Ceremony, response io.Reader, now time.Time) (cred access.PasskeyCredential, _ error) {
			body, err := readResponse(response)
			if err != nil {
				return cred, err
			}
			rec, err := rp.register(opened(c), u, body, now)
			if err != nil {
				return cred, refusal(err)
			}
			return *rec, nil
		},
		FinishAssertion: func(ctx context.Context, c wiring.Ceremony, response io.Reader, find wiring.PasskeyFinder, now time.Time) (a wiring.PasskeyAssertion, _ error) {
			body, err := readResponse(response)
			if err != nil {
				return a, err
			}
			a, err = rp.assert(ctx, opened(c), body, find, now)
			return a, refusal(err)
		},
		Name:       passkeyFriendlyName,
		Algorithms: cose.Offered(),
		Signals: func(u *access.User, creds []access.PasskeyCredential) json.RawMessage {
			return encodeJSON(signals(rp.id, u, creds))
		},
	}
}

// refusal marks err, a finish's error, as the response's refusal
// (ceremonyfail), unless it is access.ErrAuthBackend: a lookup that failed
// or broke its contract, or a stored key that no longer parses, is a fault
// of the store, not of the response.
func refusal(err error) error {
	if errors.Is(err, access.ErrAuthBackend) {
		return err
	}
	return ceremonyfail.Wrap(err)
}

// opened is c's state, nil for a ceremony this engine did not seal, which
// every finish's check refuses.
func opened(c wiring.Ceremony) *ceremonyState {
	st, _ := wiring.OpenCeremony[*ceremonyState](c)
	return st
}

// sealed answers a begin's options as JSON and its state, issued at now,
// sealed for the caller, or the begin's refusal.
func sealed(options any, st *ceremonyState, now time.Time, err error) (raw json.RawMessage, c wiring.Ceremony, _ error) {
	if err != nil {
		return raw, c, err
	}
	return encodeJSON(options), wiring.SealCeremony(st, now), nil
}

// encodeJSON encodes one of the engine's own dictionaries. Their members are
// strings, numbers, booleans, base64URL and these, none of which
// json.Marshal fails on; a member type it can fail on breaks that.
func encodeJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}
