package webauthn

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/internal/wiring"
	"github.com/cplieger/access/webauthn/internal/cose"
)

// The assertion's refusals (WebAuthn §7.2).
var (
	errNoUserHandle       = errors.New("access/webauthn: a discoverable assertion carries no userHandle")
	errAssertionUser      = errors.New("access/webauthn: the assertion's userHandle is not the user's")
	errBackupEligibility  = errors.New("access/webauthn: backup eligibility differs from the stored credential's")
	errAssertionSignature = errors.New("access/webauthn: the assertion signature does not verify")
	// errFinderAnswer is a finder's found answer for another account or
	// record than it was asked, or for none: a broken store, not the
	// assertion's refusal.
	errFinderAnswer = fmt.Errorf("%w: access/webauthn: the passkey lookup found another record than it was asked", access.ErrAuthBackend)
)

// assert runs WebAuthn §7.2's ceremony at now on body, an
// AuthenticationResponseJSON answering st, reaching the credential record
// only through find. It stores nothing: the answer carries the custody
// update.
func (rp *RelyingParty) assert(ctx context.Context, st *ceremonyState, body []byte, find wiring.PasskeyFinder, now time.Time) (wiring.PasskeyAssertion, error) {
	if err := st.check(now, ceremonyLogin, ceremonyReauthentication); err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	if err := st.under(rp); err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	r, err := parseAssertionResponse(body)
	if err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	handle, err := st.assertedHandle(r)
	if err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	user, cred, err := st.identify(ctx, find, handle, r.rawID)
	if err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	a, err := verifyAssertion(rp, st, &cred, r)
	if err != nil {
		return wiring.PasskeyAssertion{}, err
	}
	return wiring.PasskeyAssertion{
		User:         user,
		CredentialID: slices.Clone(cred.CredentialID),
		PublicKey:    slices.Clone(cred.PublicKey),
		RecordID:     cred.ID,
		Update: access.PasskeyLoginUpdate{
			At:           now,
			SignCount:    a.signCount,
			RawFlags:     a.flags,
			CloneWarning: wiring.SignCountRegressed(cred.SignCount, a.signCount),
		},
	}, nil
}

// assertedHandle is the user handle WebAuthn §7.2's identification step
// looks up. A login's user was not identified before the ceremony, so the
// response must carry one. A reauthentication's was: rawId must be on the
// ceremony's allowCredentials, a userHandle present must be the ceremony's
// user's, and the lookup is for that user.
func (st *ceremonyState) assertedHandle(r *assertionResponse) ([]byte, error) {
	if st.kind == ceremonyLogin {
		if r.userHandle == nil {
			return nil, errNoUserHandle
		}
		return r.userHandle, nil
	}
	if !slices.ContainsFunc(st.allowed, func(id []byte) bool { return bytes.Equal(id, r.rawID) }) {
		return nil, access.ErrUnknownCredential
	}
	if r.userHandle != nil && !bytes.Equal(r.userHandle, st.userHandle) {
		return nil, errAssertionUser
	}
	return st.userHandle, nil
}

// identify is WebAuthn §7.2's identification step: the account handle names
// and its credential record whose id is rawID. find's answer is checked
// against both, as go-webauthn's ValidatePasskeyLogin re-checks its
// handler's, so a finder that answers another account or record signs nobody
// in; that answer breaks the finder's contract, so it is a backend fault. A
// reauthentication's handle is the ceremony's, so there an answer for
// another account is a ceremony begun for another user.
func (st *ceremonyState) identify(ctx context.Context, find wiring.PasskeyFinder, handle, rawID []byte) (*access.User, access.PasskeyCredential, error) {
	user, cred, found, err := find(ctx, handle, rawID)
	switch {
	case err != nil:
		return nil, access.PasskeyCredential{}, fmt.Errorf("%w: access/webauthn: passkey lookup: %w", access.ErrAuthBackend, err)
	case !found:
		return nil, access.PasskeyCredential{}, access.ErrUnknownCredential
	case user == nil || !bytes.Equal(cred.CredentialID, rawID):
		return nil, access.PasskeyCredential{}, errFinderAnswer
	case bytes.Equal(user.WebAuthnHandle, handle):
		return user, cred, nil
	case st.kind == ceremonyReauthentication:
		return nil, access.PasskeyCredential{}, errCeremonyUser
	}
	return nil, access.PasskeyCredential{}, errFinderAnswer
}

// verifyAssertion runs WebAuthn §7.2's steps from the client data to the
// signature against cred, the stored record, and returns the checked
// authenticator data. Client extension outputs are not read: no begin
// requests one.
func verifyAssertion(rp *RelyingParty, st *ceremonyState, cred *access.PasskeyCredential, r *assertionResponse) (*authData, error) {
	hash, err := verifyClientData(r.clientDataJSON, clientDataGet, st.challenge, st.origin)
	if err != nil {
		return nil, err
	}
	if originErr := rp.expects(st.origin); originErr != nil {
		return nil, originErr
	}
	a, err := assertionAuthData(r.authenticatorData, st.rpID)
	if err != nil {
		return nil, err
	}
	// BE never changes over a credential's life (WebAuthn §6.1.3), so a store
	// that dropped the octet fails here.
	_, _, storedBE, _ := access.DecodePasskeyFlags(cred.RawFlags)
	if _, _, be, _ := access.DecodePasskeyFlags(a.flags); be != storedBE {
		return nil, errBackupEligibility
	}
	key, err := cose.ParseKey(cred.PublicKey)
	if err != nil {
		// The record is the store's, verified at registration: a key that no
		// longer parses is a backend fault, not the response's.
		return nil, fmt.Errorf("%w: %w: %w", access.ErrAuthBackend, errCredentialKey, err)
	}
	if err := key.Verify(r.authenticatorData, hash, r.signature); err != nil {
		return nil, fmt.Errorf("%w: %w", errAssertionSignature, err)
	}
	return a, nil
}
