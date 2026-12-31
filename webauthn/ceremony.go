package webauthn

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/go/core/urlform"
)

// ceremonyKind is the begin a ceremony came from, which decides the
// finish that may complete it.
type ceremonyKind uint8

const (
	ceremonyRegistration ceremonyKind = iota + 1
	ceremonyLogin
	ceremonyReauthentication
)

// The ceremony's refusals, each an access.ErrCeremonyInvalid.
var (
	errCeremonyKind    = fmt.Errorf("%w: access/webauthn: the ceremony was begun for another kind of finish", access.ErrCeremonyInvalid)
	errCeremonyExpired = fmt.Errorf("%w: access/webauthn: the ceremony has expired", access.ErrCeremonyInvalid)
	errCeremonyUser    = fmt.Errorf("%w: access/webauthn: the ceremony was begun for another user", access.ErrCeremonyInvalid)
	errCeremonyRP      = fmt.Errorf("%w: access/webauthn: the ceremony was begun under another relying-party ID", access.ErrCeremonyInvalid)
)

// ceremonyState is one ceremony's server-side state, set at the begin and never
// changed after.
type ceremonyState struct {
	expires time.Time
	// origin is the one the ceremony began at, which passed CheckOrigin; the
	// response's client data must name it.
	origin urlform.Origin
	// rpID is the relying-party ID the begin offered, which the finishing
	// party must still hold and the authenticator data must hash.
	rpID      string
	challenge []byte
	// userHandle is the user's WebAuthn ID, for registration and
	// reauthentication.
	userHandle []byte
	// allowed is the reauthentication's allowCredentials, the user's
	// credential IDs at the begin.
	allowed [][]byte
	kind    ceremonyKind
}

// check refuses st unless it came from a begin of one of kinds and
// its challenge has not outlived the ceremony timeout at now
// (WebAuthn §13.4.3).
func (st *ceremonyState) check(now time.Time, kinds ...ceremonyKind) error {
	switch {
	case st == nil:
		return access.ErrCeremonyInvalid
	case !slices.Contains(kinds, st.kind):
		return errCeremonyKind
	case !now.Before(st.expires):
		return errCeremonyExpired
	}
	return nil
}

// under refuses st unless rp holds the relying-party ID st was begun under,
// so a response hashing a later ID cannot answer an earlier ceremony's
// challenge (WebAuthn §7.1 step 13, §7.2 step 15).
func (st *ceremonyState) under(rp *RelyingParty) error {
	if st.rpID != rp.id {
		return errCeremonyRP
	}
	return nil
}

// heldBy refuses st unless it was begun for the user whose WebAuthn user
// handle is handle.
func (st *ceremonyState) heldBy(handle []byte) error {
	if !bytes.Equal(st.userHandle, handle) {
		return errCeremonyUser
	}
	return nil
}
