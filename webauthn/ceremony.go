package webauthn

import (
	"bytes"
	"fmt"
	"slices"
	"time"

	"github.com/cplieger/access"
)

// ceremonyKind is the Begin function a ceremony came from, which decides the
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
)

// ceremonyState is one ceremony's server-side state, set at Begin and never
// changed after.
type ceremonyState struct {
	expires time.Time
	// origin is the one the ceremony began at, which passed CheckOrigin; the
	// response's client data must name it.
	origin    access.Origin
	challenge []byte
	// userHandle is the user's WebAuthn ID, for registration and
	// reauthentication.
	userHandle []byte
	// allowed is the reauthentication's allowCredentials, the user's
	// credential IDs at Begin.
	allowed [][]byte
	kind    ceremonyKind
}

// check refuses st unless it came from a Begin function of one of kinds and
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

// heldBy refuses st unless it was begun for the user whose WebAuthn user
// handle is handle.
func (st *ceremonyState) heldBy(handle []byte) error {
	if !bytes.Equal(st.userHandle, handle) {
		return errCeremonyUser
	}
	return nil
}
