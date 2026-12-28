package account

import (
	"bytes"
	"context"

	"github.com/cplieger/access"
)

// userByName is the user users stores under the canonical name; a store
// answering another user, as a loose or collated lookup can, has found
// none (rule 3).
func userByName(ctx context.Context, users UserStore, canonical string) (*access.User, bool, error) {
	u, found, err := users.UserByUsername(ctx, canonical)
	if err != nil || !found || u == nil || u.Username != canonical {
		return nil, false, err
	}
	return u, true, nil
}

// idOf is u's ID when found, else 0.
func idOf(u *access.User, found bool) int64 {
	if !found {
		return 0
	}
	return u.ID
}

// sessionByHash is the session sessions stores under hash; a store
// answering a session of another token hash, as a loose or prefix lookup
// can, has found none (rule 4).
func sessionByHash(ctx context.Context, sessions SessionStore, hash access.Hash) (*access.Session, bool, error) {
	sess, found, err := sessions.SessionByHash(ctx, hash)
	if err != nil || !found || sess == nil || !sess.HeldUnder(hash) {
		return nil, false, err
	}
	return sess, true, nil
}

// provenSession is the session sessions stores under ref, going
// on from proof ([access.Session.Proof]); a store answering another has found
// none (rule 4).
func provenSession(ctx context.Context, sessions SessionStore, ref access.SessionRef, proof access.Hash) (*access.Session, bool, error) {
	sess, found, err := sessions.SessionByID(ctx, ref)
	if err != nil || !found || sess == nil || sess.ID != ref.ID || sess.UserID != ref.UserID || !sess.Proof().Equal(proof) {
		return nil, false, err
	}
	return sess, true, nil
}

// userByHandle is the user users stores under the WebAuthn user handle; a
// store answering a user of another handle has found none (rule 4).
func userByHandle(ctx context.Context, users UserStore, handle []byte) (*access.User, bool, error) {
	u, found, err := users.UserByWebAuthnHandle(ctx, handle)
	if err != nil || !found || u == nil || !bytes.Equal(u.WebAuthnHandle, handle) {
		return nil, false, err
	}
	return u, true, nil
}

// userByOIDC is the user users links to id; a store answering a user
// linked to another identity has found none (rule 4).
func userByOIDC(ctx context.Context, users UserStore, id access.OIDCIdentity) (*access.User, bool, error) {
	u, found, err := users.UserByOIDC(ctx, id)
	if err != nil || !found || u == nil || u.OIDC != id {
		return nil, false, err
	}
	return u, true, nil
}
