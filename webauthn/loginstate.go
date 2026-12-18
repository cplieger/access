package webauthn

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"time"

	"github.com/cplieger/access"
)

// loginStateVersion is the first byte of an encoded sign-in ceremony: a
// change to the layout encodeLogin writes takes a new version.
const loginStateVersion = 1

// loginStateLen is an encoded sign-in ceremony's one length: the version,
// the issue time, the challenge, and the SHA-256 of the relying-party ID
// and of the origin, so its sealed form has a fixed size.
const loginStateLen = 1 + 8 + challengeBytes + 2*sha256.Size

// The refusals of an encoded sign-in ceremony, each an access.ErrCeremonyInvalid.
var (
	errLoginState  = fmt.Errorf("%w: access/webauthn: the sign-in ceremony state does not decode", access.ErrCeremonyInvalid)
	errLoginOrigin = fmt.Errorf("%w: access/webauthn: the sign-in ceremony was begun at another origin", access.ErrCeremonyInvalid)
)

// encodeLogin is st, a sign-in ceremony issued at issued: loginStateVersion,
// issued as Unix nanoseconds, the challenge, then the SHA-256 of st's
// relying-party ID and of its origin's serialization.
func encodeLogin(st *ceremonyState, issued time.Time) []byte {
	rpID, origin := sha256.Sum256([]byte(st.rpID)), sha256.Sum256([]byte(st.origin.String()))
	b := make([]byte, 0, loginStateLen)
	b = append(b, loginStateVersion)
	b = binary.BigEndian.AppendUint64(b, uint64(issued.UnixNano())) //nolint:gosec // G115: decodeLogin reads the bits back as an int64
	b = append(b, st.challenge...)
	b = append(b, rpID[:]...)
	return append(b, origin[:]...)
}

// decodeLogin is the sign-in ceremony encodeLogin wrote into b, finished by
// rp at origin, and its issue time: errLoginState for any other bytes,
// errCeremonyRP for one begun under another relying-party ID (WebAuthn §7.2
// step 15) and errLoginOrigin for one begun at another origin.
func decodeLogin(b []byte, rp *RelyingParty, origin access.Origin) (*ceremonyState, time.Time, error) {
	if len(b) != loginStateLen || b[0] != loginStateVersion {
		return nil, time.Time{}, errLoginState
	}
	issued := time.Unix(0, int64(binary.BigEndian.Uint64(b[1:9]))) //nolint:gosec // G115: encodeLogin wrote an int64's bits
	challenge, digests := b[9:9+challengeBytes], b[9+challengeBytes:]
	rpID, at := sha256.Sum256([]byte(rp.id)), sha256.Sum256([]byte(origin.String()))
	switch {
	case !bytes.Equal(digests[:sha256.Size], rpID[:]):
		return nil, time.Time{}, errCeremonyRP
	case !bytes.Equal(digests[sha256.Size:], at[:]):
		return nil, time.Time{}, errLoginOrigin
	}
	return &ceremonyState{
		kind:      ceremonyLogin,
		origin:    origin,
		rpID:      rp.id,
		challenge: bytes.Clone(challenge),
		expires:   issued.Add(access.PasskeyCeremonyTimeout),
	}, issued, nil
}
