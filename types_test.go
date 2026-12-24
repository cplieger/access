package access

import (
	"testing"
)

// TestDecodePasskeyFlags checks every octet, so all 16 combinations of the
// four decoded bits and every setting of the others, against the flag bits
// of WebAuthn L3 §6.1: UP bit 0, UV bit 2, BE bit 3, BS bit 4.
func TestDecodePasskeyFlags(t *testing.T) {
	t.Parallel()
	for o := range 256 {
		octet := uint8(o)
		wantUP, wantUV, wantBE, wantBS := octet&(1<<0) != 0, octet&(1<<2) != 0, octet&(1<<3) != 0, octet&(1<<4) != 0
		up, uv, be, bs := DecodePasskeyFlags(octet)
		if up != wantUP || uv != wantUV || be != wantBE || bs != wantBS {
			t.Errorf("DecodePasskeyFlags(%#02x) = (%t, %t, %t, %t), want (%t, %t, %t, %t)", octet, up, uv, be, bs,
				wantUP, wantUV, wantBE, wantBS)
		}
	}
	if up, uv, be, bs := DecodePasskeyFlags(0x1D); !up || !uv || !be || !bs {
		t.Errorf("DecodePasskeyFlags(0x1D) = (%t, %t, %t, %t), want all true", up, uv, be, bs)
	}
}

// recordFields are the stored records' fields that hold text and no secret:
// names, labels, enums, identifiers, the shown parts of a key, and a
// passkey's user handle, which opens nothing, and a TOTP record's sealed
// secret, which opens only under the Sealer's key.
var recordFields = []string{
	"access.User.Username", "access.User.Email", "access.User.DisplayName", "access.User.Role",
	"access.User.WebAuthnHandle", "access.OIDCIdentity.Issuer", "access.OIDCIdentity.Subject",
	"access.Session.ID", "access.Session.AuthMethod", "access.Session.UserAgent",
	"access.Session.Label", "access.Session.LastIP",
	"access.Key.KeyPrefix", "access.Key.KeySuffix", "access.Key.Label", "access.Key.Scopes", "access.Key.LineageIDs",
	"access.OneTimeToken.ID", "access.OneTimeToken.Purpose", "access.OneTimeToken.Role", "access.OneTimeToken.Username", "access.TOTP.Sealed",
}
