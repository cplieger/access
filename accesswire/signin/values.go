package signin

import (
	"net/http"
	"slices"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/webauthn"
	"github.com/cplieger/go/core/errcode"
	"github.com/cplieger/go/core/urlform"
	"github.com/cplieger/go/httpserver/v3"
	"github.com/cplieger/go/sqlitestore/settings"
)

// Address is the section "address".
type Address struct {
	// Address is where people open the app, "https://notes.example.org", or empty
	// while it has none: no passkeys, no single sign-on and no links then.
	Address Origin `json:"address"`
	// Aliases are the other names the app answers to.
	Aliases Origins `json:"aliases"`
}

// Origin is an https address as a browser writes it, without a path.
type Origin string

// Bytes is the length of an https origin with the longest host and port.
func (Origin) Bytes() (lo, hi int) { return 0, len("https://") + 253 + len(":65535") }

// Origins is a list of them.
type Origins []Origin

// maxAliases is how many further names an app has.
const maxAliases = 32

// Count is how many there may be.
func (Origins) Count() (lo, hi int) { return 0, maxAliases }

// Stay is the section "stay": how long somebody stays signed in without using
// the app. A session in use has no fixed end.
type Stay struct {
	// TrustedDays is for a device that somebody called trusted at the sign-in.
	TrustedDays Days `json:"trusted_days"`
	// OtherMinutes is for any other.
	OtherMinutes Minutes `json:"other_minutes"`
}

// Factors is the section "factors": what people need to sign in.
type Factors struct {
	// SecondFactor asks everybody for a second factor: an authenticator app beside
	// a password, or a passkey, which is two by itself.
	SecondFactor bool `json:"second_factor"`
	// OwnerPasswordsOnly leaves passwords to the owners. Everybody else signs in
	// with a passkey or single sign-on.
	OwnerPasswordsOnly bool `json:"owner_passwords_only"`
	// RefuseBreached refuses a new password that stands in a known data breach. For
	// that the app asks a service outside, Have I Been Pwned, with five characters of
	// the password's hash.
	RefuseBreached bool `json:"refuse_breached"`
}

// Days is a number of days.
type Days int64

// Range is a day to a hundred years. The upper end keeps the arithmetic right.
func (Days) Range() (lo, hi int64) { return 1, 36_500 }

// Minutes is a number of minutes.
type Minutes int64

// Range is a minute to a hundred years. The upper end keeps the arithmetic
// right.
func (Minutes) Range() (lo, hi int64) { return 1, 36_500 * 24 * 60 }

func defaultAddress() Address { return Address{Aliases: Origins{}} }

func defaultStay() Stay {
	return Stay{
		TrustedDays:  Days(access.DefaultTrustedIdleTimeout / (24 * time.Hour)),
		OtherMinutes: Minutes(access.DefaultIdleTimeout / time.Minute),
	}
}

func defaultFactors() Factors { return Factors{SecondFactor: true} }

// timeouts is v as access takes it, with the default for a number out of its
// range: the largest ones would come out as any other time.
func (v Stay) timeouts() access.SessionTimeouts {
	def := defaultStay()
	if lo, hi := v.TrustedDays.Range(); int64(v.TrustedDays) < lo || int64(v.TrustedDays) > hi {
		v.TrustedDays = def.TrustedDays
	}
	if lo, hi := v.OtherMinutes.Range(); int64(v.OtherMinutes) < lo || int64(v.OtherMinutes) > hi {
		v.OtherMinutes = def.OtherMinutes
	}
	return access.SessionTimeouts{Idle: time.Duration(v.OtherMinutes) * time.Minute, TrustedIdle: time.Duration(v.TrustedDays) * 24 * time.Hour}
}

// checkAddress is the section's own check.
func checkAddress(f settings.Findings, v Address) {
	if o, ok := v.Address.parse(); v.Address != "" && (!ok || !isName(o)) {
		f.Refuse("address", errcode.FieldPattern, "address")
	}
	// Count binds the calls alone, and the command on the server adds one too.
	if len(v.Aliases) > maxAliases {
		f.RefuseRange("aliases", errcode.Range{Max: new(int64(maxAliases)), Of: errcode.RangeItems}, "aliases")
	}
	for i, a := range v.Aliases {
		at := entry("aliases", i)
		switch _, ok := a.parse(); {
		case !ok:
			f.Refuse(at, errcode.FieldPattern, at)
		case a == v.Address || slices.Contains(v.Aliases[:i], a):
			f.Refuse(at, errcode.FieldDuplicate, at)
		}
	}
}

// usable is v without what is no name or stands there twice, a value of its own.
func (v Address) usable() Address {
	if o, ok := v.Address.parse(); !ok || !isName(o) {
		v.Address = ""
	}
	names := Origins{} // a page reads a list
	for _, a := range v.Aliases {
		if _, ok := a.parse(); ok && a != v.Address && !slices.Contains(names, a) {
			names = append(names, a)
		}
	}
	v.Aliases = names
	return v
}

// parse is v as an origin; false unless v is https and written as a browser
// writes it.
func (v Origin) parse() (urlform.Origin, bool) {
	o, err := urlform.ParseOrigin(string(v))
	return o, err == nil && o.Scheme() == "https" && o.String() == string(v)
}

// isName reports whether o can be an app's address: a name that a browser makes
// a passkey for, and neither a number nor the machine itself.
func isName(o urlform.Origin) bool {
	return o.Host() != localhost && webauthn.ValidateRPID(o.Host()) == nil
}

const localhost = "localhost"

// admits reports whether an app reached by v's names still answers the request
// that saves it: a number and the machine itself always, a name when v has it.
func (v Address) admits(r *http.Request) bool {
	aliases := make([]string, len(v.Aliases))
	for i, a := range v.Aliases {
		aliases[i] = string(a)
	}
	list, _ := httpserver.NewAuthorities([]string{string(v.Address)}, aliases)
	return list.Admits(r)
}
