package webauthn

import (
	"errors"
	"fmt"
	"net/url"

	"github.com/cplieger/access"
)

// ErrNoRelyingParty reports a public URL no passkey can run at: plain http,
// or a host that is no relying-party ID. The app runs without passkeys.
var ErrNoRelyingParty = errors.New("access/webauthn: the public URL gives no relying party")

const schemeHTTP = "http"

// URLError reports a public URL [RPConfigForURL] cannot read. Its message
// never repeats the URL, which may carry a password; Err is the reason, the
// *[access.OriginError] of the URL's origin when that is what refused it.
type URLError struct {
	Err error
}

func (e *URLError) Error() string {
	return "access/webauthn: the public URL is not usable: " + e.Err.Error()
}

func (e *URLError) Unwrap() error { return e.Err }

// RPConfigForURL is the relying party of an app served at publicURL: the
// URL's host as the ID and its origin as the one entry of Origins; a path,
// query or fragment is ignored. A plain http URL, localhost included, and
// a host [ValidateRPID] refuses, an IP address included, match
// [ErrNoRelyingParty] (the latter also [ErrIllegalRPID]). A value that is no
// absolute http or https URL with a host, or that carries user information,
// is a *[URLError].
func RPConfigForURL(publicURL, displayName string) (RPConfig, error) {
	u, err := url.Parse(publicURL)
	switch {
	case err != nil:
		return RPConfig{}, &URLError{Err: errors.New("the value does not parse as a URL")}
	case u.User != nil:
		return RPConfig{}, &URLError{Err: errors.New("the URL carries a user name or password")}
	case u.Scheme != "https" && u.Scheme != schemeHTTP || u.Opaque != "" || u.Host == "":
		return RPConfig{}, &URLError{Err: errors.New("the value is not an absolute http or https URL with a host")}
	}
	o, err := access.ParseOrigin(u.Scheme + "://" + u.Host)
	if err != nil {
		return RPConfig{}, &URLError{Err: err}
	}
	if o.Scheme() == schemeHTTP {
		return RPConfig{}, fmt.Errorf("%w: %s is plain http", ErrNoRelyingParty, o)
	}
	if err := ValidateRPID(o.Host()); err != nil {
		return RPConfig{}, fmt.Errorf("%w: %w", ErrNoRelyingParty, err)
	}
	return RPConfig{ID: o.Host(), DisplayName: displayName, Origins: []string{o.String()}}, nil
}
