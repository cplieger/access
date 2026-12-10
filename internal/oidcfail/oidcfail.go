// Package oidcfail lets oidc build an access.OIDCDiscoveryError, whose cause
// only package access can set. It imports nothing, so both sides can import
// it.
package oidcfail

// Discovery is an *access.OIDCDiscoveryError of status through which
// errors.Is and errors.As also reach cause, when it is not nil. Package
// access sets it at init.
var Discovery func(status int, cause error) error
