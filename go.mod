module github.com/cplieger/access

go 1.27.5

require (
	github.com/cplieger/go/errcode v1.0.0-dev.7
	github.com/cplieger/go/keylock v1.2.0-dev.2
	github.com/cplieger/go/ownersock v1.1.0-dev.19
	golang.org/x/crypto v0.62.0
	golang.org/x/oauth2 v0.38.0
	golang.org/x/sync v0.25.0
	golang.org/x/text v0.45.0
	pgregory.net/rapid v1.3.0
)

require (
	github.com/cplieger/go/filesafe v1.3.0-dev.20 // indirect
	github.com/cplieger/go/jsonx v1.2.0-dev.9 // indirect
	github.com/cplieger/go/slogx v1.2.0-dev.7 // indirect
	golang.org/x/sys v0.51.0 // indirect
)

// Test versions of a rewrite that was taken back. Use v1.0.0-dev.45 or later.
retract [v1.0.0-dev.40, v1.0.0-dev.44]
