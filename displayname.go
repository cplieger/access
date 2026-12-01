package access

import (
	"errors"
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/secure/precis"
)

// Sentinel errors returned by [NormalizeDisplayName].
var (
	// ErrDisplayNameEmpty reports a name that is empty after RFC 8266 §2.1's
	// space mapping: empty, or spaces only.
	ErrDisplayNameEmpty = errors.New("display name must not be empty")

	// ErrDisplayNameInvalid reports a name that is not valid UTF-8 or holds a
	// code point RFC 8264's FreeformClass disallows: a control, an invisible,
	// private-use or unassigned code point, or a join control outside its
	// script context. The wrapped error carries the detail from
	// golang.org/x/text and is not part of this library's contract.
	ErrDisplayNameInvalid = errors.New("display name contains a disallowed character")

	// ErrDisplayNameTooLong reports a name whose enforced form holds more code
	// points than the caller's limit.
	ErrDisplayNameTooLong = errors.New("display name is too long")
)

// NormalizeDisplayName returns the form of a human-facing name (a display
// name, a label, a provider's name) to store and show: RFC 8266 §2.3's
// Nickname enforcement, which maps every space to U+0020, trims and collapses
// spaces and applies NFKC, and keeps case. It returns ErrDisplayNameEmpty for
// an empty result, ErrDisplayNameInvalid for a disallowed code point and
// ErrDisplayNameTooLong for a result of more than maxRunes code points. An
// accepted result is its own enforced form.
func NormalizeDisplayName(name string, maxRunes int) (string, error) {
	// x/text's precis errors are unexported, so the empty case is found here: only
	// an all-Zs name maps to empty (RFC 8266 §2.1 removes only spaces, NFKC none).
	if strings.TrimFunc(name, func(r rune) bool { return unicode.Is(unicode.Zs, r) }) == "" {
		return "", ErrDisplayNameEmpty
	}
	enforced, err := precis.Nickname.String(name)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrDisplayNameInvalid, err)
	}
	if utf8.RuneCountInString(enforced) > maxRunes {
		return "", ErrDisplayNameTooLong
	}
	return enforced, nil
}
