package conformance

import (
	"encoding/json"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesshttp"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/errcode"
)

// expectation holds the columns this matrix reads from one row of
// accesshttp's hand-reviewed route expectation file: the admission a person
// signed off, kept apart from the descriptors.
type expectation struct {
	Name       string `json:"name"`
	Class      string `json:"class"`
	PersonOnly bool   `json:"person_only"`
	Others     bool   `json:"others"` // left out of an app of one person
}

// expectations are the rows of the app that pol makes.
func expectations(t testing.TB, pol policy) map[string]expectation {
	t.Helper()
	b, err := os.ReadFile("../../accesshttp/testdata/route-expectations.json")
	if err != nil {
		t.Fatalf("read the route expectations: %v", err)
	}
	var rows []expectation
	if err := json.Unmarshal(b, &rows); err != nil {
		t.Fatalf("decode the route expectations: %v", err)
	}
	out := make(map[string]expectation, len(rows))
	for _, r := range rows {
		if !r.Others || !pol.make.SingleUser() {
			out[r.Name] = r
		}
	}
	return out
}

// admissionCodes are the answers of a route's admission: no credential, a
// credential that is not a person's session, one that is no API key, a key
// without the right, a session past recent authentication.
var admissionCodes = []errcode.Code{
	access.CodeAuthRequired, access.CodePersonRequired, access.CodeKeyRequired, access.CodeRightRequired, access.CodeRecentAuthRequired,
}

// presented is one credential the matrix tries on every route.
type presented int

const (
	anonymous presented = iota
	everyRightKey
	otherRightKey
	staleSession
	bypass
)

func (p presented) String() string {
	return [...]string{"anonymous", "every_right_key", "other_right_key", "stale_session", "bypass"}[p]
}

// admission is what the expectation row's class admits p to: "" for
// admitted, else the admission code the standard's rules 3.4 and 4.1 give
// it. A person-only route admits only a person's session (rule 4.3): a
// key, an owner's key with every right included, is refused, and the bypass,
// which is nobody, on every route. A route for API keys admits each of them,
// whatever it may do, and nobody else.
func admission(row expectation, p presented) errcode.Code {
	if row.Class == string(accesshttp.ClassPublic) {
		return ""
	}
	if p == anonymous {
		return access.CodeAuthRequired
	}
	if row.Class == string(accesshttp.ClassKey) {
		if p == everyRightKey || p == otherRightKey {
			return ""
		}
		return access.CodeKeyRequired
	}
	if p == bypass {
		return access.CodePersonRequired
	}
	switch accesshttp.Class(row.Class) {
	case accesshttp.ClassSession:
		if p == staleSession {
			return ""
		}
		return access.CodePersonRequired
	case accesshttp.ClassRecentAuth:
		if p == staleSession {
			return access.CodeRecentAuthRequired
		}
		return access.CodePersonRequired
	case accesshttp.ClassKeyRight:
		switch p {
		case everyRightKey, staleSession:
			return ""
		default:
			return access.CodeRightRequired
		}
	case accesshttp.ClassRecentOrKeyRight:
		switch p {
		case everyRightKey:
			return ""
		case staleSession:
			return access.CodeRecentAuthRequired
		default:
			return access.CodeRightRequired
		}
	default:
		return "unknown class " + errcode.Code(row.Class)
	}
}

// presenting is a new credential of kind p for root, so no route's effect
// on an earlier one (a sign-out, a step-up's rotation) reaches the next.
func (w *world) presenting(t testing.TB, p presented) cred {
	t.Helper()
	switch p {
	case everyRightKey:
		return keyCred(w.key(t, "root@home", account.NewKey{Label: randomHex(t), Rights: adminRights}).Plaintext)
	case otherRightKey:
		return keyCred(w.key(t, "root@home", account.NewKey{Label: randomHex(t), Rights: []string{"read"}}).Plaintext)
	case staleSession:
		return sessionCred(w.session(t, "root@home", time.Hour))
	default:
		return cred{}
	}
}

// pathValue is a well-formed value of a path parameter's declared type.
func pathValue(rt accesshttp.Route) string {
	for _, p := range rt.Params {
		if p.Type != accesshttp.ParamInteger {
			return "0123456789abcdef0123456789abcdef"
		}
	}
	return "999999"
}

// beforeHandler are the refusals a stage before a route's handler, or an
// outage, gives: none proves the request was admitted.
var beforeHandler = []errcode.Code{
	access.CodeInternalError, access.CodeAccountsUnavailable, access.CodeMethodNotAllowed,
	access.CodeCrossOrigin, access.CodeHTTPSRequired, access.CodeMixedCredentials, access.CodeRateLimited,
}

// reached reports whether a is an answer rt's handler gave once admitted:
// a success or a redirect, or a refusal in access's envelope whose code rt
// declares and no earlier stage answers. A router's own 404 or 405, an
// outage and a body that is not the envelope are none.
func reached(rt *accesshttp.Route, a answer) bool {
	if a.status >= 200 && a.status < 400 {
		return true
	}
	c := a.code()
	return c != "" && !slices.Contains(beforeHandler, c) &&
		slices.ContainsFunc(rt.Answers, func(x accesshttp.Answer) bool { return x.Code == c })
}

// TestPersonOnlyMatrix tries every route the descriptors list with no
// credential, an owner's key with every right, a key without the route's
// right, a session signed in past recent authentication and the bypass,
// under both policies, and holds each answer to what the route's row in
// the hand-reviewed expectation file admits.
func TestPersonOnlyMatrix(t *testing.T) {
	t.Parallel()
	for _, pol := range policies {
		t.Run(pol.name, func(t *testing.T) {
			t.Parallel()
			rows := expectations(t, pol)
			for p := range bypass + 1 {
				t.Run(p.String(), func(t *testing.T) {
					t.Parallel()
					w := newWorld(t, pol, options{owner: true, bypass: p == bypass})
					routes := w.h.Routes()
					if len(routes) != len(rows) {
						t.Errorf("%d routes, %d expectation rows", len(routes), len(rows))
					}
					for _, rt := range routes {
						row, ok := rows[rt.Name]
						if !ok {
							t.Errorf("%s has no expectation row", rt.Name)
							continue
						}
						if rt.PersonOnly != row.PersonOnly {
							t.Errorf("%s PersonOnly %t, the expectation row %t", rt.Name, rt.PersonOnly, row.PersonOnly)
						}
						a := w.call(t, rt.Name, pathValue(rt), "", w.presenting(t, p))
						got := a.code()
						want := admission(row, p)
						if !slices.Contains(admissionCodes, got) {
							if want == "" && !reached(&rt, a) {
								t.Errorf("%s (%s) admitted answers %d %q, which no admitted handler gives", rt.Name, row.Class, a.status, got)
							}
							got = ""
						}
						if got != want {
							t.Errorf("%s (%s) answers %q, the row admits %q", rt.Name, row.Class, got, want)
						}
					}
				})
			}
		})
	}
}
