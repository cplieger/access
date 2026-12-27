package access

import "testing"

// userRights are the rights of a user who manages nobody, and adminRights
// those of one who manages users.
var (
	userRights  = []string{"read"}
	adminRights = []string{"read", RightUsers}
)

// TestMay is the one question every guard asks: a session has what its user
// has, a key what both have, a bypassed request everything, and a principal of
// another source nothing.
func TestMay(t *testing.T) {
	t.Parallel()
	owner, user := &User{Owner: true}, &User{Rights: []string{"read"}}
	for name, tc := range map[string]struct {
		p     Principal
		right string
		want  bool
	}{
		"session_has":             {p: Principal{source: sourceSession, User: user}, right: "read", want: true},
		"session_lacks":           {p: Principal{source: sourceSession, User: user}, right: "write"},
		"owner_session":           {p: Principal{source: sourceSession, User: owner}, right: "write", want: true},
		"owner_empty_right":       {p: Principal{source: sourceSession, User: owner}},
		"no_user":                 {p: Principal{source: sourceSession}, right: "read"},
		"key_and_user_have":       {p: Principal{source: sourceAPIKey, User: user, Rights: []string{"read"}}, right: "read", want: true},
		"key_lacks":               {p: Principal{source: sourceAPIKey, User: owner, Rights: []string{"read"}}, right: "write"},
		"key_outlives_its_user's": {p: Principal{source: sourceAPIKey, User: user, Rights: []string{"write"}}, right: "write"},
		"bypass":                  {p: Principal{source: sourceBypass, User: syntheticAdminUser.Clone()}, right: "write", want: true},
		"custom_posing":           {p: Principal{Method: MethodAPIKey, KeyID: 1, User: owner, Rights: []string{"read"}}, right: "read"},
	} {
		if got := tc.p.May(tc.right); got != tc.want {
			t.Errorf("%s: May(%q) = %t, want %t", name, tc.right, got, tc.want)
		}
	}
}
