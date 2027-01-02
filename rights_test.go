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
// another source nothing. Being an owner is a session's alone.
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
		"owner_is_one":            {p: Principal{source: sourceSession, User: owner}, right: RightOwner, want: true},
		"owner_right_stored":      {p: Principal{source: sourceSession, User: &User{Rights: []string{RightOwner}}}, right: RightOwner},
		"owner's_key":             {p: Principal{source: sourceAPIKey, User: owner, Rights: []string{RightOwner}}, right: RightOwner},
		"bypass_is_no_owner":      {p: Principal{source: sourceBypass, User: syntheticAdminUser.Clone()}, right: RightOwner},
		"bypass_sign_in":          {p: Principal{source: sourceBypass, User: syntheticAdminUser.Clone()}, right: RightSignIn},
		"bypass_backups":          {p: Principal{source: sourceBypass, User: syntheticAdminUser.Clone()}, right: RightBackups},
		"owner_signs_up":          {p: Principal{source: sourceSession, User: owner}, right: RightSignIn, want: true},
		"sign_in_stored":          {p: Principal{source: sourceSession, User: &User{Rights: []string{RightSignIn, RightUsers}}}, right: RightSignIn},
		"owner's_key_sign_in":     {p: Principal{source: sourceAPIKey, User: owner, Rights: []string{RightSignIn}}, right: RightSignIn, want: true},
		"owner's_key_without":     {p: Principal{source: sourceAPIKey, User: owner, Rights: []string{RightUsers}}, right: RightSignIn},
		"admin's_key_sign_in":     {p: Principal{source: sourceAPIKey, User: &User{Rights: adminRights}, Rights: []string{RightSignIn}}, right: RightSignIn},
		"owner_backups":           {p: Principal{source: sourceSession, User: owner}, right: RightBackups, want: true},
		"admin_backups":           {p: Principal{source: sourceSession, User: &User{Rights: adminRights}}, right: RightBackups, want: true},
		"backups_stored":          {p: Principal{source: sourceSession, User: &User{Rights: []string{"read", RightBackups}}}, right: RightBackups},
		"admin's_key_backups":     {p: Principal{source: sourceAPIKey, User: &User{Rights: adminRights}, Rights: []string{RightBackups}}, right: RightBackups, want: true},
		"admin's_key_without":     {p: Principal{source: sourceAPIKey, User: &User{Rights: adminRights}, Rights: adminRights}, right: RightBackups},
		"replaced_sign_in":        {p: Principal{source: sourceAPIKey, viaPrevious: true, User: owner, Rights: []string{RightSignIn}}, right: RightSignIn},
		"replaced_backups":        {p: Principal{source: sourceAPIKey, viaPrevious: true, User: owner, Rights: []string{RightBackups}}, right: RightBackups},
		"replaced_others":         {p: Principal{source: sourceAPIKey, viaPrevious: true, User: owner, Rights: []string{RightUsers}}, right: RightUsers, want: true},
		"user's_key_backups":      {p: Principal{source: sourceAPIKey, User: user, Rights: []string{RightBackups}}, right: RightBackups},
		"custom_posing":           {p: Principal{Method: MethodAPIKey, KeyID: 1, User: owner, Rights: []string{"read"}}, right: "read"},
	} {
		if got := tc.p.May(tc.right); got != tc.want {
			t.Errorf("%s: May(%q) = %t, want %t", name, tc.right, got, tc.want)
		}
	}
}
