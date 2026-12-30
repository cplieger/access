package account_test

import (
	"context"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// deleteUser is DeleteUsers of one user alone.
func deleteUser(ctx context.Context, s *account.Service, p access.Principal, id int64) error {
	_, err := s.DeleteUsers(ctx, p, account.Deletion{Users: []int64{id}})
	return err
}

// steps is the way of somebody userID made, by the key whose path is keys when
// there is one, userID itself having come by nobody.
func steps(userID int64, keys ...int64) []access.Maker {
	way := []access.Maker{{UserID: userID}}
	for _, k := range keys {
		way = append(way, access.Maker{KeyID: k})
	}
	return way
}

// numbered is way without its names, to compare with steps.
func numbered(way []access.Maker) []access.Maker {
	way = slices.Clone(way)
	for i := range way {
		way[i].Name = ""
	}
	return way
}

// giverOf is who issued a seeded invite: the user of key keyID, and for 0 the
// first owner or manager of users s holds, 0 when it holds none.
func giverOf(t testing.TB, s account.Store, keyID int64) int64 {
	t.Helper()
	d := accesstest.Direct(s)
	if keyID != 0 {
		if k, found, err := d.APIKeyByID(t.Context(), keyID); err != nil || found {
			if err != nil {
				t.Fatalf("APIKeyByID: %v", err)
			}
			return k.UserID
		}
		return 0
	}
	users, err := d.ListUsers(t.Context())
	if err != nil {
		t.Fatalf("ListUsers: %v", err)
	}
	for i := range users {
		if users[i].Owner || users[i].May(access.RightUsers) {
			return users[i].ID
		}
	}
	return 0
}
