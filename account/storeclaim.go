package account

import (
	"fmt"
	"reflect"
	"sync"
)

// claims maps each Store value a live Service runs over to that Service.
// The owed cancellations and the name locks live in one Service, so a
// second Service over the same Store would redeem a secret the first
// still refuses.
var claims = struct {
	live map[Store]*Service
	mu   sync.Mutex
}{live: map[Store]*Service{}}

// checkComparable refuses a Store whose dynamic value cannot key claims,
// where a map index would panic.
func checkComparable(st Store) error {
	if !reflect.ValueOf(st).Comparable() {
		return fmt.Errorf("account: Config.Store of type %T is not comparable, so New cannot tell whether a live Service runs over it; pass a pointer", st)
	}
	return nil
}

// claimStore records s as the one live Service over s.store, or answers
// ErrStoreInUse while another holds it.
func claimStore(s *Service) error {
	claims.mu.Lock()
	defer claims.mu.Unlock()
	if _, held := claims.live[s.store]; held {
		return ErrStoreInUse
	}
	claims.live[s.store] = s
	return nil
}

// releaseStore ends s's claim; a claim a later Service holds is kept, so
// a repeated Shutdown never frees it.
func releaseStore(s *Service) {
	claims.mu.Lock()
	defer claims.mu.Unlock()
	if claims.live[s.store] == s {
		delete(claims.live, s.store)
	}
}
