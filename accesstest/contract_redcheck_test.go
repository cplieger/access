package accesstest

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"maps"
	"math"
	"os"
	"os/exec"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// variantEnv names the broken store TestRedCheckVariant runs the contract on.
const variantEnv = "ACCESSTEST_STORE_CONTRACT_VARIANT"

// variant is one broken store and the contract subtests it must fail.
type variant struct {
	make func() (func(*testing.T) account.Store, ContractConfig)
	// fails lists the subtest paths, under TestRedCheckVariant, that must
	// fail; with only, no other subtest may.
	fails []string
	// mention is text the failure output must hold, such as a field path.
	mention []string
	only    bool
}

// memVariant runs the contract with the zero config on stores wrap makes.
func memVariant(wrap func(m *MemStore) account.Store) func() (func(*testing.T) account.Store, ContractConfig) {
	return func() (func(*testing.T) account.Store, ContractConfig) {
		return func(*testing.T) account.Store { return wrap(NewMemStore()) }, ContractConfig{}
	}
}

// txVariant is a MemStore whose Update and View hand fn the tx wrap makes,
// so a variant that breaks a Tx method breaks it wherever account reaches
// it; View's tx still refuses every write.
type txVariant struct {
	*MemStore
	wrap func(v vtx) account.Tx
}

// vtx is the tx a variant wraps and the state under it: an Update's
// private copy, or the published snapshot in a View.
type vtx struct {
	account.Tx
	m *memTx
}

func (s *txVariant) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error {
		m := tx.(*memTx)
		return fn(s.wrap(vtx{m, m}))
	})
}

func (s *txVariant) View(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.View(ctx, func(tx account.Tx) error {
		return fn(readTx{s.wrap(vtx{tx, tx.(readTx).Tx.(*memTx)})})
	})
}

// brokenTx runs the contract with the zero config on MemStores whose every
// transaction runs through the tx wrap makes.
func brokenTx(wrap func(v vtx) account.Tx) func() (func(*testing.T) account.Store, ContractConfig) {
	return memVariant(func(m *MemStore) account.Store { return &txVariant{MemStore: m, wrap: wrap} })
}

// inTx runs a write's body on t, an Update's private copy.
func inTx(t *memTx, fn func(tx *memTx) (bool, error)) error {
	_, err := fn(t)
	return err
}

// mediumVariant runs the contract on fault stores over media tune breaks.
func mediumVariant(tune func(m *medium)) func() (func(*testing.T) account.Store, ContractConfig) {
	return func() (func(*testing.T) account.Store, ContractConfig) {
		return faultConfig(
			func(med *medium) account.Store { tune(med); return openFaultStore(med) },
			func(old account.Store) account.Store { return old.(*faultStore).reopen() },
		)
	}
}

func faultStoreVariant(wrap func(f *faultStore) account.Store) func() (func(*testing.T) account.Store, ContractConfig) {
	return func() (func(*testing.T) account.Store, ContractConfig) {
		return faultConfig(
			func(med *medium) account.Store { return wrap(openFaultStore(med)) },
			func(old account.Store) account.Store { return wrap(old.(interface{ reopen() *faultStore }).reopen()) },
		)
	}
}

var variants = map[string]variant{
	"publish-per-update": {
		make:  mediumVariant(func(m *medium) { m.take = func(int) int { return 1 } }),
		fails: []string{"rule_05_update/grouped_commit"},
	},
	"after-publish-returns-nil": {
		make:  mediumVariant(func(m *medium) { m.confirm = func(error) error { return nil } }),
		fails: []string{"rule_10_durability/create_session_after_publish", "rule_10_durability/failure_update_after_publish", "rule_10_durability/update_after_publish"},
	},
	"aliases-handle": {
		make: memVariant(func(m *MemStore) account.Store {
			h := &aliasedHandles{handles: map[int64][]byte{}}
			return &txVariant{MemStore: m, wrap: func(v vtx) account.Tx { return aliasHandleTx{v, h} }}
		}),
		fails: []string{"rule_02_ownership/user"},
	},
	"normalises-usernames": {
		make:  brokenTx(func(v vtx) account.Tx { return foldingStore{v} }),
		fails: []string{"rule_03_canonical_usernames"},
	},
	"reads-wait-on-sweeper-writes": {
		make:  faultStoreVariant(func(f *faultStore) account.Store { return &sweeperLockStore{faultStore: f} }),
		fails: []string{"rule_16_reads_never_wait/sweeper_write"}, only: true,
	},
	"consume-keeps-expired": {
		make:  brokenTx(func(v vtx) account.Tx { return keepsExpiredStore{v} }),
		fails: []string{"rule_07_expiry/consume"},
	},
	"ids-recomputed-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = recomputeIDs }),
		fails: []string{"rule_17_ids_and_lineage/reopen_keys", "rule_17_ids_and_lineage/reopen_users"}, only: true,
	},
	"issued-by-ignores-list": {
		make:  brokenTx(func(v vtx) account.Tx { return issuedByAllStore{v} }),
		fails: []string{"rule_06_scoping/issued_by"},
	},
	"delete-by-id-ignores-purpose": {
		make:  brokenTx(func(v vtx) account.Tx { return anyPurposeStore{v} }),
		fails: []string{"rule_06_scoping/delete_by_id"},
	},
	"id-highest-live-plus-one": {
		make:  brokenTx(func(v vtx) account.Tx { return highestPlusOneStore{v} }),
		fails: []string{"rule_17_ids_and_lineage/never_reused_keys", "rule_17_ids_and_lineage/never_reused_users"},
	},
	"id-lowest-free": {
		make:  brokenTx(func(v vtx) account.Tx { return lowestFreeStore{v} }),
		fails: []string{"rule_17_ids_and_lineage/never_reused_keys", "rule_17_ids_and_lineage/never_reused_users"},
	},
	"lineage-not-appended": {
		make:  brokenTx(func(v vtx) account.Tx { return unappendedLineageStore{v} }),
		fails: []string{"rule_17_ids_and_lineage/lineage"},
	},
	"key-delete-drops-attributions": {
		make:  brokenTx(func(v vtx) account.Tx { return keyDropsAttributionsStore{v} }),
		fails: []string{"rule_17_ids_and_lineage/attributions"},
	},
	"user-delete-keeps-attributions": {
		make:  brokenTx(func(v vtx) account.Tx { return userKeepsAttributionsStore{v} }),
		fails: []string{"rule_05_atomicity/delete_user_cascade", "rule_17_ids_and_lineage/attributions"},
	},
	"view-writes-through": {
		make:  memVariant(func(m *MemStore) account.Store { return &writableViewStore{m} }),
		fails: []string{"rule_28_view/writes_refused"}, only: true,
	},
	"view-waits-on-update": {
		make:  memVariant(func(m *MemStore) account.Store { return &lockedViewStore{m} }),
		fails: []string{"rule_16_reads_never_wait/update", "rule_22_log/list_never_waits", "rule_28_view/beside_update"}, only: true,
	},
	"view-reads-live": {
		make:  memVariant(func(m *MemStore) account.Store { return &liveViewStore{m} }),
		fails: []string{"rule_28_view/one_snapshot"}, only: true,
	},
	"view-drops-error": {
		make:  memVariant(func(m *MemStore) account.Store { return &errorDroppingViewStore{m} }),
		fails: []string{"rule_28_view/returns_fn_error"}, only: true,
	},
	"json-codec": {
		make:  brokenTx(func(v vtx) account.Tx { return jsonCodecStore{v} }),
		fails: []string{"rule_04_uniqueness/hash_round_trip"},
	},
	"drops-session-label": {
		make:  brokenTx(func(v vtx) account.Tx { return dropLabelStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"Session.Label"},
	},
	"drops-passkey-rpid": {
		make:  brokenTx(func(v vtx) account.Tx { return dropRPIDStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"PasskeyCredential.RPID"},
	},
	"drops-token-username": {
		make:  brokenTx(func(v vtx) account.Tx { return dropTokenUsernameStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"OneTimeToken.Username"},
	},
	"narrows-failure-revision": {
		make:  brokenTx(func(v vtx) account.Tx { return narrowFailureRevisionStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"FailureCount.Revision"},
	},
	"rotation-drops-multi-factor": {
		make:  brokenTx(func(v vtx) account.Tx { return rotationDropsMultiFactorStore{v} }),
		fails: []string{"rule_20_fidelity/rotate_read"}, mention: []string{"Rotation.Next.MultiFactor"},
	},
	"idlecap-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropIdleCaps }),
		fails: []string{"rule_20_fidelity/reopen"}, mention: []string{"Session.IdleCap"}, only: true,
	},
	"live-lists-expired": {
		make:  brokenTx(func(v vtx) account.Tx { return liveListsExpiredStore{v} }),
		fails: []string{"rule_07_expiry/live_tokens"},
	},
	"cleanup-ignores-caps": {
		make:  memVariant(func(m *MemStore) account.Store { return &capsIgnoredStore{m} }),
		fails: []string{"rule_14_cleanup/caps"},
	},
	"cleanup-returns-no-refs": {
		make:  memVariant(func(m *MemStore) account.Store { return &noRefsStore{m} }),
		fails: []string{"rule_14_cleanup/deleted_set"},
	},
	"cleanup-ignores-limit": {
		make:  memVariant(func(m *MemStore) account.Store { return &unlimitedStore{m} }),
		fails: []string{"rule_14_cleanup/bound"},
	},
	"cleanup-skips-medium": {
		make:  faultStoreVariant(func(f *faultStore) account.Store { return &memoryOnlyCleanupStore{f} }),
		fails: []string{"rule_14_cleanup/deleted_set_reopen"}, only: true,
	},
	"cleanup-deletes-in-second-step": {
		make:  memVariant(func(m *MemStore) account.Store { return &twoStepCleanupStore{MemStore: m} }),
		fails: []string{"rule_14_cleanup/concurrent_delete"},
	},
	"cleanup-deletes-listed-ids": {
		make:  memVariant(func(m *MemStore) account.Store { return &twoStepCleanupStore{MemStore: m, byID: true} }),
		fails: []string{"rule_14_cleanup/concurrent_rotate"},
	},
	"cleanup-rerun-appends": {
		make:  faultStoreVariant(func(f *faultStore) account.Store { return &appendingCleanupStore{f} }),
		fails: []string{"rule_14_cleanup/rerun"}, mention: []string{"exactly once"},
	},
	"activity-unconditional": {
		make:  brokenTx(func(v vtx) account.Tx { return unconditionalActivityStore{v} }),
		fails: []string{"rule_21_activity/session"},
	},
	"touch-unconditional": {
		make:  brokenTx(func(v vtx) account.Tx { return unconditionalTouchStore{v} }),
		fails: []string{"rule_21_activity/key"},
	},
	"touch-ignores-hash": {
		make:  brokenTx(func(v vtx) account.Tx { return hashlessTouchStore{v} }),
		fails: []string{"rule_23_key_secrets/stale_touch"}, only: true,
	},
	"lookup-ignores-previous": {
		make:  brokenTx(func(v vtx) account.Tx { return currentOnlyLookupStore{v} }),
		fails: []string{"rule_23_key_secrets/clear_retired", "rule_23_key_secrets/label_write", "rule_23_key_secrets/lookup_either_hash"},
	},
	"secret-keeps-last-used": {
		make:  brokenTx(func(v vtx) account.Tx { return secretKeepsUseStore{v} }),
		fails: []string{"rule_23_key_secrets/secret_write"},
	},
	"secret-keeps-first-previous": {
		make:  brokenTx(func(v vtx) account.Tx { return firstPreviousStore{v} }),
		fails: []string{"rule_23_key_secrets/rotate_over_previous"},
	},
	"secret-keeps-replaced-current-index": {
		make:  brokenTx(func(v vtx) account.Tx { return replacedIndexStore{v} }),
		fails: []string{"rule_23_key_secrets/rotate_keeping_previous"}, only: true,
	},
	"secret-keeps-superseded-index": {
		make:  brokenTx(func(v vtx) account.Tx { return staleIndexStore{v} }),
		fails: []string{"rule_23_key_secrets/rotation_chain"}, only: true,
	},
	"previous-hash-reads-stale-record": {
		make: func() (func(*testing.T) account.Store, ContractConfig) {
			return previousVariant(func(v vtx, p *previousCopies) account.Tx { return previousSnapshotTx{v, p} })()
		},
		fails: []string{"rule_23_key_secrets/label_write", "rule_23_key_secrets/stale_touch", "rule_23_key_secrets/use_write"}, only: true,
	},
	"overlap-rotation-keeps-stale-previous": {
		make: func() (func(*testing.T) account.Store, ContractConfig) {
			return previousVariant(func(v vtx, p *previousCopies) account.Tx { return overlapRotationTx{v, p} })()
		},
		fails: []string{"rule_23_key_secrets/rotate_keeping_previous", "rule_23_key_secrets/rotate_over_previous"}, only: true,
	},
	"secret-ignores-user": {
		make:  brokenTx(func(v vtx) account.Tx { return unscopedSecretTx{v} }),
		fails: []string{"rule_06_scoping/wrong_user"}, only: true,
	},
	"delete-keeps-previous-hash": {
		make:  brokenTx(func(v vtx) account.Tx { return deleteKeepsPreviousStore{v} }),
		fails: []string{"rule_23_key_secrets/revoke_during_overlap"}, only: true,
	},
	"by-id-answers-lowest": {
		make:  brokenTx(func(v vtx) account.Tx { return lowestIDStore{v} }),
		fails: []string{"rule_23_key_secrets/lookup_by_id"}, only: true,
	},
	"clear-ignores-use": {
		make:  memVariant(func(m *MemStore) account.Store { return &clearIgnoresUseStore{m} }),
		fails: []string{"rule_23_key_secrets/clear_retired"}, only: true,
	},
	"clear-every-previous": {
		make:  memVariant(func(m *MemStore) account.Store { return &clearEveryPreviousStore{m} }),
		fails: []string{"rule_23_key_secrets/clear_retired"}, only: true,
	},
	"clear-ignores-limit": {
		make:  memVariant(func(m *MemStore) account.Store { return &clearUnlimitedStore{m} }),
		fails: []string{"rule_23_key_secrets/clear_bound"}, only: true,
	},
	"label-rewrites-secret": {
		make:  brokenTx(func(v vtx) account.Tx { return labelDropsPreviousStore{v} }),
		fails: []string{"rule_23_key_secrets/label_write"}, only: true,
	},
	"failure-delete-both-contexts": {
		make:  brokenTx(func(v vtx) account.Tx { return failureDeleteBothStore{v} }),
		fails: []string{"rule_15_failure_records/delete_one"}, only: true,
	},
	"failure-delete-absent-errors": {
		make:  brokenTx(func(v vtx) account.Tx { return failureDeleteAbsentStore{v} }),
		fails: []string{"rule_15_failure_records/delete_one"}, only: true,
	},
	"update-unisolated": {
		make:  memVariant(func(m *MemStore) account.Store { return &unisolatedUpdateStore{m} }),
		fails: []string{"rule_05_update/failure_write_back"},
	},
	"update-reads-less": {
		make:  memVariant(func(m *MemStore) account.Store { return &rightlessUpdateStore{m} }),
		fails: []string{"rule_20_fidelity/write_read_in_update"}, mention: []string{"User.Rights"}, only: true,
	},
	"sweep-unordered": {
		make:  memVariant(func(m *MemStore) account.Store { return &unorderedSweepStore{m} }),
		fails: []string{"rule_05_update/sweep_beside_update"},
	},
	"session-found-by-its-current-hash-alone": {
		make:  brokenTx(func(v vtx) account.Tx { return currentHashOnlyStore{v} }),
		fails: []string{"rule_29_session_cookies/found_by_either"},
	},
	"session-by-id-of-anybody": {
		make:  brokenTx(func(v vtx) account.Tx { return anybodysSessionStore{v} }),
		fails: []string{"rule_29_session_cookies/found_by_id"},
	},
	"settles-again": {
		make:  brokenTx(func(v vtx) account.Tx { return settlesAgainStore{v} }),
		fails: []string{"rule_29_session_cookies/settled_once"},
	},
	"rotation-refuses-stored-hash": {
		make:  brokenTx(func(v vtx) account.Tx { return storedHashRotationStore{v} }),
		fails: []string{"rule_21_activity/rotation_in_place"}, only: true,
	},
	"rotate-overwrites-activity": {
		make:  brokenTx(func(v vtx) account.Tx { return rotationOverwritesStore{v} }),
		fails: []string{"rule_21_activity/rotation"},
	},
	"fills-zero-auth-time": {
		make:  brokenTx(func(v vtx) account.Tx { return fillAuthTimeStore{v} }),
		fails: []string{"rule_11_time/zero_auth_time"}, mention: []string{"Session.AuthTime after CreateSession", "Session.AuthTime after RotateSession"},
	},
	"drops-step-up-time": {
		make:  brokenTx(func(v vtx) account.Tx { return dropStepUpTimeStore{v} }),
		fails: []string{"rule_11_time", "rule_11_time/zero_auth_time"}, mention: []string{"Session.StepUpTime =", "Session.StepUpTime after RotateSession"},
	},
}

// TestRedCheckVariant runs the contract on the variant variantEnv names;
// without it, it returns at once. TestStoreContractRedCheck runs it.
func TestRedCheckVariant(t *testing.T) {
	name := os.Getenv(variantEnv)
	if name == "" {
		return
	}
	v, ok := redCheckVariants()[name]
	if !ok {
		t.Fatalf("unknown variant %q", name)
	}
	newStore, cfg := v.make()
	StoreContract(t, newStore, cfg)
}

// TestStoreContractRedCheck proves each contract case can fail: a child run
// of every broken store must exit non-zero with its named subtests failing.
func TestStoreContractRedCheck(t *testing.T) {
	t.Parallel()
	all := redCheckVariants()
	for _, name := range slices.Sorted(maps.Keys(all)) {
		v := all[name]
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			out, err := rerun(t, "TestRedCheckVariant", variantEnv+"="+name)
			if _, ok := errors.AsType[*exec.ExitError](err); !ok {
				t.Fatalf("the child run = %v, want a non-zero exit\n%s", err, out)
			}
			for _, bad := range []string{"panic: ", "DATA RACE", "build failed"} {
				if strings.Contains(out, bad) {
					t.Fatalf("the child run reports %q, not a contract failure\n%s", bad, out)
				}
			}
			failed := reported(out, "FAIL")
			want := []string{"TestRedCheckVariant"}
			for _, p := range v.fails {
				path := "TestRedCheckVariant/" + p
				if !slices.Contains(failed, path) {
					t.Errorf("%s did not fail", path)
				}
				for i := range strings.Count(p, "/") + 1 {
					want = append(want, "TestRedCheckVariant/"+strings.Join(strings.Split(p, "/")[:i+1], "/"))
				}
			}
			slices.Sort(want)
			if want = slices.Compact(want); v.only && !slices.Equal(failed, want) {
				t.Errorf("failed %v, want only %v", failed, want)
			}
			for _, m := range v.mention {
				if !strings.Contains(out, m) {
					t.Errorf("the failure output does not mention %s", m)
				}
			}
			if t.Failed() {
				t.Logf("child output:\n%s", out)
			}
		})
	}
}

// aliasHandleTx keeps the caller's handle slice and returns it.
type aliasHandleTx struct {
	vtx
	*aliasedHandles
}

type aliasedHandles struct {
	handles map[int64][]byte
	mu      sync.Mutex
}

func (s aliasHandleTx) CreateUser(ctx context.Context, u *access.User) error {
	if err := s.Tx.CreateUser(ctx, u); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handles[u.ID] = u.WebAuthnHandle
	return nil
}

func (s aliasHandleTx) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	u, found, err := s.Tx.UserByID(ctx, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.handles[id]; ok && found {
		u.WebAuthnHandle = h
	}
	return u, found, err
}

// foldingStore lower-cases every username it is given.
type foldingStore struct{ vtx }

func (s foldingStore) CreateUser(ctx context.Context, u *access.User) error {
	u.Username = strings.ToLower(u.Username)
	return s.Tx.CreateUser(ctx, u)
}

func (s foldingStore) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	return s.Tx.UserByUsername(ctx, strings.ToLower(name))
}

// sweeperLockStore's Sweeper writes hold a lock that its View also takes,
// so a read waits out a sweep's publish.
type sweeperLockStore struct {
	*faultStore
	rw sync.RWMutex
}

func (s *sweeperLockStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	s.rw.Lock()
	defer s.rw.Unlock()
	return s.faultStore.CleanupExpiredSessions(ctx, now, timeouts, limit)
}

func (s *sweeperLockStore) View(ctx context.Context, fn func(tx account.Tx) error) error {
	s.rw.RLock()
	defer s.rw.RUnlock()
	return s.faultStore.View(ctx, fn)
}

type keepsExpiredStore struct{ vtx }

func (s keepsExpiredStore) ConsumeOneTimeToken(ctx context.Context, h access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	if tok, found, err := s.OneTimeTokenByHash(ctx, h); err != nil || (found && !tok.ExpiresAt.After(now)) {
		return access.OneTimeToken{}, false, err
	}
	return s.Tx.ConsumeOneTimeToken(ctx, h, now)
}

func recomputeIDs(committed *state) *state {
	s := committed.clone()
	s.lastUser, s.lastKey = highestLive(s.users), highestLive(s.keys)
	return s
}

func highestLive[V any](m map[int64]V) int64 {
	return slices.Max(append(slices.Collect(maps.Keys(m)), 0))
}

// anyPurposeStore deletes a token by its ID whatever its purpose.
type anyPurposeStore struct{ vtx }

func (s anyPurposeStore) DeleteOneTimeToken(ctx context.Context, id string, _ access.TokenPurpose) (access.OneTimeToken, error) {
	for _, p := range []access.TokenPurpose{access.PurposeSetup, access.PurposeInvite, purposeApp} {
		if tok, err := s.Tx.DeleteOneTimeToken(ctx, id, p); err == nil {
			return tok, nil
		}
	}
	return access.OneTimeToken{}, account.ErrNotFound
}

// issuedByAllStore deletes every key-issued token, whatever the list.
type issuedByAllStore struct{ vtx }

func (s issuedByAllStore) DeleteOneTimeTokensIssuedBy(context.Context, []int64) (int, error) {
	var n int
	err := inTx(s.m, func(tx *memTx) (bool, error) {
		n = tx.deleteTokens(func(tok access.OneTimeToken) bool { return tok.IssuedByKey != 0 })
		return true, nil
	})
	return n, err
}

// highestPlusOneStore lowers its counters to the highest live ID on delete.
type highestPlusOneStore struct{ vtx }

func (s highestPlusOneStore) lower() error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		tx.s.lastUser, tx.s.lastKey = highestLive(tx.s.users), highestLive(tx.s.keys)
		return true, nil
	})
}

func (s highestPlusOneStore) DeleteUser(ctx context.Context, id int64) error {
	return errors.Join(s.Tx.DeleteUser(ctx, id), s.lower())
}

func (s highestPlusOneStore) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return errors.Join(s.Tx.DeleteAPIKey(ctx, ref), s.lower())
}

// lowestFreeStore assigns the lowest free user and key ID.
type lowestFreeStore struct{ vtx }

func lowestFree[V any](m map[int64]V) int64 {
	id := int64(1)
	for ; ; id++ {
		if _, taken := m[id]; !taken {
			return id
		}
	}
}

func (s lowestFreeStore) CreateUser(ctx context.Context, u *access.User) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		last := tx.s.lastUser
		tx.s.lastUser = lowestFree(tx.s.users) - 1
		err := tx.CreateUser(ctx, u)
		tx.s.lastUser = max(last, tx.s.lastUser)
		return true, err
	})
}

func (s lowestFreeStore) CreateAPIKey(ctx context.Context, k *access.Key) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		last := tx.s.lastKey
		tx.s.lastKey = lowestFree(tx.s.keys) - 1
		err := tx.CreateAPIKey(ctx, k)
		tx.s.lastKey = max(last, tx.s.lastKey)
		return true, err
	})
}

// unappendedLineageStore stores LineageIDs as given, without the new ID.
type unappendedLineageStore struct{ vtx }

func (s unappendedLineageStore) CreateAPIKey(ctx context.Context, k *access.Key) error {
	given := slices.Clone(k.LineageIDs)
	return inTx(s.m, func(tx *memTx) (bool, error) {
		err := tx.CreateAPIKey(ctx, k)
		if err == nil {
			stored := tx.s.keys[k.ID]
			stored.LineageIDs = given
			tx.s.keys[k.ID] = stored
		}
		return true, err
	})
}

// keyDropsAttributionsStore deletes the attributions naming a deleted key.
type keyDropsAttributionsStore struct{ vtx }

func (s keyDropsAttributionsStore) dropNaming(ids []int64) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		tx.s.attributions = slices.DeleteFunc(tx.s.attributions, func(a access.KeyAttribution) bool {
			return slices.ContainsFunc(ids, a.Contains)
		})
		return true, nil
	})
}

func (s keyDropsAttributionsStore) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return errors.Join(s.Tx.DeleteAPIKey(ctx, ref), s.dropNaming([]int64{ref.ID}))
}

func (s keyDropsAttributionsStore) DeleteUserAPIKeys(ctx context.Context, userID int64) ([]int64, error) {
	ids, err := s.Tx.DeleteUserAPIKeys(ctx, userID)
	return ids, errors.Join(err, s.dropNaming(ids))
}

// userKeepsAttributionsStore leaves a deleted user's attributions.
type userKeepsAttributionsStore struct{ vtx }

func (s userKeepsAttributionsStore) DeleteUser(ctx context.Context, id int64) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		kept := slices.Clone(tx.s.attributions)
		err := tx.DeleteUser(ctx, id)
		tx.s.attributions = kept
		return true, err
	})
}

// jsonCodecStore returns every record through encoding/json, as a store
// persisting it that way would, losing each json:"-" field.
type jsonCodecStore struct{ vtx }

func viaJSON[T any](v *T) *T {
	if v == nil {
		return nil
	}
	b, err := json.Marshal(v)
	out := new(T)
	if err == nil {
		err = json.Unmarshal(b, out)
	}
	if err != nil {
		panic(err)
	}
	return out
}

func (s jsonCodecStore) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	u, found, err := s.Tx.UserByID(ctx, id)
	return viaJSON(u), found, err
}

func (s jsonCodecStore) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	sess, found, err := s.Tx.SessionByHash(ctx, h)
	return viaJSON(sess), found, err
}

func (s jsonCodecStore) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	k, found, err := s.Tx.APIKeyByHash(ctx, h)
	return viaJSON(k), found, err
}

func (s jsonCodecStore) OneTimeTokenByHash(ctx context.Context, h access.Hash) (access.OneTimeToken, bool, error) {
	tok, found, err := s.Tx.OneTimeTokenByHash(ctx, h)
	return *viaJSON(&tok), found, err
}

// dropLabelStore writes every session without its Label.
type dropLabelStore struct{ vtx }

func (s dropLabelStore) CreateSession(ctx context.Context, sess *access.Session) error {
	cp := *sess
	cp.Label = ""
	return s.Tx.CreateSession(ctx, &cp)
}

// rotationDropsMultiFactorStore rotates every session without its
// MultiFactor, as a store writing a rotation field by field may.
type rotationDropsMultiFactorStore struct{ vtx }

func (s rotationDropsMultiFactorStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	rot.Next.MultiFactor = false
	return s.Tx.RotateSession(ctx, rot)
}

// fillAuthTimeStore writes a session whose AuthTime is zero with its
// CreatedAt instead, as a store that maps the zero time to a default does.
type fillAuthTimeStore struct{ vtx }

func (s fillAuthTimeStore) CreateSession(ctx context.Context, sess *access.Session) error {
	cp := *sess
	if cp.AuthTime.IsZero() {
		cp.AuthTime = cp.CreatedAt
	}
	return s.Tx.CreateSession(ctx, &cp)
}

func (s fillAuthTimeStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	if rot.Next.AuthTime.IsZero() {
		rot.Next.AuthTime = rot.Next.CreatedAt
	}
	return s.Tx.RotateSession(ctx, rot)
}

// dropStepUpTimeStore writes every session without its StepUpTime, as a
// store that serializes a session field by field and misses the new one
// does.
type dropStepUpTimeStore struct{ vtx }

func (s dropStepUpTimeStore) CreateSession(ctx context.Context, sess *access.Session) error {
	cp := *sess
	cp.StepUpTime = time.Time{}
	return s.Tx.CreateSession(ctx, &cp)
}

func (s dropStepUpTimeStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	rot.Next.StepUpTime = time.Time{}
	return s.Tx.RotateSession(ctx, rot)
}

// dropRPIDStore writes every passkey without its RPID.
type dropRPIDStore struct{ vtx }

func (s dropRPIDStore) CreatePasskey(ctx context.Context, p *access.PasskeyCredential) error {
	cp := p.Clone()
	cp.RPID = ""
	err := s.Tx.CreatePasskey(ctx, cp)
	p.ID = cp.ID
	return err
}

// dropTokenUsernameStore writes every one-time token without its
// Username, as a store writing a token field by field may.
type dropTokenUsernameStore struct{ vtx }

func (s dropTokenUsernameStore) CreateOneTimeToken(ctx context.Context, tok access.OneTimeToken) error {
	tok.Username = ""
	return s.Tx.CreateOneTimeToken(ctx, tok)
}

// narrowFailureRevisionStore keeps only the low 32 bits of every failure
// record's Revision, as a store mapping a record field by field into a
// narrower column may; one that drops the field fails the same way.
type narrowFailureRevisionStore struct{ vtx }

func (s narrowFailureRevisionStore) PutAuthFailure(ctx context.Context, f account.FailureCount) error {
	f.Revision &= math.MaxUint32
	return s.Tx.PutAuthFailure(ctx, f)
}

// dropIdleCaps is a medium that never wrote Session.IdleCap to disk.
func dropIdleCaps(committed *state) *state {
	s := committed.clone()
	for k, sess := range s.sessions {
		sess.IdleCap = 0
		s.sessions[k] = sess
	}
	return s
}

// liveListsExpiredStore lists tokens without the expiry check.
type liveListsExpiredStore struct{ vtx }

func (s liveListsExpiredStore) LiveOneTimeTokens(ctx context.Context, ps []access.TokenPurpose, _ time.Time) ([]access.OneTimeToken, error) {
	return s.Tx.LiveOneTimeTokens(ctx, ps, time.Time{})
}

// capsIgnoredStore sweeps as if no session had a cap.
type capsIgnoredStore struct{ *MemStore }

func (s *capsIgnoredStore) CleanupExpiredSessions(_ context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	var refs []access.SessionRef
	err := s.write(func(tx *memTx) (bool, error) {
		for key, sess := range tx.s.sessions {
			uncapped := sess
			uncapped.IdleCap, uncapped.AbsoluteCap = 0, 0
			if len(refs) < limit && access.ValidateSession(&uncapped, timeouts, now) != nil {
				refs = append(refs, refOf(&sess))
				tx.deleteSession(key)
			}
		}
		return true, nil
	})
	return refs, err
}

// noRefsStore deletes but reports nothing.
type noRefsStore struct{ *MemStore }

func (s *noRefsStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	_, err := s.MemStore.CleanupExpiredSessions(ctx, now, timeouts, limit)
	return nil, err
}

// unlimitedStore deletes every expired session in one call.
type unlimitedStore struct{ *MemStore }

func (s *unlimitedStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, _ int) ([]access.SessionRef, error) {
	return s.MemStore.CleanupExpiredSessions(ctx, now, timeouts, math.MaxInt)
}

// memoryOnlyCleanupStore deletes from the in-memory snapshot, but its
// medium never receives the deletes, so a reopen brings the rows back.
type memoryOnlyCleanupStore struct{ *faultStore }

func (s *memoryOnlyCleanupStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	before := s.mem.snap.Load()
	refs, err := s.faultStore.CleanupExpiredSessions(ctx, now, timeouts, limit)
	lost := map[access.HashKey]access.Session{}
	for _, ref := range refs {
		key := before.sessionIDs[ref.ID]
		lost[key] = before.sessions[key]
	}
	s.med.mu.Lock()
	defer s.med.mu.Unlock()
	prev := s.med.reload
	s.med.reload = func(st *state) *state {
		if prev != nil {
			st = prev(st)
		}
		c := st.clone()
		for key, sess := range lost {
			c.sessions[key], c.sessionIDs[sess.ID] = sess, key
		}
		return c
	}
	return refs, err
}

// appendingCleanupStore appends each run's refs of a grouped commit to one
// slice instead of building them afresh.
type appendingCleanupStore struct{ *faultStore }

func (s *appendingCleanupStore) CleanupExpiredSessions(_ context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	var refs []access.SessionRef
	err := s.commit(func(tx *memTx) error {
		refs = append(refs, tx.cleanup(now, timeouts, limit)...)
		return nil
	})
	return refs, err
}

// twoStepCleanupStore lists under the writer mutex, releases it, signals
// its window, and only then deletes: what is still there, or with byID
// whatever row now holds each listed ID. It returns every listed ref.
type twoStepCleanupStore struct {
	*MemStore
	listed  chan struct{}
	release chan struct{}
	byID    bool
	hookMu  sync.Mutex
}

func (s *twoStepCleanupStore) armCleanupWindow() (<-chan struct{}, func()) {
	s.hookMu.Lock()
	defer s.hookMu.Unlock()
	listed, release := make(chan struct{}), make(chan struct{})
	s.listed, s.release = listed, release
	return listed, sync.OnceFunc(func() { close(release) })
}

// window signals an armed hook and waits for its release.
func (s *twoStepCleanupStore) window() {
	s.hookMu.Lock()
	listed, release := s.listed, s.release
	s.listed, s.release = nil, nil
	s.hookMu.Unlock()
	if listed != nil {
		close(listed)
		<-release
	}
}

func (s *twoStepCleanupStore) CleanupExpiredSessions(ctx context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	if limit < 1 {
		return nil, errLimit
	}
	s.mu.Lock()
	snap := s.snap.Load()
	var listed []access.Session
	for key := range snap.sessions {
		if sess := snap.sessions[key]; len(listed) < limit && access.ValidateSession(&sess, timeouts, now) != nil {
			listed = append(listed, sess)
		}
	}
	s.mu.Unlock()
	s.window()
	refs := make([]access.SessionRef, 0, len(listed))
	for i := range listed {
		sess := &listed[i]
		refs = append(refs, refOf(sess))
		if !s.byID {
			if err := s.Update(ctx, func(tx account.Tx) error { return tx.DeleteSessionByHash(ctx, sess.TokenHash) }); err != nil {
				return nil, err
			}
			continue
		}
		if err := s.write(func(tx *memTx) (bool, error) {
			key, ok := tx.s.sessionIDs[sess.ID]
			if ok {
				tx.deleteSession(key)
			}
			return ok, nil
		}); err != nil {
			return nil, err
		}
	}
	return refs, nil
}

// unconditionalActivityStore writes every activity, older ones included.
type unconditionalActivityStore struct{ vtx }

func (s unconditionalActivityStore) UpdateSessionActivity(_ context.Context, h access.Hash, act access.SessionActivity) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		sess, ok := tx.s.sessions[h.Key()]
		if ok {
			sess.LastActivity, sess.LastIP = act.At, act.IP
			tx.s.sessions[h.Key()] = sess
		}
		return ok, nil
	})
}

// unconditionalTouchStore writes every touch, older ones included.
type unconditionalTouchStore struct{ vtx }

func (s unconditionalTouchStore) TouchAPIKey(_ context.Context, id int64, _ access.Hash, at time.Time) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		k, ok := tx.s.keys[id]
		if ok {
			k.LastUsedAt = at
			tx.s.keys[id] = k
		}
		return ok, nil
	})
}

// currentHashOnlyStore finds no session by the cookie before.
type currentHashOnlyStore struct{ vtx }

func (s currentHashOnlyStore) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	sess, found, err := s.Tx.SessionByHash(ctx, h)
	if !found || !sess.TokenHash.Equal(h) {
		return nil, false, err
	}
	return sess, true, nil
}

// anybodysSessionStore finds a session by its ID whatever ref.UserID names.
type anybodysSessionStore struct{ vtx }

func (s anybodysSessionStore) SessionByID(ctx context.Context, ref access.SessionRef) (*access.Session, bool, error) {
	if key, ok := s.m.s.sessionIDs[ref.ID]; ok {
		ref.UserID = s.m.s.sessions[key].UserID
	}
	return s.Tx.SessionByID(ctx, ref)
}

// settlesAgainStore moves PreviousUntil at every call.
type settlesAgainStore struct{ vtx }

func (s settlesAgainStore) SettleSession(ctx context.Context, ref access.SessionRef, h access.Hash, until time.Time) error {
	if sess, found, err := s.SessionByID(ctx, ref); err != nil || !found || !sess.TokenHash.Equal(h) || sess.PreviousHash.IsZero() {
		return err
	}
	return inTx(s.m, func(tx *memTx) (bool, error) {
		sess := tx.s.sessions[h.Key()]
		sess.PreviousUntil = until
		tx.s.sessions[h.Key()] = sess
		return true, nil
	})
}

// rotationOverwritesStore writes Next's activity as given.
type rotationOverwritesStore struct{ vtx }

func (s rotationOverwritesStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	if err := s.Tx.RotateSession(ctx, rot); err != nil {
		return err
	}
	return inTx(s.m, func(tx *memTx) (bool, error) {
		key := rot.Next.TokenHash.Key()
		sess := tx.s.sessions[key]
		sess.LastActivity, sess.LastIP = rot.Next.LastActivity, rot.Next.LastIP
		tx.s.sessions[key] = sess
		return true, nil
	})
}

// storedHashRotationStore refuses a rotation onto any stored TokenHash, its
// own included, as a store that inserts the new row under a unique hash
// index before it deletes the old one does.
type storedHashRotationStore struct{ vtx }

func (s storedHashRotationStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	if _, taken := s.m.s.sessions[rot.Next.TokenHash.Key()]; taken {
		return errHashTaken
	}
	return s.Tx.RotateSession(ctx, rot)
}

// hashlessTouchStore keeps rule 21's time order but ignores the hash.
type hashlessTouchStore struct{ vtx }

func (s hashlessTouchStore) TouchAPIKey(ctx context.Context, id int64, _ access.Hash, at time.Time) error {
	k, ok := s.m.s.keys[id]
	if !ok {
		return nil
	}
	return s.Tx.TouchAPIKey(ctx, id, k.KeyHash, at)
}

// currentOnlyLookupStore finds a key by its KeyHash alone.
type currentOnlyLookupStore struct{ vtx }

func (s currentOnlyLookupStore) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	k, found, err := s.Tx.APIKeyByHash(ctx, h)
	if err != nil || !found || !k.KeyHash.Equal(h) {
		return nil, false, err
	}
	return k, true, nil
}

// lowestIDStore answers APIKeyByID with the stored key of the lowest ID,
// whichever ID it is asked for.
type lowestIDStore struct{ vtx }

func (s lowestIDStore) APIKeyByID(ctx context.Context, _ int64) (*access.Key, bool, error) {
	keys, err := s.ListAPIKeys(ctx)
	if err != nil || len(keys) == 0 {
		return nil, false, err
	}
	return &keys[0], true, nil
}

// restoreKey runs write on tx and then puts back what keep copies from the
// key as it was before.
func restoreKey(tx *memTx, id int64, write func() error, keep func(before access.Key, after *access.Key)) error {
	before := tx.s.keys[id]
	if err := write(); err != nil {
		return err
	}
	if k, ok := tx.s.keys[id]; ok {
		tx.unindexKey(id)
		keep(before, &k)
		tx.putKey(&k)
	}
	return nil
}

// secretKeepsUseStore leaves LastUsedAt as it was across a rotation.
type secretKeepsUseStore struct{ vtx }

func (s secretKeepsUseStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	return restoreKey(s.m, ref.ID, func() error { return s.Tx.UpdateAPIKeySecret(ctx, ref, sec) },
		func(before access.Key, after *access.Key) { after.LastUsedAt = before.LastUsedAt })
}

// firstPreviousStore keeps an existing previous secret through a second
// rotation.
type firstPreviousStore struct{ vtx }

func (s firstPreviousStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	return restoreKey(s.m, ref.ID, func() error { return s.Tx.UpdateAPIKeySecret(ctx, ref, sec) },
		func(before access.Key, after *access.Key) {
			if !before.PreviousHash.IsZero() {
				after.PreviousHash = before.PreviousHash
			}
		})
}

// staleIndexStore leaves the superseded previous hash in the index.
type staleIndexStore struct{ vtx }

func (s staleIndexStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := s.m.s.keys[ref.ID]
	if err := s.Tx.UpdateAPIKeySecret(ctx, ref, sec); err != nil || before.PreviousHash.IsZero() {
		return err
	}
	return edit(s.m, func(st *state) { st.keyHashes[before.PreviousHash.Key()] = ref.ID })
}

// replacedIndexStore leaves the replaced current hash in the index when a
// rotation keeps the stored previous secret.
type replacedIndexStore struct{ vtx }

func (s replacedIndexStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := s.m.s.keys[ref.ID]
	if err := s.Tx.UpdateAPIKeySecret(ctx, ref, sec); err != nil || before.KeyHash.Equal(sec.PreviousHash) {
		return err
	}
	return edit(s.m, func(st *state) { st.keyHashes[before.KeyHash.Key()] = ref.ID })
}

// previousCopies holds, per previous hash, the key record a variant serves
// for a lookup by that hash; one per store, shared by its transactions.
type previousCopies struct {
	prev map[access.HashKey]access.Key
	mu   sync.Mutex
}

func (p *previousCopies) put(h access.Hash, k access.Key) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.prev[h.Key()] = *k.Clone()
}

// serve answers a lookup that matched a key's previous hash with the copy
// held for that hash.
func (p *previousCopies) serve(ctx context.Context, tx account.KeyStore, h access.Hash) (*access.Key, bool, error) {
	k, found, err := tx.APIKeyByHash(ctx, h)
	if err != nil || !found || k.KeyHash.Equal(h) {
		return k, found, err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if snap, ok := p.prev[h.Key()]; ok {
		return snap.Clone(), true, nil
	}
	return k, true, nil
}

func previousVariant(wrap func(v vtx, p *previousCopies) account.Tx) func() (func(*testing.T) account.Store, ContractConfig) {
	return memVariant(func(m *MemStore) account.Store {
		p := &previousCopies{prev: map[access.HashKey]access.Key{}}
		return &txVariant{MemStore: m, wrap: func(v vtx) account.Tx { return wrap(v, p) }}
	})
}

// previousSnapshotTx keeps, under a rotated key's previous hash, the
// record as the rotation wrote it, so a later touch or label write shows
// through the current hash alone: a store that indexes records by hash and
// re-indexes only KeyHash on a write.
type previousSnapshotTx struct {
	vtx
	*previousCopies
}

func (t previousSnapshotTx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	if err := t.Tx.UpdateAPIKeySecret(ctx, ref, sec); err != nil {
		return err
	}
	t.put(sec.PreviousHash, t.m.s.keys[ref.ID])
	return nil
}

func (t previousSnapshotTx) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	return t.serve(ctx, t.Tx, h)
}

// overlapRotationTx keeps, under the PreviousHash a rotation writes over a
// key already holding one, the record as it stood before that write: a
// stale copy under that hash.
type overlapRotationTx struct {
	vtx
	*previousCopies
}

func (t overlapRotationTx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := t.m.s.keys[ref.ID]
	if err := t.Tx.UpdateAPIKeySecret(ctx, ref, sec); err != nil {
		return err
	}
	if !before.PreviousHash.IsZero() {
		t.put(sec.PreviousHash, before)
	}
	return nil
}

func (t overlapRotationTx) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	return t.serve(ctx, t.Tx, h)
}

// unscopedSecretTx rotates a key whatever ref.UserID names.
type unscopedSecretTx struct{ vtx }

func (t unscopedSecretTx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	ref.UserID = t.m.s.keys[ref.ID].UserID
	return t.Tx.UpdateAPIKeySecret(ctx, ref, sec)
}

// deleteKeepsPreviousStore leaves a deleted key's previous hash indexed.
type deleteKeepsPreviousStore struct{ vtx }

func (s deleteKeepsPreviousStore) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	before := s.m.s.keys[ref.ID]
	if err := s.Tx.DeleteAPIKey(ctx, ref); err != nil || before.PreviousHash.IsZero() {
		return err
	}
	return edit(s.m, func(st *state) { st.keyHashes[before.PreviousHash.Key()] = ref.ID })
}

// clearWhere clears, in one write, the previous secret of up to limit keys
// retired reports.
func clearWhere(s *MemStore, limit int, retired func(k access.Key) bool) (int, error) {
	n := 0
	err := s.write(func(tx *memTx) (bool, error) {
		for _, id := range slices.Sorted(maps.Keys(tx.s.keys)) {
			if k := tx.s.keys[id]; n < limit && !k.PreviousHash.IsZero() && retired(k) {
				tx.unindexKey(id)
				k.PreviousHash, k.PreviousUntil = access.Hash{}, time.Time{}
				tx.putKey(&k)
				n++
			}
		}
		return n > 0, nil
	})
	return n, err
}

// clearIgnoresUseStore clears only on the bound, never on a use.
type clearIgnoresUseStore struct{ *MemStore }

func (s *clearIgnoresUseStore) ClearRetiredAPIKeySecrets(_ context.Context, now time.Time, limit int) (int, error) {
	return clearWhere(s.MemStore, limit, func(k access.Key) bool { return !k.PreviousUntil.After(now) })
}

// clearEveryPreviousStore clears every previous secret, live ones included.
type clearEveryPreviousStore struct{ *MemStore }

func (s *clearEveryPreviousStore) ClearRetiredAPIKeySecrets(_ context.Context, _ time.Time, limit int) (int, error) {
	return clearWhere(s.MemStore, limit, func(access.Key) bool { return true })
}

// clearUnlimitedStore ignores the limit.
type clearUnlimitedStore struct{ *MemStore }

func (s *clearUnlimitedStore) ClearRetiredAPIKeySecrets(_ context.Context, now time.Time, _ int) (int, error) {
	return clearWhere(s.MemStore, math.MaxInt, func(k access.Key) bool { return !now.Before(k.PreviousUntil) || !k.LastUsedAt.IsZero() })
}

// labelDropsPreviousStore drops the previous secret when it renames.
type labelDropsPreviousStore struct{ vtx }

func (s labelDropsPreviousStore) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	return restoreKey(s.m, ref.ID, func() error { return s.Tx.UpdateAPIKeyLabel(ctx, ref, label) },
		func(_ access.Key, after *access.Key) {
			after.PreviousHash, after.PreviousUntil = access.Hash{}, time.Time{}
		})
}

// failureDeleteBothStore's one-record delete removes the record in both
// trust contexts.
type failureDeleteBothStore struct{ vtx }

func (s failureDeleteBothStore) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	return s.DeleteAuthFailures(ctx, ref.Name, []access.Method{ref.Method})
}

// failureDeleteAbsentStore refuses a one-record delete of an absent record.
type failureDeleteAbsentStore struct{ vtx }

func (s failureDeleteAbsentStore) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	if _, found, err := s.AuthFailure(ctx, ref); err != nil || !found {
		return cmp.Or(err, errors.New("no such failure record"))
	}
	return s.Tx.DeleteAuthFailure(ctx, ref)
}

// rightlessUpdateStore's Update reads a user without the rights View reads.
type rightlessUpdateStore struct{ *MemStore }

func (s *rightlessUpdateStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(rightlessTx{tx}) })
}

type rightlessTx struct{ account.Tx }

func (t rightlessTx) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	u, found, err := t.Tx.UserByID(ctx, id)
	if found {
		u.Rights = nil
	}
	return u, found, err
}

// unorderedSweepStore's session sweep publishes without the writer lock.
type unorderedSweepStore struct{ *MemStore }

func (s *unorderedSweepStore) CleanupExpiredSessions(_ context.Context, now time.Time, timeouts access.SessionTimeouts, limit int) ([]access.SessionRef, error) {
	tx := &memTx{s: s.snap.Load().clone()}
	refs := tx.cleanup(now, timeouts, limit)
	s.snap.Store(tx.s)
	return refs, nil
}

// unisolatedUpdateStore runs each Update on the state of its start, without
// the writer lock, and publishes it over whatever committed since.
type unisolatedUpdateStore struct{ *MemStore }

func (s *unisolatedUpdateStore) Update(_ context.Context, fn func(account.Tx) error) error {
	tx := &memTx{s: s.snap.Load().clone()}
	if err := fn(tx); err != nil {
		return err
	}
	s.snap.Store(tx.s)
	return nil
}
