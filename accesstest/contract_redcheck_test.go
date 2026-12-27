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
		fails: []string{"rule_10_durability/update_after_publish", "rule_10_durability/create_session_after_publish", "rule_10_durability/failure_update_after_publish"},
	},
	"aliases-handle": {
		make:  memVariant(func(m *MemStore) account.Store { return &aliasHandleStore{MemStore: m, handles: map[int64][]byte{}} }),
		fails: []string{"rule_02_ownership/user"},
	},
	"normalises-usernames": {
		make:  memVariant(func(m *MemStore) account.Store { return &foldingStore{m} }),
		fails: []string{"rule_03_canonical_usernames"},
	},
	"reads-take-writer-lock": {
		make:  memVariant(func(m *MemStore) account.Store { return &lockedReadsStore{m} }),
		fails: []string{"rule_16_reads_never_wait/update"},
	},
	"reads-wait-on-direct-writes": {
		make:  faultStoreVariant(func(f *faultStore) account.Store { return &directLockStore{faultStore: f} }),
		fails: []string{"rule_16_reads_never_wait/direct_write"}, only: true,
	},
	"consume-keeps-expired": {
		make:  memVariant(func(m *MemStore) account.Store { return &keepsExpiredStore{m} }),
		fails: []string{"rule_07_expiry/consume"},
	},
	"ids-recomputed-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = recomputeIDs }),
		fails: []string{"rule_17_ids_and_lineage/reopen_users", "rule_17_ids_and_lineage/reopen_keys", "via_tx/rule_17_ids_and_lineage/reopen_users", "via_tx/rule_17_ids_and_lineage/reopen_keys"}, only: true,
	},
	"issued-by-ignores-list": {
		make:  memVariant(func(m *MemStore) account.Store { return &issuedByAllStore{m} }),
		fails: []string{"rule_06_scoping/issued_by"},
	},
	"token-by-hash-drops-issuer": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropIssuerStore{MemStore: m, path: opTokenByHash} }),
		fails: []string{"rule_20_fidelity/token_reads"},
	},
	"token-list-drops-issuer": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropIssuerStore{MemStore: m, path: opLiveTokens} }),
		fails: []string{"rule_20_fidelity/token_reads"},
	},
	"token-consume-drops-issuer": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropIssuerStore{MemStore: m, path: opConsumeToken} }),
		fails: []string{"rule_20_fidelity/token_reads"},
	},
	"token-delete-drops-issuer": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropIssuerStore{MemStore: m, path: opDeleteToken} }),
		fails: []string{"rule_20_fidelity/token_reads"},
	},
	"token-reads-drop-session-issuer": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropIssuerStore{MemStore: m, sessionOnly: true} }),
		fails: []string{"rule_20_fidelity/token_reads"},
	},
	"invites-by-user-keeps-expired": {
		make:  memVariant(func(m *MemStore) account.Store { return &liveInvitesOnlyStore{m} }),
		fails: []string{"rule_06_scoping/invites_by_user"},
	},
	"delete-by-id-ignores-purpose": {
		make:  memVariant(func(m *MemStore) account.Store { return &anyPurposeStore{m} }),
		fails: []string{"rule_06_scoping/delete_by_id"},
	},
	"id-highest-live-plus-one": {
		make:  memVariant(func(m *MemStore) account.Store { return &highestPlusOneStore{m} }),
		fails: []string{"rule_17_ids_and_lineage/never_reused_users", "rule_17_ids_and_lineage/never_reused_keys"},
	},
	"id-lowest-free": {
		make:  memVariant(func(m *MemStore) account.Store { return &lowestFreeStore{m} }),
		fails: []string{"rule_17_ids_and_lineage/never_reused_users", "rule_17_ids_and_lineage/never_reused_keys"},
	},
	"lineage-not-appended": {
		make:  memVariant(func(m *MemStore) account.Store { return &unappendedLineageStore{m} }),
		fails: []string{"rule_17_ids_and_lineage/lineage"},
	},
	"key-delete-drops-attributions": {
		make:  memVariant(func(m *MemStore) account.Store { return &keyDropsAttributionsStore{m} }),
		fails: []string{"rule_17_ids_and_lineage/attributions"},
	},
	"user-delete-keeps-attributions": {
		make:  memVariant(func(m *MemStore) account.Store { return &userKeepsAttributionsStore{m} }),
		fails: []string{"rule_05_atomicity/delete_user_cascade", "rule_17_ids_and_lineage/attributions"},
	},
	"json-codec": {
		make:  memVariant(func(m *MemStore) account.Store { return &jsonCodecStore{m} }),
		fails: []string{"rule_04_uniqueness/hash_round_trip"},
	},
	"drops-session-label": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropLabelStore{m} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"Session.Label"},
	},
	"drops-passkey-rpid": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropRPIDStore{m} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"PasskeyCredential.RPID"},
	},
	"drops-token-username": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropTokenUsernameStore{m} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"OneTimeToken.Username"},
	},
	"narrows-failure-revision": {
		make:  memVariant(func(m *MemStore) account.Store { return &narrowFailureRevisionStore{m} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"FailureCount.Revision"},
	},
	"rotation-drops-multi-factor": {
		make:  memVariant(func(m *MemStore) account.Store { return &rotationDropsMultiFactorStore{m} }),
		fails: []string{"rule_20_fidelity/rotate_read"}, mention: []string{"Rotation.Next.MultiFactor"},
	},
	"idlecap-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropIdleCaps }),
		fails: []string{"rule_20_fidelity/reopen", "via_tx/rule_20_fidelity/reopen"}, mention: []string{"Session.IdleCap"}, only: true,
	},
	"live-lists-expired": {
		make:  memVariant(func(m *MemStore) account.Store { return &liveListsExpiredStore{m} }),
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
		make:  memVariant(func(m *MemStore) account.Store { return &unconditionalActivityStore{m} }),
		fails: []string{"rule_21_activity/session"},
	},
	"touch-unconditional": {
		make:  memVariant(func(m *MemStore) account.Store { return &unconditionalTouchStore{m} }),
		fails: []string{"rule_21_activity/key"},
	},
	"touch-ignores-hash": {
		make:  memVariant(func(m *MemStore) account.Store { return &hashlessTouchStore{m} }),
		fails: []string{"rule_23_key_secrets/stale_touch"}, only: true,
	},
	"lookup-ignores-previous": {
		make:  memVariant(func(m *MemStore) account.Store { return &currentOnlyLookupStore{m} }),
		fails: []string{"rule_23_key_secrets/lookup_either_hash", "rule_23_key_secrets/clear_retired", "rule_23_key_secrets/label_write"},
	},
	"secret-keeps-last-used": {
		make:  memVariant(func(m *MemStore) account.Store { return &secretKeepsUseStore{m} }),
		fails: []string{"rule_23_key_secrets/secret_write"},
	},
	"secret-keeps-first-previous": {
		make:  memVariant(func(m *MemStore) account.Store { return &firstPreviousStore{m} }),
		fails: []string{"rule_23_key_secrets/rotate_over_previous"},
	},
	"secret-keeps-replaced-current-index": {
		make:  memVariant(func(m *MemStore) account.Store { return &replacedIndexStore{m} }),
		fails: []string{"rule_23_key_secrets/rotate_keeping_previous"}, only: true,
	},
	"secret-keeps-superseded-index": {
		make:  memVariant(func(m *MemStore) account.Store { return &staleIndexStore{m} }),
		fails: []string{"rule_23_key_secrets/rotation_chain"}, only: true,
	},
	"previous-hash-reads-stale-record": {
		make: memVariant(func(m *MemStore) account.Store {
			return &previousSnapshotStore{MemStore: m, prev: map[access.HashKey]access.Key{}}
		}),
		fails: []string{"rule_23_key_secrets/stale_touch", "rule_23_key_secrets/label_write"}, only: true,
	},
	"overlap-rotation-keeps-stale-previous": {
		make: memVariant(func(m *MemStore) account.Store {
			return &overlapRotationStore{MemStore: m, prev: map[access.HashKey]access.Key{}}
		}),
		fails: []string{"rule_23_key_secrets/rotate_over_previous", "rule_23_key_secrets/rotate_keeping_previous"}, only: true,
	},
	"tx-overlap-rotation-keeps-stale-previous": {
		make: memVariant(func(m *MemStore) account.Store {
			return &overlapRotationStore{MemStore: m, prev: map[access.HashKey]access.Key{}, viaTx: true}
		}),
		fails: []string{"via_tx/rule_23_key_secrets/rotate_over_previous", "via_tx/rule_23_key_secrets/rotate_keeping_previous"}, only: true,
	},
	"tx-label-drops-previous": {
		make:  memVariant(func(m *MemStore) account.Store { return &txLabelDropsPreviousStore{m} }),
		fails: []string{"via_tx/rule_23_key_secrets/label_write"}, only: true,
	},
	"secret-ignores-user": {
		make:  memVariant(func(m *MemStore) account.Store { return &unscopedSecretStore{m} }),
		fails: []string{"rule_06_scoping/wrong_user", "via_tx/rule_06_scoping/wrong_user"}, only: true,
	},
	"delete-keeps-previous-hash": {
		make:  memVariant(func(m *MemStore) account.Store { return &deleteKeepsPreviousStore{m} }),
		fails: []string{"rule_23_key_secrets/revoke_during_overlap"}, only: true,
	},
	"by-id-answers-lowest": {
		make:  memVariant(func(m *MemStore) account.Store { return &lowestIDStore{m} }),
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
		make:  memVariant(func(m *MemStore) account.Store { return &labelDropsPreviousStore{m} }),
		fails: []string{"rule_23_key_secrets/label_write"}, only: true,
	},
	"failure-delete-both-contexts": {
		make:  memVariant(func(m *MemStore) account.Store { return &failureDeleteBothStore{m} }),
		fails: []string{"rule_15_failure_records/delete_one"}, only: true,
	},
	"failure-tx-delete-both-contexts": {
		make:  memVariant(func(m *MemStore) account.Store { return &txFailureDeleteBothStore{m} }),
		fails: []string{"via_tx/rule_15_failure_records/delete_one"}, only: true,
	},
	"failure-delete-absent-errors": {
		make:  memVariant(func(m *MemStore) account.Store { return &failureDeleteAbsentStore{m} }),
		fails: []string{"rule_15_failure_records/delete_one"}, only: true,
	},
	"failure-tx-delete-absent-errors": {
		make:  memVariant(func(m *MemStore) account.Store { return &txFailureDeleteAbsentStore{m} }),
		fails: []string{"via_tx/rule_15_failure_records/delete_one"}, only: true,
	},
	"failure-delete-unordered": {
		make:  memVariant(func(m *MemStore) account.Store { return &unorderedFailureDeleteStore{m} }),
		fails: []string{"rule_05_update/failure_write_back"}, only: true,
	},
	"failure-put-unordered": {
		make:  memVariant(func(m *MemStore) account.Store { return &unorderedFailurePutStore{m} }),
		fails: []string{"rule_05_update/failure_write_back"}, only: true,
	},
	"update-unisolated": {
		make:  memVariant(func(m *MemStore) account.Store { return &unisolatedUpdateStore{m} }),
		fails: []string{"rule_05_update/failure_write_back"},
	},
	"rotation-refuses-stored-hash": {
		make:  memVariant(func(m *MemStore) account.Store { return &storedHashRotationStore{m} }),
		fails: []string{"rule_21_activity/rotation_in_place"}, only: true,
	},
	"rotate-overwrites-activity": {
		make:  memVariant(func(m *MemStore) account.Store { return &rotationOverwritesStore{m} }),
		fails: []string{"rule_21_activity/rotation"},
	},
	"fills-zero-auth-time": {
		make:  memVariant(func(m *MemStore) account.Store { return &fillAuthTimeStore{m} }),
		fails: []string{"rule_11_time/zero_auth_time"}, mention: []string{"Session.AuthTime after CreateSession", "Session.AuthTime after RotateSession"},
	},
	"drops-step-up-time": {
		make:  memVariant(func(m *MemStore) account.Store { return &dropStepUpTimeStore{m} }),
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

// aliasHandleStore keeps the caller's handle slice and returns it.
type aliasHandleStore struct {
	*MemStore
	handles map[int64][]byte
	mu      sync.Mutex
}

func (s *aliasHandleStore) CreateUser(ctx context.Context, u *access.User) error {
	if err := s.MemStore.CreateUser(ctx, u); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.handles[u.ID] = u.WebAuthnHandle
	return nil
}

func (s *aliasHandleStore) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	u, found, err := s.MemStore.UserByID(ctx, id)
	s.mu.Lock()
	defer s.mu.Unlock()
	if h, ok := s.handles[id]; ok && found {
		u.WebAuthnHandle = h
	}
	return u, found, err
}

// foldingStore lower-cases every username it is given.
type foldingStore struct{ *MemStore }

func (s *foldingStore) CreateUser(ctx context.Context, u *access.User) error {
	u.Username = strings.ToLower(u.Username)
	return s.MemStore.CreateUser(ctx, u)
}

func (s *foldingStore) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	return s.MemStore.UserByUsername(ctx, strings.ToLower(name))
}

// lockedReadsStore takes the writer mutex for its reads.
type lockedReadsStore struct{ *MemStore }

func (s *lockedReadsStore) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().SessionByHash(ctx, h)
}

func (s *lockedReadsStore) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().UserByUsername(ctx, name)
}

func (s *lockedReadsStore) UserCount(ctx context.Context) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.view().UserCount(ctx)
}

// directLockStore's single-call session writes hold a lock that its reads
// also take, so a read waits out a direct write's publish.
type directLockStore struct {
	*faultStore
	rw sync.RWMutex
}

func (s *directLockStore) CreateSession(ctx context.Context, sess *access.Session) error {
	s.rw.Lock()
	defer s.rw.Unlock()
	return s.faultStore.CreateSession(ctx, sess)
}

func (s *directLockStore) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	s.rw.RLock()
	defer s.rw.RUnlock()
	return s.faultStore.SessionByHash(ctx, h)
}

func (s *directLockStore) UserByUsername(ctx context.Context, name string) (*access.User, bool, error) {
	s.rw.RLock()
	defer s.rw.RUnlock()
	return s.faultStore.UserByUsername(ctx, name)
}

func (s *directLockStore) UserCount(ctx context.Context) (int, error) {
	s.rw.RLock()
	defer s.rw.RUnlock()
	return s.faultStore.UserCount(ctx)
}

type keepsExpiredStore struct{ *MemStore }

func (s *keepsExpiredStore) ConsumeOneTimeToken(ctx context.Context, h access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	if tok, found, err := s.OneTimeTokenByHash(ctx, h); err != nil || (found && !tok.ExpiresAt.After(now)) {
		return access.OneTimeToken{}, false, err
	}
	return s.MemStore.ConsumeOneTimeToken(ctx, h, now)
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
type anyPurposeStore struct{ *MemStore }

func (s *anyPurposeStore) DeleteOneTimeToken(ctx context.Context, id string, _ access.TokenPurpose) (access.OneTimeToken, error) {
	for _, p := range []access.TokenPurpose{access.PurposeSetup, access.PurposeInvite, purposeApp} {
		if tok, err := s.MemStore.DeleteOneTimeToken(ctx, id, p); err == nil {
			return tok, nil
		}
	}
	return access.OneTimeToken{}, account.ErrNotFound
}

// issuedByAllStore deletes every key-issued token, whatever the list.
type issuedByAllStore struct{ *MemStore }

func (s *issuedByAllStore) DeleteOneTimeTokensIssuedBy(context.Context, []int64) (int, error) {
	var n int
	err := s.write(func(tx *memTx) (bool, error) {
		n = tx.deleteTokens(func(tok access.OneTimeToken) bool { return tok.IssuedByKey != 0 })
		return true, nil
	})
	return n, err
}

// highestPlusOneStore lowers its counters to the highest live ID on delete.
type highestPlusOneStore struct{ *MemStore }

func (s *highestPlusOneStore) lower() error {
	return s.write(func(tx *memTx) (bool, error) {
		tx.s.lastUser, tx.s.lastKey = highestLive(tx.s.users), highestLive(tx.s.keys)
		return true, nil
	})
}

func (s *highestPlusOneStore) DeleteUser(ctx context.Context, id int64) error {
	return errors.Join(s.MemStore.DeleteUser(ctx, id), s.lower())
}

func (s *highestPlusOneStore) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return errors.Join(s.MemStore.DeleteAPIKey(ctx, ref), s.lower())
}

// lowestFreeStore assigns the lowest free user and key ID.
type lowestFreeStore struct{ *MemStore }

func lowestFree[V any](m map[int64]V) int64 {
	id := int64(1)
	for ; ; id++ {
		if _, taken := m[id]; !taken {
			return id
		}
	}
}

func (s *lowestFreeStore) CreateUser(ctx context.Context, u *access.User) error {
	return s.write(func(tx *memTx) (bool, error) {
		last := tx.s.lastUser
		tx.s.lastUser = lowestFree(tx.s.users) - 1
		err := tx.CreateUser(ctx, u)
		tx.s.lastUser = max(last, tx.s.lastUser)
		return true, err
	})
}

func (s *lowestFreeStore) CreateAPIKey(ctx context.Context, k *access.Key) error {
	return s.write(func(tx *memTx) (bool, error) {
		last := tx.s.lastKey
		tx.s.lastKey = lowestFree(tx.s.keys) - 1
		err := tx.CreateAPIKey(ctx, k)
		tx.s.lastKey = max(last, tx.s.lastKey)
		return true, err
	})
}

// unappendedLineageStore stores LineageIDs as given, without the new ID.
type unappendedLineageStore struct{ *MemStore }

func (s *unappendedLineageStore) CreateAPIKey(ctx context.Context, k *access.Key) error {
	given := slices.Clone(k.LineageIDs)
	return s.write(func(tx *memTx) (bool, error) {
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
type keyDropsAttributionsStore struct{ *MemStore }

func (s *keyDropsAttributionsStore) dropNaming(ids []int64) error {
	return s.write(func(tx *memTx) (bool, error) {
		tx.s.attributions = slices.DeleteFunc(tx.s.attributions, func(a access.KeyAttribution) bool {
			return slices.ContainsFunc(ids, a.Contains)
		})
		return true, nil
	})
}

func (s *keyDropsAttributionsStore) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	return errors.Join(s.MemStore.DeleteAPIKey(ctx, ref), s.dropNaming([]int64{ref.ID}))
}

func (s *keyDropsAttributionsStore) DeleteUserAPIKeys(ctx context.Context, userID int64) ([]int64, error) {
	ids, err := s.MemStore.DeleteUserAPIKeys(ctx, userID)
	return ids, errors.Join(err, s.dropNaming(ids))
}

// userKeepsAttributionsStore leaves a deleted user's attributions.
type userKeepsAttributionsStore struct{ *MemStore }

func (s *userKeepsAttributionsStore) DeleteUser(ctx context.Context, id int64) error {
	return s.write(func(tx *memTx) (bool, error) {
		kept := slices.Clone(tx.s.attributions)
		err := tx.DeleteUser(ctx, id)
		tx.s.attributions = kept
		return true, err
	})
}

// jsonCodecStore returns every record through encoding/json, as a store
// persisting it that way would, losing each json:"-" field.
type jsonCodecStore struct{ *MemStore }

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

func (s *jsonCodecStore) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	u, found, err := s.MemStore.UserByID(ctx, id)
	return viaJSON(u), found, err
}

func (s *jsonCodecStore) SessionByHash(ctx context.Context, h access.Hash) (*access.Session, bool, error) {
	sess, found, err := s.MemStore.SessionByHash(ctx, h)
	return viaJSON(sess), found, err
}

func (s *jsonCodecStore) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	k, found, err := s.MemStore.APIKeyByHash(ctx, h)
	return viaJSON(k), found, err
}

func (s *jsonCodecStore) OneTimeTokenByHash(ctx context.Context, h access.Hash) (access.OneTimeToken, bool, error) {
	tok, found, err := s.MemStore.OneTimeTokenByHash(ctx, h)
	return *viaJSON(&tok), found, err
}

// dropLabelStore writes every session without its Label.
type dropLabelStore struct{ *MemStore }

func (s *dropLabelStore) CreateSession(ctx context.Context, sess *access.Session) error {
	cp := *sess
	cp.Label = ""
	return s.MemStore.CreateSession(ctx, &cp)
}

// rotationDropsMultiFactorStore rotates every session without its
// MultiFactor, as a store writing a rotation field by field may.
type rotationDropsMultiFactorStore struct{ *MemStore }

func (s *rotationDropsMultiFactorStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	rot.Next.MultiFactor = false
	return s.MemStore.RotateSession(ctx, rot)
}

// fillAuthTimeStore writes a session whose AuthTime is zero with its
// CreatedAt instead, as a store that maps the zero time to a default does.
type fillAuthTimeStore struct{ *MemStore }

func (s *fillAuthTimeStore) CreateSession(ctx context.Context, sess *access.Session) error {
	cp := *sess
	if cp.AuthTime.IsZero() {
		cp.AuthTime = cp.CreatedAt
	}
	return s.MemStore.CreateSession(ctx, &cp)
}

func (s *fillAuthTimeStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	if rot.Next.AuthTime.IsZero() {
		rot.Next.AuthTime = rot.Next.CreatedAt
	}
	return s.MemStore.RotateSession(ctx, rot)
}

// dropStepUpTimeStore writes every session without its StepUpTime, as a
// store that serializes a session field by field and misses the new one
// does.
type dropStepUpTimeStore struct{ *MemStore }

func (s *dropStepUpTimeStore) CreateSession(ctx context.Context, sess *access.Session) error {
	cp := *sess
	cp.StepUpTime = time.Time{}
	return s.MemStore.CreateSession(ctx, &cp)
}

func (s *dropStepUpTimeStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	rot.Next.StepUpTime = time.Time{}
	return s.MemStore.RotateSession(ctx, rot)
}

// dropRPIDStore writes every passkey without its RPID.
type dropRPIDStore struct{ *MemStore }

func (s *dropRPIDStore) CreatePasskey(ctx context.Context, p *access.PasskeyCredential) error {
	cp := p.Clone()
	cp.RPID = ""
	err := s.MemStore.CreatePasskey(ctx, cp)
	p.ID = cp.ID
	return err
}

// dropTokenUsernameStore writes every one-time token without its
// Username, as a store writing a token field by field may.
type dropTokenUsernameStore struct{ *MemStore }

func (s *dropTokenUsernameStore) CreateOneTimeToken(ctx context.Context, tok access.OneTimeToken) error {
	tok.Username = ""
	return s.MemStore.CreateOneTimeToken(ctx, tok)
}

// narrowFailureRevisionStore keeps only the low 32 bits of every failure
// record's Revision, as a store mapping a record field by field into a
// narrower column may; one that drops the field fails the same way.
type narrowFailureRevisionStore struct{ *MemStore }

func (s *narrowFailureRevisionStore) PutAuthFailure(ctx context.Context, f account.FailureCount) error {
	f.Revision &= math.MaxUint32
	return s.MemStore.PutAuthFailure(ctx, f)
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
type liveListsExpiredStore struct{ *MemStore }

func (s *liveListsExpiredStore) LiveOneTimeTokens(ctx context.Context, ps []access.TokenPurpose, _ time.Time) ([]access.OneTimeToken, error) {
	return s.MemStore.LiveOneTimeTokens(ctx, ps, time.Time{})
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
			if err := s.DeleteSessionByHash(ctx, sess.TokenHash); err != nil {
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
type unconditionalActivityStore struct{ *MemStore }

func (s *unconditionalActivityStore) UpdateSessionActivity(_ context.Context, h access.Hash, act access.SessionActivity) error {
	return s.write(func(tx *memTx) (bool, error) {
		sess, ok := tx.s.sessions[h.Key()]
		if ok {
			sess.LastActivity, sess.LastIP = act.At, act.IP
			tx.s.sessions[h.Key()] = sess
		}
		return ok, nil
	})
}

// unconditionalTouchStore writes every touch, older ones included.
type unconditionalTouchStore struct{ *MemStore }

func (s *unconditionalTouchStore) TouchAPIKey(_ context.Context, id int64, _ access.Hash, at time.Time) error {
	return s.write(func(tx *memTx) (bool, error) {
		k, ok := tx.s.keys[id]
		if ok {
			k.LastUsedAt = at
			tx.s.keys[id] = k
		}
		return ok, nil
	})
}

// rotationOverwritesStore writes Next's activity as given.
type rotationOverwritesStore struct{ *MemStore }

func (s *rotationOverwritesStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	if err := s.MemStore.RotateSession(ctx, rot); err != nil {
		return err
	}
	return s.write(func(tx *memTx) (bool, error) {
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
type storedHashRotationStore struct{ *MemStore }

func (s *storedHashRotationStore) RotateSession(ctx context.Context, rot account.Rotation) error {
	if _, taken := s.snap.Load().sessions[rot.Next.TokenHash.Key()]; taken {
		return errHashTaken
	}
	return s.MemStore.RotateSession(ctx, rot)
}

// hashlessTouchStore keeps rule 21's time order but ignores the hash.
type hashlessTouchStore struct{ *MemStore }

func (s *hashlessTouchStore) TouchAPIKey(ctx context.Context, id int64, _ access.Hash, at time.Time) error {
	k, ok := s.snap.Load().keys[id]
	if !ok {
		return nil
	}
	return s.MemStore.TouchAPIKey(ctx, id, k.KeyHash, at)
}

// currentOnlyLookupStore finds a key by its KeyHash alone.
type currentOnlyLookupStore struct{ *MemStore }

func (s *currentOnlyLookupStore) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	k, found, err := s.MemStore.APIKeyByHash(ctx, h)
	if err != nil || !found || !k.KeyHash.Equal(h) {
		return nil, false, err
	}
	return k, true, nil
}

// lowestIDStore answers APIKeyByID with the stored key of the lowest ID,
// whichever ID it is asked for.
type lowestIDStore struct{ *MemStore }

func (s *lowestIDStore) APIKeyByID(ctx context.Context, _ int64) (*access.Key, bool, error) {
	keys, err := s.ListAPIKeys(ctx)
	if err != nil || len(keys) == 0 {
		return nil, false, err
	}
	return &keys[0], true, nil
}

// restoreKey runs write on s and then puts back what keep copies from the
// key as it was before.
func restoreKey(s *MemStore, id int64, write func() error, keep func(before access.Key, after *access.Key)) error {
	before := s.snap.Load().keys[id]
	if err := write(); err != nil {
		return err
	}
	return s.write(func(tx *memTx) (bool, error) {
		k, ok := tx.s.keys[id]
		if ok {
			tx.unindexKey(id)
			keep(before, &k)
			tx.putKey(&k)
		}
		return ok, nil
	})
}

// secretKeepsUseStore leaves LastUsedAt as it was across a rotation.
type secretKeepsUseStore struct{ *MemStore }

func (s *secretKeepsUseStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	return restoreKey(s.MemStore, ref.ID, func() error { return s.MemStore.UpdateAPIKeySecret(ctx, ref, sec) },
		func(before access.Key, after *access.Key) { after.LastUsedAt = before.LastUsedAt })
}

// firstPreviousStore keeps an existing previous secret through a second
// rotation.
type firstPreviousStore struct{ *MemStore }

func (s *firstPreviousStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	return restoreKey(s.MemStore, ref.ID, func() error { return s.MemStore.UpdateAPIKeySecret(ctx, ref, sec) },
		func(before access.Key, after *access.Key) {
			if !before.PreviousHash.IsZero() {
				after.PreviousHash = before.PreviousHash
			}
		})
}

// staleIndexStore leaves the superseded previous hash in the index.
type staleIndexStore struct{ *MemStore }

func (s *staleIndexStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := s.snap.Load().keys[ref.ID]
	if err := s.MemStore.UpdateAPIKeySecret(ctx, ref, sec); err != nil || before.PreviousHash.IsZero() {
		return err
	}
	return edit(s.MemStore, func(st *state) { st.keyHashes[before.PreviousHash.Key()] = ref.ID })
}

// replacedIndexStore leaves the replaced current hash in the index when a
// rotation keeps the stored previous secret.
type replacedIndexStore struct{ *MemStore }

func (s *replacedIndexStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := s.snap.Load().keys[ref.ID]
	if err := s.MemStore.UpdateAPIKeySecret(ctx, ref, sec); err != nil || before.KeyHash.Equal(sec.PreviousHash) {
		return err
	}
	return edit(s.MemStore, func(st *state) { st.keyHashes[before.KeyHash.Key()] = ref.ID })
}

// previousSnapshotStore keeps, under a rotated key's previous hash, the
// record as the rotation wrote it, so a later touch or label write shows
// through the current hash alone: a store that indexes records by hash and
// re-indexes only KeyHash on a write.
type previousSnapshotStore struct {
	*MemStore
	mu   sync.Mutex
	prev map[access.HashKey]access.Key
}

func (s *previousSnapshotStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	if err := s.MemStore.UpdateAPIKeySecret(ctx, ref, sec); err != nil {
		return err
	}
	after := s.snap.Load().keys[ref.ID]
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prev[sec.PreviousHash.Key()] = *after.Clone()
	return nil
}

func (s *previousSnapshotStore) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	return servePrevious(ctx, s.MemStore, &s.mu, s.prev, h)
}

// overlapRotationStore keeps, under the PreviousHash a rotation writes over
// a key already holding one, the record as it stood before that write: a
// stale copy under that hash. With viaTx it does so only inside an Update,
// for the rotation and the lookups there, else only on the Store.
type overlapRotationStore struct {
	*MemStore
	prev  map[access.HashKey]access.Key
	mu    sync.Mutex
	viaTx bool
}

func (s *overlapRotationStore) keep(before access.Key, sec access.KeySecret) {
	if before.PreviousHash.IsZero() {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.prev[sec.PreviousHash.Key()] = *before.Clone()
}

func (s *overlapRotationStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := s.snap.Load().keys[ref.ID]
	if err := s.MemStore.UpdateAPIKeySecret(ctx, ref, sec); err != nil || s.viaTx {
		return err
	}
	s.keep(before, sec)
	return nil
}

func (s *overlapRotationStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	if !s.viaTx {
		return s.MemStore.Update(ctx, fn)
	}
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(overlapRotationTx{tx.(*memTx), s}) })
}

type overlapRotationTx struct {
	*memTx
	store *overlapRotationStore
}

func (t overlapRotationTx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	before := t.s.keys[ref.ID]
	if err := t.memTx.UpdateAPIKeySecret(ctx, ref, sec); err != nil {
		return err
	}
	t.store.keep(before, sec)
	return nil
}

func (t overlapRotationTx) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	return servePrevious(ctx, t.memTx, &t.store.mu, t.store.prev, h)
}

func (s *overlapRotationStore) APIKeyByHash(ctx context.Context, h access.Hash) (*access.Key, bool, error) {
	return servePrevious(ctx, s.MemStore, &s.mu, s.prev, h)
}

// servePrevious answers a lookup that matched a key's previous hash with
// the copy prev holds for that hash.
func servePrevious(ctx context.Context, m account.KeyStore, mu *sync.Mutex, prev map[access.HashKey]access.Key, h access.Hash) (*access.Key, bool, error) {
	k, found, err := m.APIKeyByHash(ctx, h)
	if err != nil || !found || k.KeyHash.Equal(h) {
		return k, found, err
	}
	mu.Lock()
	defer mu.Unlock()
	if snap, ok := prev[h.Key()]; ok {
		return snap.Clone(), true, nil
	}
	return k, true, nil
}

// unscopedSecretStore rotates a key whatever ref.UserID names, in a
// single call and inside an Update.
type unscopedSecretStore struct{ *MemStore }

type unscopedSecretTx struct{ *memTx }

func (t unscopedSecretTx) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	ref.UserID = t.s.keys[ref.ID].UserID
	return t.memTx.UpdateAPIKeySecret(ctx, ref, sec)
}

func (s *unscopedSecretStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(unscopedSecretTx{tx.(*memTx)}) })
}

func (s *unscopedSecretStore) UpdateAPIKeySecret(ctx context.Context, ref access.KeyRef, sec access.KeySecret) error {
	return s.write(func(tx *memTx) (bool, error) { return true, unscopedSecretTx{tx}.UpdateAPIKeySecret(ctx, ref, sec) })
}

// deleteKeepsPreviousStore leaves a deleted key's previous hash indexed.
type deleteKeepsPreviousStore struct{ *MemStore }

func (s *deleteKeepsPreviousStore) DeleteAPIKey(ctx context.Context, ref access.KeyRef) error {
	before := s.snap.Load().keys[ref.ID]
	if err := s.MemStore.DeleteAPIKey(ctx, ref); err != nil || before.PreviousHash.IsZero() {
		return err
	}
	return edit(s.MemStore, func(st *state) { st.keyHashes[before.PreviousHash.Key()] = ref.ID })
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
type labelDropsPreviousStore struct{ *MemStore }

func (s *labelDropsPreviousStore) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	return restoreKey(s.MemStore, ref.ID, func() error { return s.MemStore.UpdateAPIKeyLabel(ctx, ref, label) },
		func(_ access.Key, after *access.Key) {
			after.PreviousHash, after.PreviousUntil = access.Hash{}, time.Time{}
		})
}

// txLabelDropsPreviousStore drops the previous secret on a label write
// inside an Update, and only there.
type txLabelDropsPreviousStore struct{ *MemStore }

type txLabelDropsPreviousTx struct{ *memTx }

func (s *txLabelDropsPreviousStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txLabelDropsPreviousTx{tx.(*memTx)}) })
}

func (t txLabelDropsPreviousTx) UpdateAPIKeyLabel(ctx context.Context, ref access.KeyRef, label string) error {
	if err := t.memTx.UpdateAPIKeyLabel(ctx, ref, label); err != nil {
		return err
	}
	k := t.s.keys[ref.ID]
	t.unindexKey(ref.ID)
	k.PreviousHash, k.PreviousUntil = access.Hash{}, time.Time{}
	t.putKey(&k)
	return nil
}

// failureDeleteBothStore's one-record delete removes the record in both
// trust contexts.
type failureDeleteBothStore struct{ *MemStore }

func (s *failureDeleteBothStore) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	return s.DeleteAuthFailures(ctx, ref.Name, []access.Method{ref.Method})
}

// txFailureDeleteBothStore's one-record delete removes the record in both
// trust contexts inside an Update, and only there.
type txFailureDeleteBothStore struct{ *MemStore }

type txFailureDeleteBothTx struct{ *memTx }

func (s *txFailureDeleteBothStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txFailureDeleteBothTx{tx.(*memTx)}) })
}

func (t txFailureDeleteBothTx) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	return t.DeleteAuthFailures(ctx, ref.Name, []access.Method{ref.Method})
}

// failureDeleteAbsentStore refuses a one-record delete of an absent record.
type failureDeleteAbsentStore struct{ *MemStore }

func (s *failureDeleteAbsentStore) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	if _, found, err := s.AuthFailure(ctx, ref); err != nil || !found {
		return cmp.Or(err, errors.New("no such failure record"))
	}
	return s.MemStore.DeleteAuthFailure(ctx, ref)
}

// txFailureDeleteAbsentStore refuses a one-record delete of an absent record
// inside an Update, and only there.
type txFailureDeleteAbsentStore struct{ *MemStore }

type txFailureDeleteAbsentTx struct{ *memTx }

func (s *txFailureDeleteAbsentStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txFailureDeleteAbsentTx{tx.(*memTx)}) })
}

func (t txFailureDeleteAbsentTx) DeleteAuthFailure(ctx context.Context, ref account.FailureRef) error {
	if _, found, err := t.AuthFailure(ctx, ref); err != nil || !found {
		return cmp.Or(err, errors.New("no such failure record"))
	}
	return t.memTx.DeleteAuthFailure(ctx, ref)
}

// unorderedFailureDeleteStore's single-call DeleteAuthFailures publishes
// without the writer lock, so it is not ordered against an Update.
type unorderedFailureDeleteStore struct{ *MemStore }

func (s *unorderedFailureDeleteStore) DeleteAuthFailures(ctx context.Context, name string, methods []access.Method) error {
	for {
		old := s.snap.Load()
		tx := &memTx{s: old.clone()}
		if err := tx.DeleteAuthFailures(ctx, name, methods); err != nil {
			return err
		}
		if s.snap.CompareAndSwap(old, tx.s) {
			return nil
		}
	}
}

// unorderedFailurePutStore's single-call PutAuthFailure publishes without
// the writer lock, so it is not ordered against an Update.
type unorderedFailurePutStore struct{ *MemStore }

func (s *unorderedFailurePutStore) PutAuthFailure(ctx context.Context, f account.FailureCount) error {
	for {
		old := s.snap.Load()
		tx := &memTx{s: old.clone()}
		if err := tx.PutAuthFailure(ctx, f); err != nil {
			return err
		}
		if s.snap.CompareAndSwap(old, tx.s) {
			return nil
		}
	}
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

// liveInvitesOnlyStore deletes a user's invites but keeps the expired ones.
type liveInvitesOnlyStore struct{ *MemStore }

func (s *liveInvitesOnlyStore) DeleteInvitesIssuedByUser(_ context.Context, userID int64) (int, error) {
	var n int
	err := s.write(func(tx *memTx) (bool, error) {
		n = tx.deleteTokens(func(tok access.OneTimeToken) bool {
			return userID != 0 && tok.Purpose == access.PurposeInvite && tok.IssuedByUser == userID && tok.ExpiresAt.After(epoch)
		})
		return n > 0, nil
	})
	return n, err
}

// dropIssuerStore answers an invite without its IssuedByUser through the
// one read path names, as an invite-specific decoder may; with sessionOnly,
// through every read, but only for an invite with no IssuedByKey.
type dropIssuerStore struct {
	*MemStore
	path        string
	sessionOnly bool
}

func (s *dropIssuerStore) drop(path string, tok access.OneTimeToken) access.OneTimeToken {
	if tok.Purpose == access.PurposeInvite && (path == s.path || s.sessionOnly && tok.IssuedByKey == 0) {
		tok.IssuedByUser = 0
	}
	return tok
}

func (s *dropIssuerStore) OneTimeTokenByHash(ctx context.Context, hash access.Hash) (access.OneTimeToken, bool, error) {
	tok, found, err := s.MemStore.OneTimeTokenByHash(ctx, hash)
	return s.drop(opTokenByHash, tok), found, err
}

func (s *dropIssuerStore) LiveOneTimeTokens(ctx context.Context, purposes []access.TokenPurpose, now time.Time) ([]access.OneTimeToken, error) {
	toks, err := s.MemStore.LiveOneTimeTokens(ctx, purposes, now)
	for i := range toks {
		toks[i] = s.drop(opLiveTokens, toks[i])
	}
	return toks, err
}

func (s *dropIssuerStore) ConsumeOneTimeToken(ctx context.Context, hash access.Hash, now time.Time) (access.OneTimeToken, bool, error) {
	tok, found, err := s.MemStore.ConsumeOneTimeToken(ctx, hash, now)
	return s.drop(opConsumeToken, tok), found, err
}

func (s *dropIssuerStore) DeleteOneTimeToken(ctx context.Context, id string, purpose access.TokenPurpose) (access.OneTimeToken, error) {
	tok, err := s.MemStore.DeleteOneTimeToken(ctx, id, purpose)
	return s.drop(opDeleteToken, tok), err
}
