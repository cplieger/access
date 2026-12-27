package accesstest

import (
	"cmp"
	"context"
	"maps"
	"slices"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

// recordVariants are the broken stores for rules 24 to 27 and the new
// record fields of rules 5 and 20.
var recordVariants = map[string]variant{
	"totp-delete-keeps-record": {
		make:  brokenTx(func(v vtx) account.Tx { return totpDeleteNoopStore{v} }),
		fails: []string{"rule_24_user_records/list_totp", "rule_24_user_records/totp/one_per_user"}, only: true,
	},
	"recovery-set-keeps-first": {
		make:  brokenTx(func(v vtx) account.Tx { return recoveryKeepsFirstStore{v} }),
		fails: []string{"rule_24_user_records/recovery_code/one_per_user"}, only: true,
	},
	"temporary-delete-clears-all": {
		make:  brokenTx(func(v vtx) account.Tx { return temporaryDeleteAllStore{v} }),
		fails: []string{"rule_24_user_records/temporary_password/one_per_user"}, only: true,
	},
	"list-totp-includes-after": {
		make:  brokenTx(func(v vtx) account.Tx { return listTOTPInclusiveStore{v} }),
		fails: []string{"rule_24_user_records/list_totp"}, only: true,
	},
	"list-totp-ignores-limit": {
		make:  brokenTx(func(v vtx) account.Tx { return listTOTPUnlimitedStore{v} }),
		fails: []string{"rule_24_user_records/list_totp"}, only: true,
	},
	"user-delete-keeps-records": {
		make:  brokenTx(func(v vtx) account.Tx { return userKeepsRecordsStore{v} }),
		fails: []string{"rule_05_atomicity/delete_user_cascade"}, only: true,
	},
	"drops-totp-last-step": {
		make:  brokenTx(func(v vtx) account.Tx { return dropLastStepStore{v} }),
		fails: []string{"rule_20_fidelity/write_read", "rule_24_user_records/totp/one_per_user"}, mention: []string{"TOTP.LastStep"},
	},
	"drops-temporary-dormant": {
		make:  brokenTx(func(v vtx) account.Tx { return dropDormantStore{v} }),
		fails: []string{"rule_20_fidelity/write_read", "rule_24_user_records/temporary_password/one_per_user"}, mention: []string{"TemporaryPassword.Dormant"},
	},
	"drops-user-owner": {
		make:  brokenTx(func(v vtx) account.Tx { return dropOwnerStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"User.Owner"}, only: true,
	},
	"drops-user-recovery-generation": {
		make:  brokenTx(func(v vtx) account.Tx { return dropGenerationStore{v} }),
		fails: []string{"rule_20_fidelity/write_read"}, mention: []string{"User.RecoveryGeneration"}, only: true,
	},
	"update-drops-recovery-generation": {
		make:  brokenTx(func(v vtx) account.Tx { return updateDropsGenerationStore{v} }),
		fails: []string{"rule_20_fidelity/update_read"}, mention: []string{"User.RecoveryGeneration"}, only: true,
	},
	"update-drops-notices-seen": {
		make:  brokenTx(func(v vtx) account.Tx { return updateDropsNoticesStore{v} }),
		fails: []string{"rule_20_fidelity/update_read"}, mention: []string{"User.NoticesSeen"}, only: true,
	},
	"drops-waiting-approval": {
		make:  brokenTx(func(v vtx) account.Tx { return dropWaitingStore{v} }),
		fails: []string{"rule_20_fidelity/write_read", "rule_25_waiting_users"}, mention: []string{"User.WaitingApproval"},
	},
	"waiting-by-id": {
		make:  brokenTx(func(v vtx) account.Tx { return waitingByIDStore{v} }),
		fails: []string{"rule_25_waiting_users"}, only: true,
	},
	"sso-set-from-mode": {
		make:  brokenTx(func(v vtx) account.Tx { return ssoSetFromModeStore{v} }),
		fails: []string{"rule_26_sso_mode/each_mode", "rule_26_sso_mode/set_alongside"}, only: true,
	},
	"sso-set-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropSSOSet }),
		fails: []string{"rule_26_sso_mode/reopen"}, only: true,
	},
	"session-policy-set-noop": {
		make:  brokenTx(func(v vtx) account.Tx { return policySetNoopStore{v} }),
		fails: []string{"rule_05_update/reads_own_writes", "rule_27_session_policy/each_policy", "rule_27_session_policy/rolls_back", "rule_27_session_policy/set_zero"}, only: true,
	},
	"session-policy-set-from-value": {
		make:  brokenTx(func(v vtx) account.Tx { return policySetFromValueStore{v} }),
		fails: []string{"rule_27_session_policy/set_zero"}, only: true,
	},
	"session-policy-set-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropPolicySet }),
		fails: []string{"rule_27_session_policy/reopen"}, only: true,
	},
	"tx-session-policy-not-rolled-back": {
		make:  memVariant(func(m *MemStore) account.Store { return &txPolicyKeptStore{m} }),
		fails: []string{"rule_27_session_policy/rolls_back"}, only: true,
	},
	"install-set-noop": {
		make:  brokenTx(func(v vtx) account.Tx { return installSetNoopStore{v} }),
		fails: []string{"rule_05_update/reads_own_writes", "rule_29_install/each_record", "rule_29_install/rolls_back", "rule_29_install/set_zero"}, only: true,
	},
	"install-set-from-value": {
		make:  brokenTx(func(v vtx) account.Tx { return installSetFromValueStore{v} }),
		fails: []string{"rule_29_install/set_zero"}, only: true,
	},
	"install-key-id-truncated": {
		make:  brokenTx(func(v vtx) account.Tx { return installKeyIDTruncStore{v} }),
		fails: []string{"rule_05_update/reads_own_writes", "rule_29_install/each_record", "rule_29_install/rolls_back"}, only: true,
	},
	"install-lost-on-reopen": {
		make:  mediumVariant(func(m *medium) { m.reload = dropInstall }),
		fails: []string{"rule_29_install/reopen"}, only: true,
	},
	"tx-install-not-rolled-back": {
		make:  memVariant(func(m *MemStore) account.Store { return &txInstallKeptStore{m} }),
		fails: []string{"rule_29_install/rolls_back"}, only: true,
	},
	"tx-totp-set-keeps-first": {
		make:  memVariant(func(m *MemStore) account.Store { return &txTOTPKeepsFirstStore{m} }),
		fails: []string{"rule_24_user_records/totp/one_per_user"}, only: true,
	},
	"tx-recovery-delete-keeps-record": {
		make:  memVariant(func(m *MemStore) account.Store { return &txRecoveryDeleteNoopStore{m} }),
		fails: []string{"rule_24_user_records/recovery_code/one_per_user"}, only: true,
	},
	"tx-temporary-delete-keeps-record": {
		make:  memVariant(func(m *MemStore) account.Store { return &txTemporaryDeleteNoopStore{m} }),
		fails: []string{"rule_24_user_records/temporary_password/one_per_user"}, only: true,
	},
	"tx-totp-read-blind": {
		make:  txBlindVariant(blindTOTP),
		fails: []string{"rule_05_update/reads_own_writes"}, only: true,
	},
	"tx-recovery-read-blind": {
		make:  txBlindVariant(blindRecoveryCode),
		fails: []string{"rule_05_update/reads_own_writes"}, only: true,
	},
	"tx-temporary-read-blind": {
		make:  txBlindVariant(blindTemporaryPassword),
		fails: []string{"rule_05_update/reads_own_writes"}, only: true,
	},
	"tx-sso-mode-read-unset": {
		make:  txBlindVariant(blindSSOMode),
		fails: []string{"rule_05_update/reads_own_writes", "rule_26_sso_mode/rolls_back"}, only: true,
	},
	"tx-user-by-id-not-found": {
		make:  txBlindVariant(blindUserByID),
		fails: []string{"rule_05_update/reads_own_writes"}, only: true,
	},
	"tx-sso-mode-not-committed": {
		make:  memVariant(func(m *MemStore) account.Store { return &txSSOModeUncommittedStore{m} }),
		fails: []string{"rule_26_sso_mode/each_mode", "rule_26_sso_mode/set_alongside"}, only: true,
	},
}

// txTOTPKeepsFirstStore writes a TOTP record inside an Update only where
// none is held, so a code's LastStep never advances there.
type txTOTPKeepsFirstStore struct{ *MemStore }

type txTOTPKeepsFirstTx struct{ *memTx }

func (s *txTOTPKeepsFirstStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txTOTPKeepsFirstTx{tx.(*memTx)}) })
}

func (t txTOTPKeepsFirstTx) SetTOTP(ctx context.Context, rec access.TOTP) error {
	if _, found, err := t.TOTPByUserID(ctx, rec.UserID); found || err != nil {
		return err
	}
	return t.memTx.SetTOTP(ctx, rec)
}

// txRecoveryDeleteNoopStore never deletes a recovery code inside an Update.
type txRecoveryDeleteNoopStore struct{ *MemStore }

type txRecoveryDeleteNoopTx struct{ *memTx }

func (s *txRecoveryDeleteNoopStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txRecoveryDeleteNoopTx{tx.(*memTx)}) })
}

func (txRecoveryDeleteNoopTx) DeleteRecoveryCode(context.Context, int64) error { return nil }

// txTemporaryDeleteNoopStore never deletes a temporary password inside an
// Update, so a spent one stays usable.
type txTemporaryDeleteNoopStore struct{ *MemStore }

type txTemporaryDeleteNoopTx struct{ *memTx }

func (s *txTemporaryDeleteNoopStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txTemporaryDeleteNoopTx{tx.(*memTx)}) })
}

func (txTemporaryDeleteNoopTx) DeleteTemporaryPassword(context.Context, int64) error { return nil }

// txSSOModeUncommittedStore commits every write of an Update but the SSO
// mode, which reads as set only inside that Update.
type txSSOModeUncommittedStore struct{ *MemStore }

func (s *txSSOModeUncommittedStore) Update(_ context.Context, fn func(account.Tx) error) error {
	return s.write(func(tx *memTx) (bool, error) {
		mode, set := tx.s.ssoMode, tx.s.ssoSet
		err := fn(tx)
		tx.s.ssoMode, tx.s.ssoSet = mode, set
		return true, err
	})
}

// totpDeleteNoopStore never deletes a TOTP record.
type totpDeleteNoopStore struct{ vtx }

func (totpDeleteNoopStore) DeleteTOTP(context.Context, int64) error { return nil }

// recoveryKeepsFirstStore writes a recovery code only where none is held.
type recoveryKeepsFirstStore struct{ vtx }

func (s recoveryKeepsFirstStore) SetRecoveryCode(ctx context.Context, rec access.RecoveryCode) error {
	if _, found, err := s.RecoveryCodeByUserID(ctx, rec.UserID); found || err != nil {
		return err
	}
	return s.Tx.SetRecoveryCode(ctx, rec)
}

// temporaryDeleteAllStore deletes every user's temporary password.
type temporaryDeleteAllStore struct{ vtx }

func (s temporaryDeleteAllStore) DeleteTemporaryPassword(context.Context, int64) error {
	return edit(s.m, func(st *state) { clear(st.temporary) })
}

// listTOTPInclusiveStore lists from afterUserID itself.
type listTOTPInclusiveStore struct{ vtx }

func (s listTOTPInclusiveStore) ListTOTP(ctx context.Context, after int64, limit int) ([]access.TOTP, error) {
	return s.Tx.ListTOTP(ctx, after-1, limit)
}

// listTOTPUnlimitedStore lists every record above afterUserID.
type listTOTPUnlimitedStore struct{ vtx }

func (s listTOTPUnlimitedStore) ListTOTP(ctx context.Context, after int64, _ int) ([]access.TOTP, error) {
	return s.Tx.ListTOTP(ctx, after, 1<<30)
}

// userKeepsRecordsStore leaves a deleted user's three per-user records.
type userKeepsRecordsStore struct{ vtx }

func (s userKeepsRecordsStore) DeleteUser(ctx context.Context, id int64) error {
	return inTx(s.m, func(tx *memTx) (bool, error) {
		totp, recovery, temporary := maps.Clone(tx.s.totp), maps.Clone(tx.s.recovery), maps.Clone(tx.s.temporary)
		err := tx.DeleteUser(ctx, id)
		tx.s.totp, tx.s.recovery, tx.s.temporary = totp, recovery, temporary
		return true, err
	})
}

// dropLastStepStore writes every TOTP record without its LastStep.
type dropLastStepStore struct{ vtx }

func (s dropLastStepStore) SetTOTP(ctx context.Context, rec access.TOTP) error {
	rec.LastStep = 0
	return s.Tx.SetTOTP(ctx, rec)
}

// dropDormantStore writes every temporary password without Dormant.
type dropDormantStore struct{ vtx }

func (s dropDormantStore) SetTemporaryPassword(ctx context.Context, rec access.TemporaryPassword) error {
	rec.Dormant = false
	return s.Tx.SetTemporaryPassword(ctx, rec)
}

// dropOwnerStore writes every user without Owner.
type dropOwnerStore struct{ vtx }

func (s dropOwnerStore) CreateUser(ctx context.Context, u *access.User) error {
	cp := u.Clone()
	cp.Owner = false
	err := s.Tx.CreateUser(ctx, cp)
	u.ID = cp.ID
	return err
}

// dropGenerationStore creates every user without RecoveryGeneration.
type dropGenerationStore struct{ vtx }

func (s dropGenerationStore) CreateUser(ctx context.Context, u *access.User) error {
	cp := u.Clone()
	cp.RecoveryGeneration = 0
	err := s.Tx.CreateUser(ctx, cp)
	u.ID = cp.ID
	return err
}

// updateDropsGenerationStore updates every user keeping its stored
// RecoveryGeneration.
type updateDropsGenerationStore struct{ vtx }

func (s updateDropsGenerationStore) UpdateUser(ctx context.Context, u *access.User) error {
	cp := u.Clone()
	if stored, found, err := s.UserByID(ctx, u.ID); err == nil && found {
		cp.RecoveryGeneration = stored.RecoveryGeneration
	}
	return s.Tx.UpdateUser(ctx, cp)
}

// updateDropsNoticesStore updates every user keeping its stored
// NoticesSeen.
type updateDropsNoticesStore struct{ vtx }

func (s updateDropsNoticesStore) UpdateUser(ctx context.Context, u *access.User) error {
	cp := u.Clone()
	if stored, found, err := s.UserByID(ctx, u.ID); err == nil && found {
		cp.NoticesSeen = stored.NoticesSeen
	}
	return s.Tx.UpdateUser(ctx, cp)
}

// dropWaitingStore writes every user without WaitingApproval.
type dropWaitingStore struct{ vtx }

func (s dropWaitingStore) CreateUser(ctx context.Context, u *access.User) error {
	cp := u.Clone()
	cp.WaitingApproval = false
	err := s.Tx.CreateUser(ctx, cp)
	u.ID = cp.ID
	return err
}

// waitingByIDStore lists waiting users in ID order, ignoring CreatedAt.
type waitingByIDStore struct{ vtx }

func (s waitingByIDStore) UsersWaiting(ctx context.Context, limit int) ([]access.User, error) {
	all, err := s.Tx.UsersWaiting(ctx, 1<<30)
	slices.SortFunc(all, func(a, b access.User) int { return cmp.Compare(a.ID, b.ID) })
	return all[:min(limit, len(all))], err
}

// ssoSetFromModeStore keeps no set bit and reports any mode but the zero
// one as set.
type ssoSetFromModeStore struct{ vtx }

func (s ssoSetFromModeStore) SSOMode(ctx context.Context) (account.SSOMode, bool, error) {
	mode, _, err := s.Tx.SSOMode(ctx)
	return mode, mode != account.SSOAlongside, err
}

// dropSSOSet is a medium that never wrote the SSO mode's set bit to disk.
func dropSSOSet(committed *state) *state {
	s := committed.clone()
	s.ssoSet = false
	return s
}

// policySetNoopStore never stores a session policy.
type policySetNoopStore struct{ vtx }

func (policySetNoopStore) SetSessionPolicy(context.Context, account.SessionPolicy) error {
	return nil
}

// policySetFromValueStore keeps no set bit and reports any policy but the
// zero one as set.
type policySetFromValueStore struct{ vtx }

func (s policySetFromValueStore) SessionPolicy(ctx context.Context) (account.SessionPolicy, bool, error) {
	p, _, err := s.Tx.SessionPolicy(ctx)
	return p, p != account.SessionPolicy{}, err
}

// dropPolicySet is a medium that never wrote the session policy's set bit
// to disk.
func dropPolicySet(committed *state) *state {
	s := committed.clone()
	s.policySet = false
	return s
}

// txPolicyKeptStore publishes an Update's session policy even when the
// Update fails, so a rolled-back SetSessionPolicy stays.
type txPolicyKeptStore struct{ *MemStore }

func (s *txPolicyKeptStore) Update(_ context.Context, fn func(account.Tx) error) error {
	var p account.SessionPolicy
	var set bool
	err := s.write(func(tx *memTx) (bool, error) {
		err := fn(tx)
		p, set = tx.s.policy, tx.s.policySet
		return true, err
	})
	if err != nil && set {
		_ = s.write(func(tx *memTx) (bool, error) {
			tx.s.policy, tx.s.policySet = p, set
			return true, nil
		})
	}
	return err
}

// installSetNoopStore never stores an install record.
type installSetNoopStore struct{ vtx }

func (installSetNoopStore) SetInstall(context.Context, account.Install) error { return nil }

// installSetFromValueStore keeps no set bit and reports any record but the
// zero one as set.
type installSetFromValueStore struct{ vtx }

func (s installSetFromValueStore) Install(ctx context.Context) (account.Install, bool, error) {
	rec, _, err := s.Tx.Install(ctx)
	return rec, rec != account.Install{}, err
}

// installKeyIDTruncStore keeps at most 64 bytes of a KeyID.
type installKeyIDTruncStore struct{ vtx }

func (s installKeyIDTruncStore) SetInstall(ctx context.Context, rec account.Install) error {
	rec.KeyID = rec.KeyID[:min(len(rec.KeyID), 64)]
	return s.Tx.SetInstall(ctx, rec)
}

// dropInstall is a medium that never wrote the install record to disk.
func dropInstall(committed *state) *state {
	s := committed.clone()
	s.install, s.installSet = account.Install{}, false
	return s
}

// txInstallKeptStore publishes an Update's install record even when the
// Update fails, so a rolled-back SetInstall stays.
type txInstallKeptStore struct{ *MemStore }

func (s *txInstallKeptStore) Update(_ context.Context, fn func(account.Tx) error) error {
	var rec account.Install
	var set bool
	err := s.write(func(tx *memTx) (bool, error) {
		err := fn(tx)
		rec, set = tx.s.install, tx.s.installSet
		return true, err
	})
	if err != nil && set {
		_ = s.write(func(tx *memTx) (bool, error) {
			tx.s.install, tx.s.installSet = rec, set
			return true, nil
		})
	}
	return err
}

// blindRead names the one Tx read a txBlindStore answers as absent.
type blindRead int

const (
	blindTOTP blindRead = iota
	blindRecoveryCode
	blindTemporaryPassword
	blindSSOMode
	blindUserByID
)

func txBlindVariant(read blindRead) func() (func(*testing.T) account.Store, ContractConfig) {
	return memVariant(func(m *MemStore) account.Store { return &txBlindStore{MemStore: m, read: read} })
}

// txBlindStore answers its read as absent (an unset SSO mode for
// blindSSOMode) inside an Update, and only there, whatever the store holds.
type txBlindStore struct {
	*MemStore
	read blindRead
}

type txBlindTx struct {
	*memTx
	read blindRead
}

func (s *txBlindStore) Update(ctx context.Context, fn func(account.Tx) error) error {
	return s.MemStore.Update(ctx, func(tx account.Tx) error { return fn(txBlindTx{tx.(*memTx), s.read}) })
}

func (t txBlindTx) TOTPByUserID(ctx context.Context, id int64) (access.TOTP, bool, error) {
	if t.read == blindTOTP {
		return access.TOTP{}, false, nil
	}
	return t.memTx.TOTPByUserID(ctx, id)
}

func (t txBlindTx) RecoveryCodeByUserID(ctx context.Context, id int64) (access.RecoveryCode, bool, error) {
	if t.read == blindRecoveryCode {
		return access.RecoveryCode{}, false, nil
	}
	return t.memTx.RecoveryCodeByUserID(ctx, id)
}

func (t txBlindTx) TemporaryPasswordByUserID(ctx context.Context, id int64) (access.TemporaryPassword, bool, error) {
	if t.read == blindTemporaryPassword {
		return access.TemporaryPassword{}, false, nil
	}
	return t.memTx.TemporaryPasswordByUserID(ctx, id)
}

func (t txBlindTx) SSOMode(ctx context.Context) (account.SSOMode, bool, error) {
	if t.read == blindSSOMode {
		return account.SSOAlongside, false, nil
	}
	return t.memTx.SSOMode(ctx)
}

func (t txBlindTx) UserByID(ctx context.Context, id int64) (*access.User, bool, error) {
	if t.read == blindUserByID {
		return nil, false, nil
	}
	return t.memTx.UserByID(ctx, id)
}
