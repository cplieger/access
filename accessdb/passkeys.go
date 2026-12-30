package accessdb

import (
	"context"
	"database/sql"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
)

func scanPasskey(r *sql.Rows) (p access.PasskeyCredential, err error) {
	var discoverable sql.Null[bool]
	err = r.Scan(&p.ID, &p.UserID, &p.CredentialID, &p.PublicKey, &p.AAGUID, &p.RPID, &p.Name, &p.Transport, &p.Attachment,
		&discoverable, &p.SignCount, &p.RawFlags, &p.UserPresent, &p.UserVerified, &p.BackupEligible, &p.BackupState, &p.CloneWarning,
		timeOf{&p.CreatedAt}, timeOf{&p.LastUsedAt})
	if discoverable.Valid {
		p.Discoverable = &discoverable.V
	}
	return p, err
}

func (t *tx) CreatePasskey(ctx context.Context, p *access.PasskeyCredential) error {
	if len(p.CredentialID) == 0 {
		return errEmpty
	}
	if found, err := t.exists(ctx, "select id from access_passkeys where credential_id = ?", p.CredentialID); err != nil || found {
		if err == nil {
			err = account.ErrDuplicateCredential
		}
		return err
	}
	var discoverable any
	if p.Discoverable != nil {
		discoverable = *p.Discoverable
	}
	id, err := t.insert(ctx, `insert into access_passkeys(id, user_id, credential_id, public_key, aaguid, rp_id, name, transport,
		attachment, discoverable, sign_count, raw_flags, user_present, user_verified, backup_eligible, backup_state, clone_warning,
		created_at, last_used_at) values(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) on conflict(id) do nothing`,
		p.UserID, p.CredentialID, blob(p.PublicKey), blob(p.AAGUID), p.RPID, p.Name, p.Transport, p.Attachment, discoverable,
		p.SignCount, p.RawFlags, p.UserPresent, p.UserVerified, p.BackupEligible, p.BackupState, p.CloneWarning,
		ms(p.CreatedAt), ms(p.LastUsedAt))
	if err == nil {
		p.ID = id
	}
	return err
}

func (t *tx) PasskeysByUserID(ctx context.Context, userID int64) ([]access.PasskeyCredential, error) {
	return list(ctx, t, scanPasskey, `select id, user_id, credential_id, public_key, aaguid, rp_id, name, transport, attachment,
		discoverable, sign_count, raw_flags, user_present, user_verified, backup_eligible, backup_state, clone_warning,
		created_at, last_used_at from access_passkeys where user_id = ? order by id`, userID)
}

func (t *tx) AnyPasskey(ctx context.Context, rpID string, mode account.SSOMode) (bool, error) {
	return t.exists(ctx, `select p.id from access_passkeys p join access_users u on u.id = p.user_id
		where p.rp_id = ? and u.enabled and (u.owner or ? or (? and u.issuer is null)) limit 1`,
		rpID, mode == account.SSOAlongside, mode == account.SSOForLinked)
}

func (t *tx) UpdatePasskeyAfterLogin(ctx context.Context, userID int64, credentialID []byte, u access.PasskeyLoginUpdate) error {
	present, verified, eligible, state := access.DecodePasskeyFlags(u.RawFlags)
	return t.writeOne(ctx, `update access_passkeys set last_used_at = ?, sign_count = ?, raw_flags = ?, clone_warning = ?,
		user_present = ?, user_verified = ?, backup_eligible = ?, backup_state = ? where credential_id = ? and user_id = ?`,
		ms(u.At), u.SignCount, u.RawFlags, u.CloneWarning, present, verified, eligible, state, blob(credentialID), userID)
}

func (t *tx) RenamePasskey(ctx context.Context, ref access.PasskeyRef, name string) error {
	return t.writeOne(ctx, "update access_passkeys set name = ? where id = ? and user_id = ?", name, ref.ID, ref.UserID)
}

func (t *tx) DeletePasskey(ctx context.Context, ref access.PasskeyRef) error {
	return t.writeOne(ctx, "delete from access_passkeys where id = ? and user_id = ?", ref.ID, ref.UserID)
}

func (t *tx) DeleteUserPasskeys(ctx context.Context, userID int64) ([]int64, error) {
	return list(ctx, t, scanInt, "delete from access_passkeys where user_id = ? returning id", userID)
}
