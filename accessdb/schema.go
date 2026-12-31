package accessdb

import "github.com/cplieger/go/sqlitestore"

// Times are Unix milliseconds, and NULL is the zero time. A Go duration is in
// nanoseconds. Numbers of people, passkeys and keys are drawn at random; the
// autoincrement ones only grow, because their order has a meaning.
const step1 = `
create table access_users(
	id                  integer primary key,
	username            text not null unique,
	confirmed_at        integer,
	display_name        text not null,
	rights              text not null,
	made_by             text not null,
	issuer              text,
	subject             text,
	oidc_name           text not null,
	password            text,
	passkey_handle      blob unique,
	recovery_generation integer,
	grant_generation    integer,
	enabled             integer not null,
	owner               integer not null,
	waiting             integer not null,
	away                text,
	created_at          integer,
	updated_at          integer,
	unique(issuer, subject),
	check((issuer is null) = (subject is null))
) strict;
create index access_users_waiting on access_users(created_at, id) where waiting;

create table access_sessions(
	hash           text primary key,
	id             text not null unique,
	user_id        integer not null references access_users(id) on delete cascade,
	method         text not null,
	multi_factor   integer not null,
	via_provider   integer not null,
	trusted_device integer not null,
	user_agent     text not null,
	label          text not null,
	last_ip        text not null,
	created_at     integer,
	last_activity  integer,
	auth_time      integer,
	step_up_time   integer,
	idle_cap       integer not null,
	absolute_cap   integer not null,
	renewed_at     integer,
	previous_until integer,
	renewal        text,
	previous_renewal text,
	browser_id     text not null
) strict, without rowid;
create index access_sessions_user on access_sessions(user_id);

create table access_browsers(
	id         text primary key,
	hash       text not null unique,
	user_id    integer not null references access_users(id) on delete cascade,
	user_agent text not null,
	last_ip    text not null,
	first_used integer,
	last_used  integer,
	generation integer,
	failures   integer not null
) strict, without rowid;
create index access_browsers_user on access_browsers(user_id);

create table access_passkeys(
	id              integer primary key,
	user_id         integer not null references access_users(id) on delete cascade,
	credential_id   blob not null unique,
	public_key      blob,
	aaguid          blob,
	rp_id           text not null,
	name            text not null,
	transport       text not null,
	attachment      text not null,
	discoverable    integer,
	sign_count      integer not null,
	raw_flags       integer not null,
	user_present    integer not null,
	user_verified   integer not null,
	backup_eligible integer not null,
	backup_state    integer not null,
	clone_warning   integer not null,
	created_at      integer,
	last_used_at    integer
) strict;
create index access_passkeys_user on access_passkeys(user_id);

create table access_keys(
	id             integer primary key,
	user_id        integer not null references access_users(id) on delete cascade,
	label          text not null,
	prefix         text not null,
	suffix         text not null,
	rights         text not null,
	paused         integer not null,
	paused_above   integer not null,
	lineage        text not null,
	created_at     integer,
	expires_at     integer,
	last_used_at   integer,
	previous_until integer
) strict;
create index access_keys_user on access_keys(user_id);

create table access_key_secrets(
	hash     text primary key,
	key_id   integer not null references access_keys(id) on delete cascade,
	previous integer not null check(previous in (0, 1)),
	unique(key_id, previous)
) strict, without rowid;

create table access_tokens(
	hash          text primary key,
	id            text not null unique,
	purpose       text not null,
	rights        text not null,
	username      text not null,
	issued_by_key integer not null,
	issued_by_user integer not null,
	user_id       integer not null,
	generation    integer not null,
	mailed        integer not null,
	created_at    integer,
	expires_at    integer
) strict, without rowid;

create table access_totp(
	user_id    integer primary key references access_users(id) on delete cascade,
	sealed     text not null,
	last_step  integer not null,
	created_at integer
) strict;

create table access_recovery_codes(
	user_id    integer primary key references access_users(id) on delete cascade,
	hash       text not null,
	created_at integer
) strict;

create table access_temporary_passwords(
	user_id     integer primary key references access_users(id) on delete cascade,
	hash        text not null,
	given_by    integer not null,
	given_under integer not null,
	dormant     integer not null,
	created_at  integer,
	expires_at  integer
) strict;

create table access_provider_checks(
	user_id      integer primary key references access_users(id) on delete cascade,
	sealed       text not null,
	key_from     integer,
	key_until    integer,
	signed_in_at integer,
	good_at      integer,
	asked_at     integer,
	silent_since integer,
	nameless_since integer,
	sent         integer not null,
	tried        integer not null
) strict;

create table access_settings(
	id            integer primary key check(id = 1),
	sso_mode      integer,
	idle          integer,
	trusted_idle  integer,
	second_factor integer,
	factor_off    integer,
	outside_first integer,
	outside_last  integer,
	outside_user  integer,
	check((idle is null) = (second_factor is null) and (trusted_idle is null) = (second_factor is null)),
	check((outside_first is null) = (outside_last is null) and (outside_user is null) = (outside_last is null) and (outside_last is null or factor_off is not null))
) strict;
insert into access_settings(id) values(1);

create table access_failures(
	name       text not null,
	method     text not null,
	count      integer not null,
	revision   integer not null,
	locked     integer not null,
	unreported integer not null,
	locked_at  integer,
	primary key(name, method)
) strict, without rowid;
create index access_failures_unreported on access_failures(name) where unreported;

create table access_log(
	seq               integer primary key,
	class             text not null,
	at                integer,
	ip                text not null,
	actor_label       text not null,
	actor_user_agent  text not null,
	actor_key_suffix  text not null,
	actor_username    text not null,
	username          text not null,
	former_name       text not null,
	detail            text not null,
	kind              text not null,
	event_at          integer,
	method            text not null,
	added             text not null,
	removed           text not null,
	session_ids       text not null,
	actor_user        integer not null,
	actor_session     text not null,
	actor_key         integer not null,
	actor_out_of_band text not null,
	user_id           integer not null,
	key_id            integer not null,
	passkey_id        integer not null,
	sso_mode          integer not null,
	previous_sso_mode integer not null,
	browser_id        text not null,
	new_browser       integer not null
) strict;
create index access_log_class on access_log(class, seq);
create index access_log_user on access_log(user_id, seq);

create table access_log_head(
	id      integer primary key check(id = 1),
	epoch   text not null,
	history text not null,
	seq     integer not null
) strict;
insert into access_log_head values(1, lower(hex(randomblob(16))), lower(hex(randomblob(16))), 0);

create table access_log_classes(
	class   text primary key,
	evicted integer not null
) strict, without rowid;
`

// Part is the tables of access, to be named before the app's own part.
//
// A backup holds who there is: number, address, display name, rights, switched on or
// off, who made or invited them, the number and the name at the login service, and
// which accounts they are ([account.LogHead]). It holds no password, second factor, passkey, key,
// sign-in, known browser, lasting key of the login service or log entry.
func Part() sqlitestore.Part {
	return sqlitestore.Part{
		Name:  "access",
		Steps: []sqlitestore.Step{{SQL: step1}, {SQL: "alter table access_failures add column last_at integer"}},
		NoBackup: []string{
			"access_sessions", "access_browsers", "access_passkeys", "access_keys", "access_key_secrets", "access_tokens",
			"access_totp", "access_recovery_codes", "access_temporary_passwords", "access_provider_checks",
			"access_failures",
			"access_log", "access_log_classes",
		},
		Secret: []string{
			"access_users.password", "access_users.passkey_handle", "access_users.recovery_generation", "access_users.grant_generation",
			"access_users.away", "access_users.created_at", "access_users.updated_at",
		},
		// A key given up leaves an authenticator app as it is, so the old key still opens it
		// beside the new one. A lasting key that does not open goes when access would ask with it.
		Sealed:   []string{"access_totp.sealed", "access_provider_checks.sealed"},
		Restored: restored,
		WentBack: wentBack,
	}
}
