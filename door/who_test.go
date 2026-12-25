package door_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access/door"
)

// who is the written list: who gets past the gate of which call. It is kept
// by hand beside the calls, so a call whose permission is changed by mistake,
// or a new one nobody thought about, fails here.
//
// The visitors: nobody; server; ann, an admin; mia, who manages people; bob,
// who reads titles: all three have just signed in a second time; ann-old, an
// admin who did that an hour ago; zoe-once, who reads titles and has just
// signed in once;
// k-read and k-grave, keys of ann that hold titles.read, or everything of
// access a key can; k-plain, k-read sent unencrypted. Those who must never
// get in stand in never.
const who = `
session.ways     GET    /api/sign-in           nobody server ann zoe-once ann-old mia bob k-read k-grave
session.service  POST   /api/sign-in/service   nobody server ann zoe-once ann-old mia bob k-read k-grave
session.service_return GET /api/sign-in/service/return nobody server ann zoe-once ann-old mia bob k-read k-grave
me.service_link  POST   /api/me/service        ann mia bob
me.service_unlink DELETE /api/me/service       ann mia bob
session.start    POST   /api/sign-in           nobody server ann zoe-once ann-old mia bob k-read k-grave
session.passkey  POST   /api/sign-in/passkey           nobody server ann zoe-once ann-old mia bob k-read k-grave
me.get           GET    /api/me                server ann zoe-once ann-old mia bob k-read k-grave k-plain
me.alive         POST   /api/me/alive          server ann zoe-once ann-old mia bob k-read k-grave k-plain
me.sessions      GET    /api/me/sessions       server ann zoe-once ann-old mia bob k-read k-grave k-plain
me.session_end   DELETE /api/me/sessions/1     server ann zoe-once ann-old mia bob k-read k-grave k-plain
me.password      PUT    /api/me/password       ann mia bob
me.authenticator POST   /api/me/authenticator  ann mia bob
me.authenticator_save PUT /api/me/authenticator ann mia bob
me.passkeys      GET    /api/me/passkeys server ann zoe-once ann-old mia bob k-read k-grave k-plain
me.passkey_begin POST   /api/me/passkeys/begin ann mia bob
me.passkey_save  POST   /api/me/passkeys       ann mia bob
me.passkey_remove DELETE /api/me/passkeys/1    ann mia bob
me.authenticator_remove DELETE /api/me/authenticator ann mia bob
me.recovery_code POST   /api/me/recovery-code  ann mia bob
me.keys          GET    /api/me/keys           server ann zoe-once ann-old mia bob k-read k-grave k-plain
me.withdraw      DELETE /api/me/keys/1         server ann zoe-once ann-old mia bob k-read k-grave k-plain
permissions.list GET    /api/permissions       server ann zoe-once ann-old mia bob k-read k-grave k-plain
people.list      GET    /api/people            server ann ann-old mia k-grave
people.get       GET    /api/people/1          server ann ann-old mia k-grave
people.first     POST   /api/people/first      server ann k-grave
people.add       POST   /api/people            server ann mia k-grave
people.save      PUT    /api/people/1          server ann mia k-grave
people.remove    POST   /api/people/1/remove   server ann mia k-grave
people.sign_out  POST   /api/people/1/sign-out server ann mia k-grave
people.code      POST   /api/people/1/code     server ann k-grave
people.unpause     POST   /api/people/1/unpause     server ann k-grave
people.wake      POST   /api/people/1/wake     server ann mia k-grave
keys.wake        POST   /api/keys/1/wake       server ann k-grave
people.wake_all  POST   /api/people/wake       server ann k-grave
keys.list        GET    /api/keys              server ann ann-old k-grave
keys.make        POST   /api/keys              server ann k-grave
keys.save        PUT    /api/keys/1            server ann k-grave
keys.new_secret  POST   /api/keys/1/secret     server ann k-grave
keys.take_over   POST   /api/keys/1/take-over  server ann k-grave
keys.withdraw    DELETE /api/keys/1            server ann k-grave
sign_in_settings.get  GET  /api/settings/sign-in server ann ann-old k-grave
sign_in_settings.save PUT  /api/settings/sign-in server ann k-grave
sign_in_settings.test POST /api/settings/sign-in/test server ann k-grave
log.list         GET    /api/log               server ann ann-old k-grave
titles.list      GET    /api/titles            server ann zoe-once ann-old mia bob k-read k-plain
titles.wipe      DELETE /api/titles            server ann ann-old
me.sessions_end  DELETE /api/me/sessions       server ann zoe-once ann-old mia bob k-read k-grave k-plain
session.end      POST   /api/sign-out          server ann zoe-once ann-old mia bob k-read k-grave k-plain
`

// gate is every answer that means: not let in.
var gate = words("sign_in_needed permission_needed fresh_sign_in_needed not_set_up two_credentials key_too_strong_for_http encryption_needed")

func TestEveryCallWithEveryVisitor(t *testing.T) {
	w := newWorld(t)
	v := map[string]visitor{"nobody": {}, "server": server}
	never := map[string]visitor{"garbage key": {key: "trial_00"}, "garbage session": {cookie: "00"}}

	old, _ := w.first()
	v["ann-old"] = old
	gone, _ := w.add(old, "eve", "titles.read")
	w.call(gone, "POST", "/api/sign-out", nil).ok(nil)
	never["signed out"] = gone
	off, offID := w.add(old, "tom", "titles.read")
	offKey, _ := w.key(server, "tom's", words("titles.read"), nil, "person", offID)
	w.save(server, offID, func(p *personEdit) { p.Off = true }).ok(nil)
	never["switched off"], never["key of somebody switched off"] = off, offKey
	removed, removedID := w.add(old, "ron", "titles.read")
	w.call(old, "POST", "/api/people/"+itoa(removedID)+"/remove", obj{}).ok(nil)
	never["removed"] = removed
	all := words("people.manage people.recover people.admins keys.make keys.manage signin.settings")
	v["k-grave"], _ = w.key(old, "grave", words("people.read log.read"), all)
	v["k-read"], _ = w.key(old, "read", words("titles.read"), nil)
	withdrawn, id := w.key(old, "withdrawn", words("titles.read"), nil)
	w.call(old, "DELETE", "/api/me/keys/"+itoa(id), nil).ok(nil)
	never["withdrawn key"] = withdrawn
	never["ended key"], _ = w.key(old, "ended", words("titles.read"), nil, "ends", w.now().Add(time.Minute))
	idle, _ := w.add(old, "ida", "titles.read")
	never["idle session"] = idle
	w.later(25 * time.Minute)
	w.call(old, "POST", "/api/me/alive", nil).ok(nil)
	w.later(25 * time.Minute)
	var amy door.CodeMade // stands as ann in the list: each visitor ends only their own sessions
	w.call(server, "POST", "/api/people", obj{"name": "amy", "admin": true}).ok(&amy)
	v["ann"] = w.join("amy", amy.Code)
	w.add(v["ann"], "zoe", "titles.read")
	v["zoe-once"] = visitor{cookie: w.signIn(visitor{}, "zoe", password("zoe"), "").ok(nil).cookie}
	v["mia"], _ = w.add(v["ann"], "mia", "people.read", "people.manage", "titles.read")
	v["bob"], _ = w.add(v["ann"], "bob", "titles.read")

	plain := v["k-read"]
	plain.plain = true
	v["k-plain"] = plain
	plain = v["k-grave"]
	plain.plain = true
	never["strong key unencrypted"] = plain
	plain = v["ann"]
	plain.plain = true
	never["person unencrypted"] = plain
	never["key and session"] = visitor{key: v["k-read"].key, cookie: v["ann"].cookie}

	listed := map[string]bool{}
	for line := range strings.SplitSeq(strings.TrimSpace(who), "\n") {
		f := words(line)
		name, method, path, let := f[0], f[1], f[2], f[3:]
		listed[name] = true
		send := func(v visitor) *answer {
			var body any
			if (method == "POST" || method == "PUT") && !slices.Contains(words("session.end me.service_link people.wake keys.wake people.wake_all people.unpause people.sign_out me.alive session.passkey me.authenticator me.recovery_code me.passkey_begin"), name) {
				body = obj{"nonsense": true} // let in, it is refused for that
			}
			return w.call(v, method, path, body, "If-Match", `"1"`)
		}
		for vn, visitor := range v {
			a := send(visitor)
			in := !slices.Contains(gate, a.Code)
			if want := slices.Contains(let, vn); in != want {
				t.Errorf("%s: %s let in: %v, want %v (%s)", name, vn, in, want, a.raw)
			}
		}
		for vn, visitor := range never {
			if a := send(visitor); !strings.HasPrefix(path, "/api/sign-in") && !slices.Contains(gate, a.Code) {
				t.Errorf("%s: %s was let in (%d %s)", name, vn, a.status, a.raw)
			}
		}
	}
	for _, c := range w.d.Calls() {
		if !listed[c.Name] {
			t.Errorf("%s stands in no line of the list", c.Name)
		}
	}
}
