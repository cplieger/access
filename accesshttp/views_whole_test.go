package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
)

// reported rewrites a registration body's authenticatorAttachment and
// response.transports (WebAuthn L3 §5.4.5, §5.8.4), leaving each out when
// it is nil.
func reported(t testing.TB, attachment *string, transports []string) func([]byte) []byte {
	return func(body []byte) []byte {
		var cred map[string]any
		if err := json.Unmarshal(body, &cred); err != nil {
			t.Fatalf("registration body: %v", err)
		}
		resp, _ := cred["response"].(map[string]any)
		delete(cred, "authenticatorAttachment")
		delete(resp, "transports")
		if attachment != nil {
			cred["authenticatorAttachment"] = *attachment
		}
		if transports != nil {
			resp["transports"] = transports
		}
		out, err := json.Marshal(cred)
		if err != nil {
			t.Fatalf("registration body: %v", err)
		}
		return out
	}
}

// The views carry what the records hold: a user's last change and the
// address its identity provider verified, the transports and attachment a
// passkey's client reported at registration (WebAuthn L3 §5.4.5, §5.8.4),
// and a key's whole ancestor path, which a user it created records.
func TestViewsWhole(t *testing.T) {
	t.Run("user", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		root := e.rootSession(t)
		e.createUser(t, "bob@home", userRights)
		alice := e.user(t, "alice@home")
		alice.ConfirmedAt, alice.UpdatedAt = time.Now(), time.Now().Add(-time.Hour)
		if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
			t.Fatalf("UpdateUser(alice): %v", err)
		}
		listed := map[string]UserView{}
		for _, v := range decoded[[]UserView](t, e, do(e.route(t, "authAdminUsers"), e.post(t, "authAdminUsers", "", root)), http.StatusOK) {
			listed[v.Username] = v
		}
		if !listed["alice@home"].AddressConfirmed || listed["bob@home"].AddressConfirmed {
			t.Errorf("addresses confirmed: alice %t, bob %t; want alice's alone", listed["alice@home"].AddressConfirmed, listed["bob@home"].AddressConfirmed)
		}
		if !listed["alice@home"].UpdatedAt.Equal(alice.UpdatedAt) {
			t.Errorf("alice's updated_at %v, want the stored %v", listed["alice@home"].UpdatedAt, alice.UpdatedAt)
		}
		changed := decoded[UserView](t, e, do(e.route(t, "authAdminUserUpdate"), e.at(t, "authAdminUserUpdate", e.userID(t, "alice@home"), `{"rights":["read","users"]}`, root)), http.StatusOK)
		if !changed.UpdatedAt.After(alice.UpdatedAt) {
			t.Errorf("updated_at after a change of rights %v, want after %v", changed.UpdatedAt, alice.UpdatedAt)
		}
	})
	t.Run("passkey", func(t *testing.T) {
		e := newEnv(t, passkeys)
		cookie := e.aliceSession(t)
		cross := string(access.AttachmentCrossPlatform)
		for _, edit := range []func([]byte) []byte{reported(t, &cross, []string{"usb", "nfc"}), reported(t, nil, nil)} {
			w := do(e.route(t, "authPasskeyRegisterFinish"), e.registerFinish(t, cookie, accesstest.NewPasskeyDevice(t), edit, nil))
			e.requireStatus(t, w, http.StatusOK)
			// An enrolment rotates the session (OWASP ASVS 5.0 V7.2.4).
			for _, c := range w.Result().Cookies() {
				if c.Name == cookie.Name && c.Value != "" {
					cookie = c
				}
			}
		}
		views := decoded[[]PasskeyView](t, e, do(e.route(t, "authPasskeys"), e.post(t, "authPasskeys", "", cookie)), http.StatusOK)
		if len(views) != 2 {
			t.Fatalf("%d passkeys listed, want 2", len(views))
		}
		if v := views[0]; v.Attachment != access.AttachmentCrossPlatform || !slices.Equal(v.Transports, []string{"usb", "nfc"}) {
			t.Errorf("the reporting passkey lists %q, %q; want cross-platform and usb, nfc", v.Attachment, v.Transports)
		}
		if v := views[1]; v.Attachment != "" || v.Transports != nil {
			t.Errorf("the silent passkey lists %q, %q; want neither", v.Attachment, v.Transports)
		}
	})
	t.Run("key_lineage", func(t *testing.T) {
		e := newEnv(t, envOptions{})
		root := e.rootSession(t)
		parent := e.mintKey(t, "root@home", account.NewKey{Label: "parent", Rights: adminRights})
		child, err := e.svc.CreateAPIKey(t.Context(), account.As(e.keyPrincipal(t, parent.Plaintext)), e.user(t, "root@home").ID, account.NewKey{Label: "child", Rights: []string{"read", access.RightUsers}})
		if err != nil {
			t.Fatalf("CreateAPIKey(child) = %v", err)
		}
		create := e.at(t, "authAdminUserCreate", "", jsonBody(t, NewUserRequest{Username: "carol@home", Rights: plainRights}))
		e.requireStatus(t, do(e.route(t, "authAdminUserCreate"), withBearer(create, child.Plaintext)), http.StatusCreated)
		want := []int64{parent.Key.ID, child.Key.ID}
		var childView KeyView
		for _, v := range decoded[[]KeyView](t, e, do(e.route(t, "authKeys"), e.post(t, "authKeys", "", root)), http.StatusOK) {
			switch v.ID {
			case Number(parent.Key.ID):
				if !slices.Equal(v.LineageIDs, []Number{Number(parent.Key.ID)}) {
					t.Errorf("the parent's lineage_ids %v, want its own ID alone", v.LineageIDs)
				}
			case Number(child.Key.ID):
				childView = v
			default:
			}
		}
		if !slices.Equal(childView.LineageIDs, numbers(want)) || childView.ParentKeyID != Number(parent.Key.ID) {
			t.Errorf("the child's lineage_ids %v, parent %d; want %v and %d", childView.LineageIDs, childView.ParentKeyID, want, parent.Key.ID)
		}
		way := []MakerView{{User: Number(e.user(t, "root@home").ID), Name: "root@home"}, {Key: Number(parent.Key.ID), Name: "parent"}, {Key: Number(child.Key.ID), Name: "child"}}
		for _, u := range decoded[[]UserView](t, e, do(e.route(t, "authAdminUsers"), e.post(t, "authAdminUsers", "", root)), http.StatusOK) {
			if carol := u.Username == "carol@home"; carol && !slices.Equal(u.MadeBy, way) || !carol && u.MadeBy != nil {
				t.Errorf("%s has made_by %v, want carol alone to have %v", u.Username, u.MadeBy, way)
			}
		}
	})
}
