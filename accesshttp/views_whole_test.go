package accesshttp

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"testing"
	"testing/synctest"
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
		synctest.Test(t, func(t *testing.T) {
			e := newEnv(t, envOptions{})
			root := e.rootSession(t)
			e.createUser(t, "bob", access.RoleUser)
			alice := e.user(t, "alice")
			alice.Email, alice.UpdatedAt = "alice@example.com", time.Now().Add(-time.Hour)
			if err := e.mem.UpdateUser(t.Context(), alice); err != nil {
				t.Fatalf("UpdateUser(alice): %v", err)
			}
			listed := map[string]UserView{}
			for _, v := range decoded[[]UserView](t, e, do(e.route(t, "authAdminUsers"), e.post(t, "authAdminUsers", "", root)), http.StatusOK) {
				listed[v.Username] = v
			}
			if listed["alice"].Email != "alice@example.com" || listed["bob"].Email != "" {
				t.Errorf("emails alice %q, bob %q; want alice's verified address and none for bob", listed["alice"].Email, listed["bob"].Email)
			}
			if !listed["alice"].UpdatedAt.Equal(alice.UpdatedAt) {
				t.Errorf("alice's updated_at %v, want the stored %v", listed["alice"].UpdatedAt, alice.UpdatedAt)
			}
			time.Sleep(1500 * time.Millisecond)
			now := time.Now()
			changed := decoded[UserView](t, e, do(e.route(t, "authAdminUserUpdate"), e.at(t, "authAdminUserUpdate", e.userID(t, "alice"), `{"role":"admin"}`, root)), http.StatusOK)
			if row := e.user(t, "alice"); !row.UpdatedAt.Equal(now) || !changed.UpdatedAt.Equal(row.UpdatedAt) {
				t.Errorf("stored updated_at %v, answered %v after a role change; want both the change's %v", row.UpdatedAt, changed.UpdatedAt, now)
			}
		})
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
		e := newEnv(t, scoped("", scopeUsersName, scopeKeysName))
		root := e.rootSession(t)
		parent := e.mintKey(t, "root", account.NewKey{Label: "parent", Scopes: []string{scopeUsersName, scopeKeysName}})
		child, err := e.svc.CreateAPIKey(t.Context(), account.As(e.keyPrincipal(t, parent.Plaintext)), e.user(t, "root").ID, account.NewKey{Label: "child", Scopes: []string{scopeUsersName}})
		if err != nil {
			t.Fatalf("CreateAPIKey(child) = %v", err)
		}
		create := e.at(t, "authAdminUserCreate", "", jsonBody(t, NewUserRequest{Username: "carol"}))
		e.requireStatus(t, do(e.route(t, "authAdminUserCreate"), withBearer(create, child.Plaintext)), http.StatusCreated)
		want := []int64{parent.Key.ID, child.Key.ID}
		var childView KeyView
		for _, v := range decoded[[]KeyView](t, e, do(e.route(t, "authKeys"), e.post(t, "authKeys", "", root)), http.StatusOK) {
			switch v.ID {
			case parent.Key.ID:
				if !slices.Equal(v.LineageIDs, []int64{parent.Key.ID}) {
					t.Errorf("the parent's lineage_ids %v, want its own ID alone", v.LineageIDs)
				}
			case child.Key.ID:
				childView = v
			default:
			}
		}
		if !slices.Equal(childView.LineageIDs, want) || childView.ParentKeyID != parent.Key.ID {
			t.Errorf("the child's lineage_ids %v, parent %d; want %v and %d", childView.LineageIDs, childView.ParentKeyID, want, parent.Key.ID)
		}
		users := e.post(t, "authAdminUsers", "", root)
		users.URL.RawQuery = "key=" + strconv.FormatInt(child.Key.ID, 10)
		attributed := decoded[[]UserView](t, e, do(e.route(t, "authAdminUsers"), users), http.StatusOK)
		if len(attributed) != 1 || !slices.Equal(attributed[0].KeyLineage, childView.LineageIDs) {
			t.Errorf("users the child created %+v, want carol with key_lineage %v", attributed, childView.LineageIDs)
		}
	})
}
