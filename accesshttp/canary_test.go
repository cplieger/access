package accesshttp

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
)

// canary is request text shaped like a secret. security.md: an error about
// untrusted input names where it failed, never the input's bytes, so no
// answer, refusal Err, audit event or log line may carry it.
const canary = "sk-canary-5ec7e7f00d"

// TestRequestBytesReachNoLogOrAnswer feeds canary through every request
// part a parser reads (a finish body's nested client data and attestation
// object, the Origin header, a sign-in body, an OIDC callback's query and
// flow cookie) and finds it in nothing the request produced.
func TestRequestBytesReachNoLogOrAnswer(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name  string
		opts  envOptions
		serve func(t *testing.T, e *env) *httptest.ResponseRecorder
	}{
		{"passkey_login_client_data", envOptions{passkeys: true}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			e.createUser(t, "alice", access.RoleUser)
			dev := e.enrol(t, "alice")
			id, options := e.begin(t, "authLoginPasskeyBegin", "", "")
			rt := e.route(t, "authLoginPasskeyFinish")
			body := editMember(t, dev.Assert(options), "clientDataJSON", func(cd []byte) []byte {
				member := fmt.Sprintf("%q:%q,", canary, canary)
				return append([]byte("{"+member+member), cd[1:]...)
			})
			return do(rt, finish(rt, id, body))
		}},
		{"passkey_register_attestation_format", envOptions{passkeys: true}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			r := e.registerFinish(t, e.aliceSession(t), nil, func(b []byte) []byte {
				return editMember(t, b, "attestationObject", func(obj []byte) []byte {
					none := []byte("\xa3\x63fmt\x64none")
					if !bytes.HasPrefix(obj, none) {
						t.Fatalf("attestation object %x...: want the none-format prefix", obj[:min(len(obj), 12)])
					}
					format := append([]byte("\xa3\x63fmt"), byte(0x60+len(canary)))
					return append(append(format, canary...), obj[len(none):]...)
				})
			}, nil)
			return do(e.route(t, "authPasskeyRegisterFinish"), r)
		}},
		{"origin_header", envOptions{passkeys: true}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			rt := e.route(t, "authLoginPasskeyBegin")
			return do(rt, fromOrigin(request(rt, ""), "https://"+canary+".example.com"))
		}},
		{"cross_origin", envOptions{}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			rt := e.route(t, "authLoginPassword")
			r := fromOrigin(request(rt, jsonBody(t, map[string]string{"username": "alice", "password": testPassword})), "https://"+canary+".example.com")
			r.Header.Del("Sec-Fetch-Site")
			return do(rt, r)
		}},
		{"bearer_credential", envOptions{}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			rt := e.route(t, "authMe")
			r := request(rt, "")
			r.Header.Set("Authorization", "Bearer "+canary)
			return do(rt, r)
		}},
		{"session_cookie", envOptions{}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			rt := e.route(t, "authMe")
			return do(rt, request(rt, "", &http.Cookie{Name: "auth_session", Value: canary}))
		}},
		{"password_sign_in", envOptions{}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			e.createUser(t, "alice", access.RoleUser)
			rt := e.route(t, "authLoginPassword")
			return do(rt, request(rt, jsonBody(t, map[string]string{"username": canary + " x", "password": canary})))
		}},
		{"oidc_callback", envOptions{}, func(t *testing.T, e *env) *httptest.ResponseRecorder {
			e.useIdP(t, accesstest.IdPOptions{}, nil)
			rt := e.route(t, "authOIDCCallback")
			r := requestAt(testOrigin, rt.Path+"?code="+canary+"&state="+canary+"&iss="+canary, rt, "")
			r.AddCookie(&http.Cookie{Name: e.flowCookieName(), Value: canary})
			return do(rt, r)
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t, tc.opts)
			w := tc.serve(t, e)
			if w.Code < 400 && w.Code != http.StatusFound {
				t.Fatalf("status %d, want a refusal", w.Code)
			}
			for _, text := range producedTexts(e, w) {
				if strings.Contains(text, canary) {
					t.Errorf("request bytes reached %q", text)
				}
			}
		})
	}
}

// producedTexts is everything a request left behind: the answer, every
// refusal the ErrorWriter got with its Err, every audit event and every
// log record with its attributes.
func producedTexts(e *env, w *httptest.ResponseRecorder) []string {
	out := []string{w.Body.String(), fmt.Sprint(w.Header())}
	for _, er := range e.errs.all() {
		out = append(out, fmt.Sprintf("%v %+v", er.Err, er))
	}
	for _, ev := range e.audits.all() {
		out = append(out, fmt.Sprintf("%+v", ev))
	}
	for _, rec := range e.logs.Records("") {
		text := rec.Message
		rec.Attrs(func(a slog.Attr) bool {
			text += " " + a.String()
			return true
		})
		out = append(out, text)
	}
	return out
}

// editMember rewrites the base64url member name of a credential body's
// response with edit.
func editMember(t testing.TB, body []byte, name string, edit func([]byte) []byte) []byte {
	t.Helper()
	var v map[string]any
	if err := json.Unmarshal(body, &v); err != nil {
		t.Fatalf("decode credential: %v", err)
	}
	resp, _ := v["response"].(map[string]any)
	enc, _ := resp[name].(string)
	raw, err := base64.RawURLEncoding.DecodeString(enc)
	if err != nil {
		t.Fatalf("response.%s: %v", name, err)
	}
	resp[name] = base64.RawURLEncoding.EncodeToString(edit(raw))
	return jsonBytes(t, v)
}
