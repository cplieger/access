package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"reflect"
	"strconv"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/errclass"
	"github.com/cplieger/access/totp"
	"github.com/cplieger/go/core/masked"
	"github.com/cplieger/go/core/sealed"
)

// controlError is a control request the fixture refuses, naming the
// member at fault and never its value, which the request sent.
type controlError string

func (e controlError) Error() string { return "control: " + string(e) }

const (
	errControlBody   controlError = "the body is not one JSON object of the request's members"
	errNoUser        controlError = "no user has the name given"
	errUnknownKind   controlError = "unknown kind"
	errUnknownPolicy controlError = "unknown policy"
)

// resetRequest builds a new world: with root as owner, the bypass on, and
// under Policy where set (single_owner or multi_user), else the listener's.
type resetRequest struct {
	Policy string `json:"policy"`
	Owner  bool   `json:"owner"`
	Bypass bool   `json:"bypass"`
}

type userRequest struct {
	Name  string `json:"name"`
	Admin bool   `json:"admin"`
}

// credentialRequest asks for a new credential of kind for user:
// every_right_key, other_right_key, stale_session (signed in an hour ago)
// or session (signed in now).
type credentialRequest struct {
	Kind string `json:"kind"`
	User string `json:"user"`
}

type credential struct {
	Cookie string `json:"cookie,omitempty"`
	Bearer string `json:"bearer,omitempty"`
}

// objectRequest asks for a new session, passkey, key or authenticator app
// of user, answered by its path value and, for an app, its current code.
type objectRequest struct {
	Kind string `json:"kind"`
	User string `json:"user"`
}

type object struct {
	ID   string `json:"id"`
	Code string `json:"code,omitempty"`
}

// holdings is everything a user holds, as stored.
type holdings struct {
	sessions []access.Session
	passkeys []access.PasskeyCredential
	keys     []access.Key
	browsers []access.Browser
}

// controls answers each /__control/ request, by method and path.
var controls = map[string]func(h *host, w *world, r *http.Request) (any, error){
	"POST /__control/reset": func(h *host, _ *world, r *http.Request) (any, error) {
		var in resetRequest
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		nw, err := newWorld(h.ctx, h.spec, in)
		if err != nil {
			return nil, err
		}
		h.current.Swap(nw).shutdown()
		return struct{}{}, nil
	},
	"POST /__control/user": func(_ *host, w *world, r *http.Request) (any, error) {
		var in userRequest
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		rights := userRights
		if in.Admin {
			rights = adminRights
		}
		return struct{}{}, w.createUser(r.Context(), in.Name, rights, false)
	},
	"POST /__control/credential": func(_ *host, w *world, r *http.Request) (any, error) {
		var in credentialRequest
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return w.credential(r.Context(), in)
	},
	"POST /__control/object": func(_ *host, w *world, r *http.Request) (any, error) {
		var in objectRequest
		if err := decode(r, &in); err != nil {
			return nil, err
		}
		return w.object(r.Context(), in)
	},
	"POST /__control/snapshot": func(_ *host, w *world, r *http.Request) (any, error) {
		hs, err := w.holdings(r.Context(), r.URL.Query().Get("user"))
		w.snapshot.Store(&hs)
		return struct{}{}, err
	},
	"GET /__control/unchanged": func(_ *host, w *world, r *http.Request) (any, error) {
		hs, err := w.holdings(r.Context(), r.URL.Query().Get("user"))
		before := w.snapshot.Load()
		return map[string]bool{"unchanged": before != nil && reflect.DeepEqual(*before, hs)}, err
	},
	"GET /__control/log": func(_ *host, w *world, r *http.Request) (any, error) {
		return w.logKinds(r.Context())
	},
	"GET /__control/users": func(_ *host, w *world, r *http.Request) (any, error) {
		return w.users(r.Context())
	},
}

func (h *host) control(rw http.ResponseWriter, r *http.Request) {
	serve, ok := controls[r.Method+" "+r.URL.Path]
	if !ok {
		http.NotFound(rw, r)
		return
	}
	out, err := serve(h, h.current.Load(), r)
	if err != nil {
		msg := "control: " + errclass.Of(err)
		if ce, ok := errors.AsType[controlError](err); ok {
			msg = ce.Error()
		}
		http.Error(rw, msg, http.StatusInternalServerError)
		return
	}
	rw.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(rw).Encode(out)
}

func decode(r *http.Request, v any) error {
	if json.NewDecoder(http.MaxBytesReader(nil, r.Body, 4096)).Decode(v) != nil {
		return errControlBody
	}
	return nil
}

func (w *world) user(ctx context.Context, name string) (*access.User, error) {
	u, found, err := w.mem.UserByUsername(ctx, name)
	if err == nil && !found {
		err = errNoUser
	}
	return u, err
}

func (w *world) session(ctx context.Context, name string, authAge time.Duration) (masked.Secret, *access.Session, error) {
	u, err := w.user(ctx, name)
	if err != nil {
		return masked.Secret{}, nil, err
	}
	token, hash := access.GenerateSessionToken()
	now := time.Now()
	s := &access.Session{
		ID: randomHex(), UserID: u.ID, TokenHash: hash, AuthMethod: access.MethodPassword,
		CreatedAt: now, LastActivity: now, AuthTime: now.Add(-authAge), MultiFactor: true,
	}
	return token, s, w.mem.CreateSession(ctx, s)
}

func (w *world) key(ctx context.Context, name string, rights []string) (account.CreatedKey, error) {
	u, err := w.user(ctx, name)
	if err != nil {
		return account.CreatedKey{}, err
	}
	return w.svc.CreateAPIKey(ctx, account.OutOfBand("conformance"), u.ID, account.NewKey{Label: randomHex(), Rights: rights})
}

func (w *world) credential(ctx context.Context, in credentialRequest) (credential, error) {
	cookie := func(age time.Duration) (credential, error) {
		token, _, err := w.session(ctx, in.User, age)
		cfg := w.authn.Cookie()
		return credential{Cookie: cfg.CookieName() + "=" + token.Reveal()}, err
	}
	bearer := func(rights []string) (credential, error) {
		k, err := w.key(ctx, in.User, rights)
		return credential{Bearer: k.Plaintext.Reveal()}, err
	}
	switch in.Kind {
	case "every_right_key":
		return bearer(adminRights)
	case "other_right_key":
		return bearer([]string{rightRead})
	case "stale_session":
		return cookie(time.Hour)
	case "session":
		return cookie(0)
	}
	return credential{}, errUnknownKind
}

func (w *world) object(ctx context.Context, in objectRequest) (object, error) {
	u, err := w.user(ctx, in.User)
	if err != nil {
		return object{}, err
	}
	switch in.Kind {
	case "session":
		_, s, err := w.session(ctx, in.User, 0)
		return object{ID: s.ID}, err
	case "browser":
		b := access.Browser{ID: randomHex(), TokenHash: access.NewHash(randomHex()), UserID: u.ID, FirstUsed: time.Now(), LastUsed: time.Now()}
		return object{ID: b.ID}, w.mem.CreateBrowser(ctx, b)
	case "key":
		k, err := w.key(ctx, in.User, userRights)
		return object{ID: strconv.FormatInt(k.Key.ID, 10)}, err
	case "passkey":
		p := &access.PasskeyCredential{
			CreatedAt: time.Now(), Name: "conformance", CredentialID: []byte(randomHex()),
			PublicKey: []byte{1, 2, 3}, AAGUID: make([]byte, 16), UserID: u.ID, RawFlags: 0x45,
		}
		err := w.mem.CreatePasskey(ctx, p)
		return object{ID: strconv.FormatInt(p.ID, 10)}, err
	case "totp":
		secret := totp.NewSecret()
		value, err := w.sealer.SealAtRest(sealed.Purpose("access/totp:"+strconv.FormatInt(u.ID, 10)), secret)
		if err == nil {
			err = w.mem.SetTOTP(ctx, access.TOTP{UserID: u.ID, Sealed: value, CreatedAt: time.Now().Add(-time.Minute)})
		}
		return object{Code: totp.Code(secret, totp.Step(time.Now()))}, err
	}
	return object{}, errUnknownKind
}

func (w *world) holdings(ctx context.Context, name string) (holdings, error) {
	u, err := w.user(ctx, name)
	if err != nil {
		return holdings{}, err
	}
	s, err1 := w.mem.SessionsByUserID(ctx, u.ID)
	p, err2 := w.mem.PasskeysByUserID(ctx, u.ID)
	k, err3 := w.mem.ListAPIKeysByUserID(ctx, u.ID)
	b, err4 := w.mem.BrowsersByUserID(ctx, u.ID)
	return holdings{sessions: s, passkeys: p, keys: k, browsers: b}, errors.Join(err1, err2, err3, err4)
}

func (w *world) logKinds(ctx context.Context) ([]account.EventKind, error) {
	entries, err := w.mem.ListLog(ctx, account.LogRange{Limit: 10000})
	out := make([]account.EventKind, len(entries))
	for i := range entries {
		out[i] = entries[i].Event.Kind
	}
	return out, err
}

func (w *world) users(ctx context.Context) (map[string]int, error) {
	us, err := w.mem.ListUsers(ctx)
	owners := 0
	for i := range us {
		if us[i].Owner {
			owners++
		}
	}
	return map[string]int{"users": len(us), "owners": owners}, err
}
