package account_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/accesstest"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/oidc"
	"github.com/cplieger/access/ratelimit"
)

// admitFixture is a Service under posture whose limiter admits one request
// per IP an hour, with OIDC resolving to provider (nil: OIDC off).
func admitFixture(t *testing.T, posture access.CookiePosture, provider *oidc.Provider) (*fixture, *ratelimit.Limiter) {
	t.Helper()
	lcfg := ratelimit.DefaultConfig()
	lcfg.Devices = access.NewEphemeralSealer()
	lcfg.Request = ratelimit.Rate{Limit: 1, Window: time.Hour}
	limiter, err := ratelimit.New(t.Context(), lcfg)
	if err != nil {
		t.Fatalf("ratelimit.New: %v", err)
	}
	t.Cleanup(func() { _ = limiter.Shutdown(context.Background()) })
	f := newFixture(t, options{posture: posture, edit: func(c *account.Config) {
		c.Limiter = limiter
		c.OIDC = oidc.Method(func() *oidc.Provider { return provider })
	}})
	return f, limiter
}

// requireUncharged fails unless c's IP still has its one request: a call
// that charged it leaves this one refused.
func requireUncharged(t *testing.T, l *ratelimit.Limiter, c account.Client) {
	t.Helper()
	if err := l.Request(ratelimit.IPKey(c.IP())); err != nil {
		t.Errorf("Limiter.Request after the refusal = %v, want admitted: the refusal charged the IP", err)
	}
}

func TestAdmitOIDC(t *testing.T) {
	t.Parallel()
	rig := newOIDCRig(t, accesstest.IdPOptions{})
	t.Run("closed", func(t *testing.T) {
		t.Parallel()
		f, limiter := admitFixture(t, access.PostureSecure, rig.provider)
		if err := f.svc.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
		if err := f.svc.AdmitOIDC(localClient); !errors.Is(err, account.ErrServiceClosed) {
			t.Errorf("AdmitOIDC after Shutdown = %v, want ErrServiceClosed", err)
		}
		requireUncharged(t, limiter, localClient)
	})
	t.Run("no_provider", func(t *testing.T) {
		t.Parallel()
		f, limiter := admitFixture(t, access.PostureSecure, nil)
		if err := f.svc.AdmitOIDC(localClient); !errors.Is(err, account.ErrOIDCUnavailable) {
			t.Errorf("AdmitOIDC with OIDC off = %v, want ErrOIDCUnavailable", err)
		}
		requireUncharged(t, limiter, localClient)
	})
	t.Run("plain", func(t *testing.T) {
		t.Parallel()
		for _, posture := range []access.CookiePosture{access.PosturePerRequest, access.PostureSecure} {
			for _, provider := range []*oidc.Provider{rig.provider, nil} {
				f, limiter := admitFixture(t, posture, provider)
				plain := plainClientOf()
				if err := f.svc.AdmitOIDC(plain); !errors.Is(err, access.ErrHTTPSRequired) {
					t.Errorf("%s, OIDC on %t: plain AdmitOIDC = %v, want ErrHTTPSRequired", posture, provider != nil, err)
				}
				requireUncharged(t, limiter, plain)
			}
		}
	})
	t.Run("window_refusal", func(t *testing.T) {
		t.Parallel()
		f, _ := admitFixture(t, access.PostureSecure, rig.provider)
		if err := f.svc.AdmitOIDC(localClient); err != nil {
			t.Fatalf("first AdmitOIDC = %v, want admitted", err)
		}
		err := f.svc.AdmitOIDC(localClient)
		if _, refused := errors.AsType[*ratelimit.RefusedError](err); !refused {
			t.Errorf("second AdmitOIDC from one IP = %v, want *ratelimit.RefusedError", err)
		}
		if err := f.svc.AdmitOIDC(clientAt(1)); err != nil {
			t.Errorf("AdmitOIDC from another IP = %v, want admitted", err)
		}
	})
	t.Run("success", func(t *testing.T) {
		t.Parallel()
		f, limiter := admitFixture(t, access.PostureSecure, rig.provider)
		if err := f.svc.AdmitOIDC(localClient); err != nil {
			t.Fatalf("AdmitOIDC = %v, want admitted", err)
		}
		if err := limiter.Request(ratelimit.IPKey(localClient.IP())); !errors.Is(err, ratelimit.ErrRefused) {
			t.Errorf("Limiter.Request after an admission = %v, want refused: AdmitOIDC charged nothing", err)
		}
	})
}
