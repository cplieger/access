package webauthn

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
)

// TestCheckOrigin_accepts pins the host rule's accepted set under
// AllowSubdomains: https at or under the relying-party ID on any port, and http
// for localhost only.
func TestCheckOrigin_accepts(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		rpID   string
		origin string
	}{
		{name: "rp_id_itself", rpID: "example.com", origin: "https://example.com"},
		{name: "subdomain", rpID: "example.com", origin: "https://sub.example.com"},
		{name: "deeper_subdomain", rpID: "example.com", origin: "https://a.b.example.com"},
		{name: "subdomain_custom_port", rpID: "example.com", origin: "https://sub.example.com:8443"},
		{name: "sibling_subdomain", rpID: "example.com", origin: "https://evil.example.com"},
		{name: "localhost_http_custom_port", rpID: "localhost", origin: "http://localhost:8374"},
		{name: "localhost_https", rpID: "localhost", origin: "https://localhost"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rp := mustNew(t, RPConfig{ID: tt.rpID, DisplayName: "Example", AllowSubdomains: true})
			if err := rp.CheckOrigin(mustParseOrigin(t, tt.origin)); err != nil {
				t.Errorf("CheckOrigin(%q) for RP %q = %v, want nil", tt.origin, tt.rpID, err)
			}
		})
	}
}

// TestCheckOrigin_refuses pins each policy-stage reason and the rule order:
// the IP rule fires before the scheme rule, so an address that can never carry
// a passkey is reported as that rather than as "add TLS".
func TestCheckOrigin_refuses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		rpID   string
		origin string
		want   access.OriginRejection
	}{
		{name: "dot_guard_evilexample", rpID: "example.com", origin: "https://evilexample.com", want: access.OriginRejectHostNotCovered},
		{name: "rp_id_as_prefix", rpID: "example.com", origin: "https://example.com.evil.test", want: access.OriginRejectHostNotCovered},
		{name: "unrelated_host", rpID: "example.com", origin: "https://notexample.com", want: access.OriginRejectHostNotCovered},
		{name: "http_subdomain", rpID: "example.com", origin: "http://sub.example.com", want: access.OriginRejectInsecureScheme},
		{name: "http_sub_localhost", rpID: "localhost", origin: "http://sub.localhost", want: access.OriginRejectInsecureScheme},
		{name: "http_localhost_wrong_rp", rpID: "example.com", origin: "http://localhost", want: access.OriginRejectHostNotCovered},
		{name: "http_wrong_host_for_localhost_rp", rpID: "localhost", origin: "http://example.com", want: access.OriginRejectInsecureScheme},
		{name: "ipv4_https", rpID: "example.com", origin: "https://10.0.0.5", want: access.OriginRejectIPHost},
		{name: "ipv4_http_reports_ip_before_scheme", rpID: "example.com", origin: "http://10.0.0.5:8374", want: access.OriginRejectIPHost},
		{name: "ipv6", rpID: "example.com", origin: "https://[::1]", want: access.OriginRejectIPHost},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rp := mustNew(t, RPConfig{ID: tt.rpID, DisplayName: "Example"})
			o := mustParseOrigin(t, tt.origin)
			err := rp.CheckOrigin(o)
			oe, ok := errors.AsType[*access.OriginError](err)
			if !ok {
				t.Fatalf("CheckOrigin(%q) for RP %q = %v, want a *access.OriginError", tt.origin, tt.rpID, err)
			}
			if oe.Reason != tt.want {
				t.Errorf("CheckOrigin(%q) for RP %q reason = %q, want %q", tt.origin, tt.rpID, oe.Reason, tt.want)
			}
			if oe.RPID != tt.rpID || oe.Origin != o.String() {
				t.Errorf("CheckOrigin(%q) error names origin %q for RP %q, want %q for %q", tt.origin, oe.Origin, oe.RPID, o.String(), tt.rpID)
			}
		})
	}
}

// TestCheckOrigin_zeroOriginRefused pins the fail-closed answer for an origin
// that was never parsed.
func TestCheckOrigin_zeroOriginRefused(t *testing.T) {
	t.Parallel()
	rp := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example"})
	err := rp.CheckOrigin(access.Origin{})
	oe, ok := errors.AsType[*access.OriginError](err)
	if !ok || oe.Reason != access.OriginRejectNoOrigin {
		t.Errorf("CheckOrigin(access.Origin{}) = %v, want reason %q", err, access.OriginRejectNoOrigin)
	}
}

// TestCheckOrigin_dotGuardIsLoadBearing is the dedicated anchor for the
// separator in the suffix test (GHSA-22w3-693w-x895): a host that merely ENDS
// WITH the relying-party ID is not under it.
func TestCheckOrigin_dotGuardIsLoadBearing(t *testing.T) {
	t.Parallel()
	rp := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example", AllowSubdomains: true})
	if err := rp.CheckOrigin(mustParseOrigin(t, "https://sub.example.com")); err != nil {
		t.Errorf("CheckOrigin(https://sub.example.com) = %v, want nil", err)
	}
	err := rp.CheckOrigin(mustParseOrigin(t, "https://evilexample.com"))
	oe, ok := errors.AsType[*access.OriginError](err)
	if !ok || oe.Reason != access.OriginRejectHostNotCovered {
		t.Errorf("CheckOrigin(https://evilexample.com) = %v, want reason %q", err, access.OriginRejectHostNotCovered)
	}
}

// TestCheckOrigin_allowlist pins the set-list arm: the policy first, then an
// exact scheme+host+port match against the parsed list, so a sibling subdomain
// the policy alone admits is refused, and no dimension of the comparison is
// collapsed (CVE-2026-30964 collapsed origins to their host).
func TestCheckOrigin_allowlist(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		origins []string
		origin  string
		want    access.OriginRejection // "" means accepted
	}{
		{name: "sibling_subdomain_refused", origins: []string{"https://subflux.example.com"}, origin: "https://evil.example.com", want: access.OriginRejectNotAllowlisted},
		{name: "listed_origin_accepted", origins: []string{"https://subflux.example.com"}, origin: "https://subflux.example.com"},
		{name: "port_differs_refused", origins: []string{"https://subflux.example.com"}, origin: "https://subflux.example.com:8443", want: access.OriginRejectNotAllowlisted},
		{name: "policy_fires_before_list", origins: []string{"https://subflux.example.com"}, origin: "http://subflux.example.com", want: access.OriginRejectInsecureScheme},
		{name: "canonical_equality_accepted", origins: []string{"https://subflux.example.com"}, origin: "https://Subflux.Example.com:443"},
		{name: "two_entries_first_accepted", origins: []string{"https://a.example.com", "https://b.example.com"}, origin: "https://a.example.com"},
		{name: "two_entries_second_accepted", origins: []string{"https://a.example.com", "https://b.example.com"}, origin: "https://b.example.com"},
		{name: "two_entries_third_refused", origins: []string{"https://a.example.com", "https://b.example.com"}, origin: "https://c.example.com", want: access.OriginRejectNotAllowlisted},
		{name: "listed_with_default_port_matches_implicit", origins: []string{"https://subflux.example.com:443"}, origin: "https://subflux.example.com"},
		// GHSA-f7pm-6hr8-7ggm: an allowlist reduced to hosts let a second port through.
		{name: "GHSA-f7pm-6hr8-7ggm_listed_port_differs_refused", origins: []string{"https://login.example.com:8443"}, origin: "https://login.example.com:9443", want: access.OriginRejectNotAllowlisted},
		{name: "listed_port_accepted", origins: []string{"https://login.example.com:8443"}, origin: "https://login.example.com:8443"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rp := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example", Origins: tt.origins})
			err := rp.CheckOrigin(mustParseOrigin(t, tt.origin))
			if tt.want == "" {
				if err != nil {
					t.Errorf("CheckOrigin(%q) with Origins %q = %v, want nil", tt.origin, tt.origins, err)
				}
				return
			}
			oe, ok := errors.AsType[*access.OriginError](err)
			if !ok {
				t.Fatalf("CheckOrigin(%q) with Origins %q = %v, want a *access.OriginError", tt.origin, tt.origins, err)
			}
			if oe.Reason != tt.want {
				t.Errorf("CheckOrigin(%q) with Origins %q reason = %q, want %q", tt.origin, tt.origins, oe.Reason, tt.want)
			}
		})
	}
}

// TestNew_originsCannotWiden pins the construction-time refusal: a listed
// origin the policy would itself reject, or one that is not an origin at all,
// makes New fail with a typed error naming the entry, its index and the reason.
func TestNew_originsCannotWiden(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name      string
		origins   []string
		wantIndex int
		wantEntry string
		want      access.OriginRejection
	}{
		{name: "http_subdomain", origins: []string{"http://subflux.example.com"}, wantIndex: 0, wantEntry: "http://subflux.example.com", want: access.OriginRejectInsecureScheme},
		{name: "second_entry_not_covered", origins: []string{"https://subflux.example.com", "https://evilexample.com"}, wantIndex: 1, wantEntry: "https://evilexample.com", want: access.OriginRejectHostNotCovered},
		{name: "ip_host", origins: []string{"https://10.0.0.5"}, wantIndex: 0, wantEntry: "https://10.0.0.5", want: access.OriginRejectIPHost},
		{name: "bare_host_no_scheme", origins: []string{"subflux.example.com"}, wantIndex: 0, wantEntry: "subflux.example.com", want: access.OriginRejectMalformed},
		{name: "empty_string_is_not_unset", origins: []string{""}, wantIndex: 0, wantEntry: "", want: access.OriginRejectMalformed},
		{name: "trailing_dot", origins: []string{"https://subflux.example.com."}, wantIndex: 0, wantEntry: "https://subflux.example.com.", want: access.OriginRejectTrailingDot},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rp, err := New(RPConfig{ID: "example.com", DisplayName: "Example", Origins: tt.origins})
			if rp != nil {
				t.Errorf("New(Origins %q) = %v, want nil on refusal", tt.origins, rp)
			}
			le, ok := errors.AsType[*OriginsError](err)
			if !ok {
				t.Fatalf("New(Origins %q) error = %v, want a *OriginsError", tt.origins, err)
			}
			if le.Index != tt.wantIndex || le.Entry != tt.wantEntry {
				t.Errorf("New(Origins %q) refused [%d] %q, want [%d] %q", tt.origins, le.Index, le.Entry, tt.wantIndex, tt.wantEntry)
			}
			inner, ok := errors.AsType[*access.OriginError](err)
			if !ok {
				t.Fatalf("New(Origins %q) error = %v, want the inner *access.OriginError reachable through errors.As", tt.origins, err)
			}
			if inner.Reason != tt.want {
				t.Errorf("New(Origins %q) inner reason = %q, want %q", tt.origins, inner.Reason, tt.want)
			}
		})
	}
}

// TestOriginsError_messageComposesOnce pins the message shape: the entry's
// index, then the wrapped *access.OriginError's own message, which names the
// relying party and the reason but never the origin, so each fact appears
// once and no package prefix repeats.
func TestOriginsError_messageComposesOnce(t *testing.T) {
	t.Parallel()
	_, err := New(RPConfig{ID: "example.com", DisplayName: "Example", Origins: []string{"https://subflux.example.com", "https://evilexample.com"}})
	if err == nil {
		t.Fatal("New(Origins with evilexample.com) error = nil, want a refusal")
	}
	oe, ok := errors.AsType[*access.OriginError](err)
	if !ok {
		t.Fatalf("New error = %v, want a wrapped *access.OriginError", err)
	}
	if want := "access/webauthn: RPConfig.Origins[1] cannot narrow the origin policy: " + oe.Error(); err.Error() != want {
		t.Errorf("New error = %q, want %q", err, want)
	}
	for fact, want := range map[string]int{"access/webauthn:": 1, "Origins[1]": 1, `"example.com"`: 1, "evilexample": 0} {
		if n := strings.Count(err.Error(), fact); n != want {
			t.Errorf("New error = %q carries %s %d times, want %d", err, fact, n, want)
		}
	}
}

// TestDefaultOriginRefusesSibling: with no Origins the relying party accepts
// only its exact origin, so a sibling subdomain on another port is refused,
// and AllowSubdomains accepts it.
func TestDefaultOriginRefusesSibling(t *testing.T) {
	t.Parallel()
	sibling := mustParseOrigin(t, "https://evil.example.com:8443")
	err := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example"}).CheckOrigin(sibling)
	if oe, ok := errors.AsType[*access.OriginError](err); !ok || oe.Reason != access.OriginRejectNotAllowlisted {
		t.Errorf("default CheckOrigin(%s) = %v, want reason %q", sibling, err, access.OriginRejectNotAllowlisted)
	}
	if err := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example", AllowSubdomains: true}).CheckOrigin(sibling); err != nil {
		t.Errorf("AllowSubdomains CheckOrigin(%s) = %v, want nil", sibling, err)
	}
}

// TestCheckOrigin_default pins the default accepted set: https://<ID> on the
// default port, plus http://localhost for the ID localhost, with nil and empty
// Origins alike. Every origin the host rule admits beyond it is not_allowlisted.
func TestCheckOrigin_default(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		rpID   string
		origin string
		want   access.OriginRejection // "" means accepted
	}{
		{name: "exact_origin", rpID: "example.com", origin: "https://example.com"},
		{name: "explicit_default_port", rpID: "example.com", origin: "https://example.com:443"},
		{name: "exact_host_other_port", rpID: "example.com", origin: "https://example.com:8443", want: access.OriginRejectNotAllowlisted},
		{name: "subdomain", rpID: "example.com", origin: "https://sub.example.com", want: access.OriginRejectNotAllowlisted},
		{name: "subdomain_rp_parent_refused", rpID: "sub.example.com", origin: "https://example.com", want: access.OriginRejectHostNotCovered},
		{name: "localhost_https", rpID: "localhost", origin: "https://localhost"},
		{name: "localhost_http", rpID: "localhost", origin: "http://localhost"},
		{name: "localhost_http_other_port", rpID: "localhost", origin: "http://localhost:8374", want: access.OriginRejectNotAllowlisted},
		{name: "localhost_https_other_port", rpID: "localhost", origin: "https://localhost:8443", want: access.OriginRejectNotAllowlisted},
		{name: "http_example_refused_by_host_rule", rpID: "example.com", origin: "http://example.com", want: access.OriginRejectInsecureScheme},
	}
	for _, tt := range tests {
		for suffix, origins := range map[string][]string{"nil_origins": nil, "empty_origins": {}} {
			t.Run(tt.name+"_"+suffix, func(t *testing.T) {
				t.Parallel()
				rp := mustNew(t, RPConfig{ID: tt.rpID, DisplayName: "Example", Origins: origins})
				err := rp.CheckOrigin(mustParseOrigin(t, tt.origin))
				if tt.want == "" {
					if err != nil {
						t.Errorf("CheckOrigin(%q) for RP %q with Origins %#v = %v, want nil", tt.origin, tt.rpID, origins, err)
					}
					return
				}
				if oe, ok := errors.AsType[*access.OriginError](err); !ok || oe.Reason != tt.want {
					t.Errorf("CheckOrigin(%q) for RP %q with Origins %#v = %v, want reason %q", tt.origin, tt.rpID, origins, err, tt.want)
				}
			})
		}
	}
}

// TestNew_refusesOriginsWithAllowSubdomains: the two settings contradict each
// other, so New refuses them together and names both fields.
func TestNew_refusesOriginsWithAllowSubdomains(t *testing.T) {
	t.Parallel()
	rp, err := New(RPConfig{ID: "example.com", DisplayName: "Example", Origins: []string{"https://example.com"}, AllowSubdomains: true})
	if err == nil || rp != nil {
		t.Fatalf("New(Origins and AllowSubdomains) = %v, %v; want nil and an error", rp, err)
	}
	if !strings.Contains(err.Error(), "RPConfig.Origins") || !strings.Contains(err.Error(), "RPConfig.AllowSubdomains") {
		t.Errorf("New error = %q, want it to name both fields", err)
	}
	for _, origins := range [][]string{nil, {}} {
		if _, err := New(RPConfig{ID: "example.com", DisplayName: "Example", Origins: origins, AllowSubdomains: true}); err != nil {
			t.Errorf("New(Origins %#v, AllowSubdomains) = %v, want nil", origins, err)
		}
	}
}

// TestNew_storesParsedOriginList pins that the list is stored in canonical
// form, so a listed entry and a presented origin compare field by field.
func TestNew_storesParsedOriginList(t *testing.T) {
	t.Parallel()
	rp := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example", Origins: []string{"https://Example.com:443", "https://sub.example.com:8443"}})
	got := make([]string, 0, len(rp.origins))
	for _, o := range rp.origins {
		got = append(got, o.String())
	}
	want := []string{"https://example.com", "https://sub.example.com:8443"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("New stored origins %q, want %q", got, want)
	}
}

// TestNew_refusesIllegalRPID pins that New applies ValidateRPID, so a
// misspelled or IP relying party fails at construction rather than at ceremony
// time.
func TestNew_refusesIllegalRPID(t *testing.T) {
	t.Parallel()
	for _, id := range []string{"Example.COM", "10.0.0.5", "foo.123", "-foo.example.com", "example.com."} {
		rp, err := New(RPConfig{ID: id, DisplayName: "Example"})
		if !errors.Is(err, ErrIllegalRPID) {
			t.Errorf("New(RPConfig{ID: %q}) = %v, %v; want ErrIllegalRPID", id, rp, err)
		}
	}
}

// TestCeremonyBindsItsOrigin is the CVE-2026-30964 port case asserted at the
// finish: a ceremony accepts only client data naming the origin it began at
// (WebAuthn §7.1's origin step), so a response from
// another port, a sibling subdomain, or a second allowlisted origin is
// refused, and the bound origin itself passes the origin step.
func TestCeremonyBindsItsOrigin(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name       string
		origins    []string
		beginAt    string
		responder  string
		subdomains bool
	}{
		{name: "port_differs", beginAt: "https://sub.example.com:8443", responder: "https://sub.example.com:9443", subdomains: true},
		{name: "sibling_subdomain_with_list", origins: []string{"https://subflux.example.com"}, beginAt: "https://subflux.example.com", responder: "https://evil.example.com"},
		{name: "second_allowlisted_origin", origins: []string{"https://a.example.com", "https://b.example.com"}, beginAt: "https://a.example.com", responder: "https://b.example.com"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			rp := mustNew(t, RPConfig{ID: "example.com", DisplayName: "Example", Origins: tt.origins, AllowSubdomains: tt.subdomains})
			user := &access.User{ID: 7, Username: "alex", WebAuthnHandle: access.GenerateWebAuthnHandle()}
			set, now := testSet(t, rp), time.Now()
			_, c, err := set.BeginRegistration(user, nil, mustParseOrigin(t, tt.beginAt), now)
			if err != nil {
				t.Fatalf("BeginRegistration at %q: %v", tt.beginAt, err)
			}
			st := opened(c)
			if st == nil {
				t.Fatalf("BeginRegistration at %q returned no ceremony", tt.beginAt)
			}
			if _, err := set.FinishRegistration(user, c, registrationBody(t, st.challenge, tt.responder), now); !errors.Is(err, errOrigin) {
				t.Errorf("FinishRegistration with client data from %q = %v, want errOrigin", tt.responder, err)
			}
			if _, err := set.FinishRegistration(user, c, registrationBody(t, st.challenge, tt.beginAt), now); err == nil || errors.Is(err, errOrigin) {
				t.Errorf("FinishRegistration with client data from %q = %v, want it past the origin step and refused later", tt.beginAt, err)
			}
		})
	}
}

func mustNew(t testing.TB, cfg RPConfig) *RelyingParty {
	t.Helper()
	rp, err := New(cfg)
	if err != nil {
		t.Fatalf("New(%+v): %v", cfg, err)
	}
	return rp
}

// registrationBody builds a registration response whose client data
// declares origin and carries challenge, over an attestation object that
// parses. It reaches the origin step; with UV clear nothing past the
// authenticator data can succeed.
func registrationBody(t *testing.T, challenge []byte, origin string) io.Reader {
	t.Helper()
	b64 := base64.RawURLEncoding.EncodeToString
	clientData, err := json.Marshal(map[string]string{"type": "webauthn.create", "challenge": b64(challenge), "origin": origin})
	if err != nil {
		t.Fatalf("marshal client data: %v", err)
	}
	credID := []byte{1, 2, 3}
	authData := make([]byte, 0, 64)
	authData = append(authData, make([]byte, 32)...)
	authData = append(authData, 0x41) // UP and AT (WebAuthn §6.1)
	authData = append(authData, 0, 0, 0, 1)
	authData = append(authData, make([]byte, 16)...)
	authData = append(authData, 0, byte(len(credID)))
	authData = append(authData, credID...)
	authData = append(authData, 0xa0)
	attestation := cborEnc(cborMap{"fmt", "none", "attStmt", cborMap{}, "authData", authData})
	body, err := json.Marshal(map[string]any{
		"id":    b64(credID),
		"rawId": b64(credID),
		"type":  "public-key",
		"response": map[string]string{
			"attestationObject": b64(attestation),
			"clientDataJSON":    b64(clientData),
		},
	})
	if err != nil {
		t.Fatalf("marshal response body: %v", err)
	}
	return bytes.NewReader(body)
}

// TestOriginRejections pins each rejection to the stage that produces it:
// ParseOrigin for the parse stage, CheckOrigin for the policy and list stages.
func TestOriginRejections(t *testing.T) {
	t.Parallel()
	parse := func(raw string) func(*testing.T) error {
		return func(*testing.T) error { _, err := access.ParseOrigin(raw); return err }
	}
	check := func(cfg RPConfig, origin string) func(*testing.T) error {
		return func(t *testing.T) error {
			var o access.Origin
			if origin != "" {
				o = mustParseOrigin(t, origin)
			}
			return mustNew(t, cfg).CheckOrigin(o)
		}
	}
	rp := RPConfig{ID: "example.com", DisplayName: "Example"}
	listed := RPConfig{ID: "example.com", DisplayName: "Example", Origins: []string{"https://a.example.com"}}
	producers := map[access.OriginRejection]func(*testing.T) error{
		access.OriginRejectMalformed:      parse("example.com"),
		access.OriginRejectTrailingDot:    parse("https://sub.example.com."),
		access.OriginRejectEmptyLabel:     parse("https://sub..example.com"),
		access.OriginRejectNonASCII:       parse("https://ex\u00e4mple.com"),
		access.OriginRejectNoOrigin:       check(rp, ""),
		access.OriginRejectInsecureScheme: check(rp, "http://sub.example.com"),
		access.OriginRejectIPHost:         check(rp, "https://10.0.0.5"),
		access.OriginRejectHostNotCovered: check(rp, "https://notexample.com"),
		access.OriginRejectNotAllowlisted: check(listed, "https://b.example.com"),
	}
	all := access.OriginRejections()
	if len(producers) != len(all) {
		t.Fatalf("%d producers for %d rejections", len(producers), len(all))
	}
	for _, r := range all {
		t.Run(string(r), func(t *testing.T) {
			t.Parallel()
			produce, ok := producers[r]
			if !ok {
				t.Fatalf("no producer for %s", r)
			}
			if oe, ok := errors.AsType[*access.OriginError](produce(t)); !ok || oe.Reason != r {
				t.Errorf("the %s producer did not return an *access.OriginError with that Reason", r)
			}
		})
	}
}
