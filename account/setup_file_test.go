package account_test

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/access/internal/capture"
	"github.com/cplieger/access/internal/printcheck"
)

// readTokenFile reads a setup token file as IssueSetupTokenFile writes it:
// one line holding the token.
func readTokenFile(t *testing.T, path string) access.Secret {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read the setup token file: %v", err)
	}
	tok, ok := strings.CutSuffix(string(b), "\n")
	if !ok || tok == "" || strings.ContainsAny(tok, "\r\n") {
		t.Fatalf("the setup token file holds %d bytes, want one line with the token", len(b))
	}
	return access.NewSecret(tok)
}

func setupWith(t *testing.T, f *fixture, tok access.Secret) error {
	t.Helper()
	_, err := completed(f.svc.SetupWithPassword(t.Context(), localClient, account.SetupPassword{Token: tok, Username: "root", Password: access.NewSecret(goodPassword)}))
	return err
}

// The token reaches its reader only through a file no other user can read
// (ASVS 13.3.1: a secret is never logged; go/filesafe's WithMode proves the
// stored mode), and the file's token creates the first owner.
func TestIssueSetupTokenFileMode(t *testing.T) {
	t.Parallel()
	start := time.Now().Truncate(time.Second)
	f := newFixture(t, options{edit: func(c *account.Config) { c.Now = func() time.Time { return start } }})
	path := filepath.Join(t.TempDir(), "setup-token")
	expires, err := f.svc.IssueSetupTokenFile(t.Context(), socket, path, 0)
	if err != nil {
		t.Fatalf("IssueSetupTokenFile = %v", err)
	}
	if !expires.Equal(start.Add(24 * time.Hour)) {
		t.Errorf("expiry = %v, want 24h after issue", expires)
	}
	fi, err := os.Stat(path)
	if err != nil || fi.Mode() != 0o600 {
		t.Fatalf("the setup token file's mode = %v, %v, want -rw------- (0600)", fi.Mode(), err)
	}
	if err := setupWith(t, f, readTokenFile(t, path)); err != nil {
		t.Errorf("SetupWithPassword with the file's token = %v, want the first owner created", err)
	}
}

// A reissue rewrites the file, and only its new token admits setup: a new
// setup token voids every earlier one (the standard's rule 5.3).
func TestIssueSetupTokenFileReissueReplaces(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	path := filepath.Join(t.TempDir(), "setup-token")
	if _, err := f.svc.IssueSetupTokenFile(t.Context(), socket, path, 0); err != nil {
		t.Fatalf("IssueSetupTokenFile = %v", err)
	}
	first := readTokenFile(t, path)
	if _, err := f.svc.IssueSetupTokenFile(t.Context(), socket, path, 0); err != nil {
		t.Fatalf("IssueSetupTokenFile, reissued = %v", err)
	}
	second := readTokenFile(t, path)
	if first.Reveal() == second.Reveal() {
		t.Fatal("the reissue left the first token in the file")
	}
	if err := setupWith(t, f, first); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("SetupWithPassword with the first token = %v, want access.ErrTokenInvalid", err)
	}
	if err := setupWith(t, f, second); err != nil {
		t.Errorf("SetupWithPassword with the reissued token = %v, want the first owner created", err)
	}
	if _, err := f.svc.IssueSetupTokenFile(t.Context(), socket, path, 0); !errors.Is(err, account.ErrSetupComplete) {
		t.Errorf("IssueSetupTokenFile after setup = %v, want ErrSetupComplete", err)
	}
	if got := readTokenFile(t, path); got.Reveal() != second.Reveal() {
		t.Error("a refused issue rewrote the file")
	}
}

// Issuing a setup token is a host verb (the standard's rule 6.4): any
// other actor is refused, and no file is written.
func TestIssueSetupTokenFileOutOfBandOnly(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	u := mustUser(t, f.mem, "admin", access.RoleAdmin)
	for name, a := range map[string]account.Actor{
		"principal": account.As(f.sessionPrincipal(t, u, time.Now())),
		"zero":      {},
	} {
		path := filepath.Join(t.TempDir(), "setup-token")
		_, err := f.svc.IssueSetupTokenFile(t.Context(), a, path, 0)
		var pe *account.PolicyError
		if !errors.As(err, &pe) || pe.Reason != "out_of_band_only" {
			t.Errorf("IssueSetupTokenFile from %s = %v, want out_of_band_only", name, err)
		}
		if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("IssueSetupTokenFile from %s left a file: %v", name, err)
		}
	}
}

// A write that fails answers its error after the issue committed: the
// earlier token is void, and a reissue to a writable path recovers.
func TestIssueSetupTokenFileWriteFails(t *testing.T) {
	t.Parallel()
	f := newFixture(t, options{})
	dir := t.TempDir()
	good := filepath.Join(dir, "setup-token")
	if _, err := f.svc.IssueSetupTokenFile(t.Context(), socket, good, 0); err != nil {
		t.Fatalf("IssueSetupTokenFile = %v", err)
	}
	earlier := readTokenFile(t, good)
	if _, err := f.svc.IssueSetupTokenFile(t.Context(), socket, filepath.Join(dir, "missing", "setup-token"), 0); err == nil {
		t.Fatal("IssueSetupTokenFile into a missing directory = nil, want the write's error")
	}
	if err := setupWith(t, f, earlier); !errors.Is(err, access.ErrTokenInvalid) {
		t.Errorf("SetupWithPassword with the token before the failed write = %v, want access.ErrTokenInvalid", err)
	}
	if _, err := f.svc.IssueSetupTokenFile(t.Context(), socket, good, 0); err != nil {
		t.Fatalf("IssueSetupTokenFile, reissued = %v", err)
	}
	if err := setupWith(t, f, readTokenFile(t, good)); err != nil {
		t.Errorf("SetupWithPassword with the reissued token = %v, want the first owner created", err)
	}
}

// No log record, event, stored security-log entry or error text holds a
// token the file delivery issued, through issue, reissue and a failed
// write (ASVS 13.3.1). It swaps slog's default, so it does not run in
// parallel.
func TestSetupTokenNeverLogged(t *testing.T) {
	defaults := capture.Default(t)
	f := newFixture(t, options{})
	ctx := t.Context()
	var scan secretScan
	dir := t.TempDir()
	path := filepath.Join(dir, "setup-token")
	for range 2 {
		if _, err := f.svc.IssueSetupTokenFile(ctx, socket, path, 0); err != nil {
			t.Fatalf("IssueSetupTokenFile = %v", err)
		}
		scan.secret("a setup token the file held", readTokenFile(t, path))
	}
	_, err := f.svc.IssueSetupTokenFile(ctx, socket, filepath.Join(dir, "missing", "setup-token"), 0)
	scan.refused(t, "a write into a missing directory", err)
	if _, err := f.svc.IssueSetupTokenFile(ctx, socket, path, 0); err != nil {
		t.Fatalf("IssueSetupTokenFile = %v", err)
	}
	last := readTokenFile(t, path)
	scan.secret("the live setup token", last)
	if err := setupWith(t, f, last); err != nil {
		t.Fatalf("SetupWithPassword = %v", err)
	}
	scan.sinks(t, printcheck.Records(t, defaults, f.logs), slices.Clone(f.events.all()), logOf(t, f.mem))
	scan.Check(t)
}
