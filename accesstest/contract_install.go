package accesstest

import (
	"context"
	"strings"
	"testing"

	"github.com/cplieger/access/account"
)

// installs are three distinct records rule 29's cases write; the second,
// the one a rolled-back Update writes, holds a KeyID of the most bytes a
// store must keep.
var installs = []account.Install{
	{Epoch: "epoch-1"},
	{Epoch: "epoch-2", KeyID: strings.Repeat("k", 128)},
	{Epoch: "epoch-1", KeyID: "key-1"},
}

var installRecord = oneRecord[account.Install]{
	name: "Install", rule: "rule 29", each: "each_record", values: installs,
	get: func(ctx context.Context, tx account.Tx) (account.Install, bool, error) { return tx.Install(ctx) },
	set: func(ctx context.Context, tx account.Tx, rec account.Install) error { return tx.SetInstall(ctx, rec) },
}

func readInstall(t *testing.T, tx account.Tx, when string, want account.Install, wantSet bool) {
	t.Helper()
	installRecord.read(t, tx, when, want, wantSet)
}

// install: rule 29, the install record and its set bit.
func (c *contract) install(t *testing.T) { installRecord.run(t, c) }
