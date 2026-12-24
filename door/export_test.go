package door

import (
	"context"

	"github.com/cplieger/bolttable/v2"
	"github.com/cplieger/go/core/sealed"
)

// Restore does to the open file what a restore does to the new one.
func Restore(d *Door) error {
	return d.db.Update(context.Background(), func(tx *bolttable.Tx) error { return Restored(tx) })
}

// ChangeKey does to the open file what a change of the key does.
func ChangeKey(d *Door, both, fresh *sealed.Sealer) error {
	return d.db.Update(context.Background(), func(tx *bolttable.Tx) error { return Reseal(tx, both, fresh) })
}

// Tidy is what runs every minute.
func Tidy(d *Door) error { return d.tidy(d.ctx) }

// Living is how many sessions and keys have a context that has not ended.
func Living(d *Door) int {
	d.live.mu.Lock()
	defer d.live.mu.Unlock()
	return len(d.live.open)
}
