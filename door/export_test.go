package door

import (
	"context"

	"github.com/cplieger/bolttable/v2"
)

// Restore does to the open file what a restore does to the new one.
func Restore(d *Door) error {
	return d.db.Update(context.Background(), func(tx *bolttable.Tx) error { return restored(tx, d.sealer) })
}

// Answer solves a puzzle of d without work.
func Answer(d *Door, task string) string { return d.puzzles.Answer(task) }

// Tidy is what runs every minute.
func Tidy(d *Door) error { return d.tidy(d.ctx) }

// Living is how many sessions and keys have a context that has not ended.
func Living(d *Door) int {
	d.live.mu.Lock()
	defer d.live.mu.Unlock()
	return len(d.live.open)
}
