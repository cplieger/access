package door

// Tidy is what runs every minute.
func Tidy(d *Door) error { return d.tidy(d.ctx) }

// Living is how many sessions and keys have a context that has not ended.
func Living(d *Door) int {
	d.live.mu.Lock()
	defer d.live.mu.Unlock()
	return len(d.live.open)
}
