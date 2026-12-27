package account

import "context"

// StoreGeneration names the records a store holds: Structure is drawn when
// the store is created and never changes, and Generation is raised by every
// restore, so a value bound to both matches only the records it was made
// over (rule 29).
type StoreGeneration struct {
	Structure  string
	Generation uint64
}

// GenerationStore answers the store's [StoreGeneration] (rule 29).
type GenerationStore interface {
	Generation(ctx context.Context) (StoreGeneration, error)
}
