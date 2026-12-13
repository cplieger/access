// Package fleet is access's adapter onto httpwire: a [Guard] that admits
// each row of an app's table through access's gate, and the catalog entries
// of the codes it answers.
package fleet

// Guard admits each row of an httpwire table through access's gate.
type Guard struct{}
