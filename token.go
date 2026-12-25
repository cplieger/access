package access

// GenerateOpaqueToken generates a cryptographically random opaque token
// suitable for password-reset or email-verification flows. Returns the
// plaintext token (to Reveal only into what is sent to the user) and its hex
// SHA-256 hash (to store in the database). It cannot fail; see
// [generateRandomHex].
func GenerateOpaqueToken() (plaintext Secret, hash Hash) {
	tok := generateRandomHex(32)
	return NewSecret(tok), NewHash(HexSHA256(tok))
}
