// Package crockford is Douglas Crockford's base32
// (https://www.crockford.com/base32.html): the symbols 0-9 and A-Z
// without I, L, O and U, five bits each, most significant bit first. It
// has no check symbol; a caller that wants one carries its own.
package crockford

// alphabet is the encode symbol set, indexed by symbol value.
const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"

// Encode returns b in encode symbols, most significant bit first, the last
// symbol padded with zero bits.
func Encode(b []byte) string {
	out := make([]byte, 0, (len(b)*8+4)/5)
	var acc uint
	bits := 0
	for _, c := range b {
		acc = acc<<8 | uint(c)
		bits += 8
		for bits >= 5 {
			bits -= 5
			out = append(out, alphabet[(acc>>bits)&0x1F])
		}
	}
	if bits > 0 {
		out = append(out, alphabet[(acc<<(5-bits))&0x1F])
	}
	return string(out)
}

// Normalize applies Crockford's decode reading to typed input: it removes
// ASCII '-' and space, folds ASCII a-z to upper case, and maps O and o to
// 0 and I, i, L and l to 1. Every other rune is kept as it is, so a value
// holding one never decodes. It folds byte by byte, never with Unicode
// case mapping, which would turn 'ı' and 'ſ' into ASCII letters and so
// disagree with a client that folds ASCII alone.
func Normalize(s string) string {
	out := make([]byte, 0, len(s))
	for i := range len(s) {
		c := s[i]
		switch {
		case c == '-' || c == ' ':
			continue
		case c == 'O' || c == 'o':
			c = '0'
		case c == 'I' || c == 'i' || c == 'L' || c == 'l':
			c = '1'
		case 'a' <= c && c <= 'z':
			c -= 'a' - 'A'
		}
		out = append(out, c)
	}
	return string(out)
}
