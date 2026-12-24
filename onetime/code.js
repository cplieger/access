// looksLikeOneTimeCode reports whether text typed into the password field has
// the form of a one-time code. It gives the same answer as Recognise in Go;
// testdata/examples.json is checked against both.
export function looksLikeOneTimeCode(typed) {
  const alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  if (new TextEncoder().encode(typed).length > 80) return false;
  const code = typed.replace(/[- ]/g, "").replace(/[a-z]/g, (c) => c.toUpperCase()).replace(/O/g, "0").replace(/[IL]/g, "1");
  if (!/^[0-9A-HJKMNP-TV-Z]{20}$/.test(code)) return false;
  let crc = 0xffffffff;
  for (let i = 0; i < 16; i++) {
    crc ^= code.charCodeAt(i);
    for (let k = 0; k < 8; k++) crc = crc & 1 ? (crc >>> 1) ^ 0xedb88320 : crc >>> 1;
  }
  crc = (crc ^ 0xffffffff) >>> 0;
  let check = "";
  for (let shift = 15; shift >= 0; shift -= 5) check += alphabet[(crc >>> shift) & 31];
  return code.slice(16) === check;
}
