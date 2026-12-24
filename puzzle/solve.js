// solvePuzzle finds the answer to a task of the sign-in, or answers null when
// no counter it tried fits. It is the same as Solve in Go; testdata/examples.json
// is checked against both. Several workers share the work: each gets the same
// step, their number, and its own start from 0. Run it in a worker, while the
// person types.
export async function solvePuzzle(task, start = 0, step = 1) {
  const bytes = Uint8Array.from(atob(task.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  if (bytes.length !== 57 || bytes[0] !== 1) return null;
  const ticket = bytes.slice(0, 41);
  const target = bytes.slice(41);
  const numbers = new DataView(bytes.buffer);
  const iterations = numbers.getUint32(1);
  const span = numbers.getUint32(5);
  if (iterations === 0 || iterations > 20000 || span > 16384) return null;
  const key = await crypto.subtle.importKey("raw", ticket, "PBKDF2", false, ["deriveBits"]);
  const salt = new Uint8Array(16);
  for (let counter = start; counter < span; counter += step) {
    new DataView(salt.buffer).setUint32(0, counter);
    const got = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, 128));
    if (got.every((b, i) => b === target[i])) {
      const answer = new Uint8Array(45);
      answer.set(ticket);
      answer.set(salt.subarray(0, 4), 41);
      return btoa(String.fromCharCode(...answer)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    }
  }
  return null;
}
