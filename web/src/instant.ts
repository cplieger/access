// RFC 3339 §5.6 date-time as Go's time.Time JSON writes it. Not Date.parse, which ECMA-262
// (21.4.1.32) specifies only for exactly three fraction digits.
const DATE_TIME =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?(?:Z|([+-])(\d{2}):(\d{2}))$/;

const MINUTE = 60_000;
const DAY = 86_400_000;
const NAMED = 64;

function daysInMonth(y: number, m: number): number {
  if (m === 2) {
    return y % 4 === 0 && (y % 100 !== 0 || y % 400 === 0) ? 29 : 28;
  }
  return m === 4 || m === 6 || m === 9 || m === 11 ? 30 : 31;
}

// Days since 1970-01-01 in the proleptic Gregorian calendar
// (http://howardhinnant.github.io/date_algorithms.html#days_from_civil). Not Date.UTC, which
// reads a year from 0 to 99 as 1900 plus that year.
function daysFromCivil(year: number, m: number, d: number): number {
  const y = m <= 2 ? year - 1 : year;
  const era = Math.floor(y / 400);
  const yoe = y - era * 400;
  const doy = Math.floor((153 * ((m + 9) % 12) + 2) / 5) + d - 1;
  return era * 146_097 + yoe * 365 + Math.floor(yoe / 4) - Math.floor(yoe / 100) + doy - 719_468;
}

function refuse(text: string): SyntaxError {
  const named =
    text.length > NAMED ? `${JSON.stringify(text.slice(0, NAMED))}…` : JSON.stringify(text);
  return new SyntaxError(`parseInstant: not an RFC 3339 date-time: ${named}`);
}

/**
 * Reads a wire instant, RFC 3339 `date-time` as a Go server writes it (uppercase `T`, 0 to 9
 * fraction digits, `Z` or a `±hh:mm` offset), as Unix milliseconds. Digits past the third are
 * truncated toward the earlier millisecond, so two instants within one millisecond compare equal.
 * Any other text throws a `SyntaxError` naming it. Compare instants through this, never as text.
 */
export function parseInstant(text: string): number {
  const m = DATE_TIME.exec(text);
  if (m === null) {
    throw refuse(text);
  }
  const [y, mo, d, h, mi, s] = m.slice(1, 7).map(Number) as [
    number,
    number,
    number,
    number,
    number,
    number,
  ];
  const [, , , , , , , fraction = "", sign, oh = "00", om = "00"] = m;
  const offsetHours = Number(oh);
  const offsetMinutes = Number(om);
  if (
    mo < 1 ||
    mo > 12 ||
    d < 1 ||
    d > daysInMonth(y, mo) ||
    h > 23 ||
    mi > 59 ||
    s > 59 ||
    offsetHours > 23 ||
    offsetMinutes > 59
  ) {
    throw refuse(text);
  }
  const offset = (sign === "-" ? -1 : 1) * (offsetHours * 60 + offsetMinutes) * MINUTE;
  const millis = Number(fraction.padEnd(3, "0").slice(0, 3));
  return daysFromCivil(y, mo, d) * DAY + ((h * 60 + mi) * 60 + s) * 1000 + millis - offset;
}
