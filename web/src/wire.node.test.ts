import type { AuthErr } from "./transport.js";
import { describe, expect, it, vi } from "vitest";
import {
  auditKinds,
  codes,
  eventKinds,
  fixture,
  fixtures,
  index,
  isObject,
  reasons,
  routes,
  types,
  validatorFor,
  validators,
} from "./test-helpers/wire.js";
import type { WireField } from "./test-helpers/wire.js";
import {
  ATTACHMENTS,
  AUDIT_KINDS,
  CODES,
  EVENT_KINDS,
  HTTPS_FEATURES,
  LOG_CLASSES,
  LOST_ANSWERS,
  METHODS,
  NEXT_STEPS,
  PENDING_METHODS,
  REASONS,
  SSO_MODES,
  REGISTRATION_MODES,
  ROLES,
  TOKEN_PURPOSES,
  MAX_FIELDS,
  authCode,
  authReason,
  errorReason,
  refusedFields,
  parseAdminCodeOutcome,
  parseCeremonyResponse,
  parseCreationCeremonyResponse,
  parseEnrolmentOutcome,
  parseKeyView,
  parseMeResponse,
  parseRegistrationOutcome,
  parseRequestCeremonyResponse,
  parseSecurityLogView,
  parseSessionView,
  parseSignInOutcome,
  parseStateResponse,
  parseUserView,
} from "./wire.js";

// Files that are no wire type: the indexes, and the error bodies an ErrorWriter writes.
const META = new Set([
  "index",
  "codes",
  "reasons",
  "auditkinds",
  "eventkinds",
  "instants",
  "queries",
  "types",
  "routes",
  "ErrorEnvelope",
]);

function typeOf(name: string): string {
  const dot = name.indexOf(".");
  return dot === -1 ? name : name.slice(0, dot);
}

function fieldsOf(type: string): readonly WireField[] {
  const f = types.get(type);
  if (f === undefined) {
    throw new Error(`types.json has no ${type}`);
  }
  return f;
}

function without(v: unknown, key: string): Record<string, unknown> {
  if (!isObject(v)) {
    throw new Error("fixture is not an object");
  }
  const { [key]: _dropped, ...rest } = v;
  return rest;
}

// Every path to a JSON object below v, except inside public_key, whose WebAuthn options are
// the browser's shape and drop an unknown member rather than refuse it, and setup_choice,
// which the server passes on unread.
function objectPaths(v: unknown, at: readonly (string | number)[] = []): (string | number)[][] {
  if (Array.isArray(v)) {
    return v.flatMap((x: unknown, i) => objectPaths(x, [...at, i]));
  }
  if (!isObject(v)) {
    return [];
  }
  return [
    [...at],
    ...Object.entries(v).flatMap(([k, x]) =>
      k === "public_key" || k === "setup_choice" ? [] : objectPaths(x, [...at, k]),
    ),
  ];
}

function withExtra(v: unknown, path: readonly (string | number)[]): unknown {
  const copy: unknown = structuredClone(v);
  let target: unknown = copy;
  for (const step of path) {
    target = (target as Record<string | number, unknown>)[step];
  }
  (target as Record<string, unknown>)["unexpected"] = 1;
  return copy;
}

interface FieldSite {
  readonly path: readonly (string | number)[];
  readonly optional: boolean;
}

// Every field types.json lists for v, at any depth, by its path in v; a list field's rows
// apply to each of its elements.
function fieldSites(
  rows: readonly WireField[],
  v: unknown,
  at: readonly (string | number)[] = [],
): FieldSite[] {
  if (!isObject(v)) {
    return [];
  }
  return rows.flatMap((row) => {
    const path = [...at, row.name];
    const x = v[row.name];
    const fields = row.fields;
    const below =
      fields === undefined
        ? []
        : Array.isArray(x)
          ? x.flatMap((e: unknown, i) => fieldSites(fields, e, [...path, i]))
          : fieldSites(fields, x, path);
    return [{ path, optional: row.optional }, ...below];
  });
}

function withoutAt(v: unknown, path: readonly (string | number)[]): unknown {
  const copy: unknown = structuredClone(v);
  let target = copy as Record<string | number, unknown>;
  for (const step of path.slice(0, -1)) {
    target = target[step] as Record<string | number, unknown>;
  }
  Reflect.deleteProperty(target, path[path.length - 1] as string | number);
  return copy;
}

// A failure as the client settles it: the code and reason its refusal hook read.
function err(status: number, code?: string, reason?: string): AuthErr {
  return {
    ok: false,
    status,
    error: "x",
    ...(code === undefined ? {} : { code }),
    ...(reason === undefined ? {} : { reason }),
  };
}

// The wire types whose members types.json lists. Signals is the passkey engine's encoding, sent
// as it is; its fixture is the engine's and its members are WebAuthn's (below).
const described = index.filter((t) => types.has(t));

// The union types: types.json marks their fields as arms.
const unions = described.filter((t) => fieldsOf(t).some((x) => x.arm !== undefined));

describe("wire fixtures", () => {
  it("has one validator per Go wire type, and a type for every fixture", () => {
    expect(Object.keys(validators).sort()).toEqual([...index].sort());
    expect([...types.keys()].sort()).toEqual([...described].sort());
    expect(index.filter((t) => !types.has(t))).toEqual(["Signals"]);
    for (const name of fixtures.keys()) {
      if (!META.has(typeOf(name))) {
        expect(index, `${name}.json`).toContain(typeOf(name));
      }
    }
    expect(() => validatorFor("constructor")).toThrow("no validator");
  });

  it.each([...index])("%s: the fixture decodes to an equal, fresh value", (type) => {
    const f = fixture(type);
    const out = validatorFor(type)(f);
    expect(out).toEqual(f);
    expect(out).not.toBe(f);
  });

  it.each([...described])("%s: the fixture sets exactly the fields Go declares", (type) => {
    const f = fixture(type);
    expect(isObject(f)).toBe(true);
    const rows = fieldsOf(type);
    const first = rows.find((x) => x.arm !== undefined)?.arm;
    // A union's fixture sets its first arm's fields and those beside every arm; each other arm
    // has a variant.
    const want = rows
      .filter((x) => first === undefined || x.arm === first || x.arm === undefined)
      .map((x) => x.name);
    expect(Object.keys(f as object).sort()).toEqual(want.sort());
  });

  it.each([...index])("%s: an unknown field is refused at every level", (type) => {
    const f = fixture(type);
    const paths = objectPaths(f);
    expect(paths.length).toBeGreaterThan(0);
    for (const path of paths) {
      expect(validatorFor(type)(withExtra(f, path)), path.join(".")).toBeUndefined();
    }
  });

  it.each([...described])(
    "%s: a missing required field at any depth is refused, a missing optional one is not",
    (type) => {
      const f = fixture(type);
      const sites = fieldSites(fieldsOf(type), f);
      expect(sites.length).toBeGreaterThanOrEqual(fieldsOf(type).length);
      const arms = new Set(
        fieldsOf(type)
          .filter((x) => x.arm !== undefined)
          .map((x) => x.name),
      );
      const beside = fieldsOf(type).some((x) => x.arm === undefined);
      for (const { path, optional } of sites) {
        const out = validatorFor(type)(withoutAt(f, path));
        // A union without the one arm it carries is no answer, unless fields beside its arms
        // make it one with no arm.
        const lastArm =
          !beside &&
          path.length === 1 &&
          arms.has(path[0] as string) &&
          Object.hasOwn(f as object, path[0] as string);
        if (optional && !lastArm) {
          expect(out, path.join(".")).toEqual(withoutAt(f, path));
        } else {
          expect(out, path.join(".")).toBeUndefined();
        }
      }
    },
  );

  const variants = [...fixtures.keys()].filter((n) => !META.has(typeOf(n)) && n.includes("."));

  it("has the absent-optional variants and one variant per further union arm", () => {
    expect(variants.sort()).toEqual([
      "AdminCodeOutcome.signIn",
      "AdminCodeOutcome.sso",
      "CeremonyResponse.creation",
      "EnrolmentOutcome.waiting",
      "FactorRemovalRequest.passkey",
      "PasskeyEndpointsResponse.noCapabilities",
      "PasskeyRegisteredResponse.none",
      "PasswordChangeRequest.noCurrent",
      "PendingLinkResponse.noCreate",
      "RecoveryCodeIssuedResponse.none",
      "RegistrationOutcome.pending",
      "RegistrationOutcome.waiting",
      "SecondFactorProof.passkey",
      "SetupPasswordRequest.noToken",
      "SignInOutcome.pending",
      "SignedInResponse.noCode",
      "TOTPFinishRequest.noCurrent",
    ]);
  });

  it("these are the unions", () => {
    expect([...unions].sort()).toEqual([
      "AdminCodeOutcome",
      "EnrolmentOutcome",
      "FactorRemovalRequest",
      "RegistrationOutcome",
      "SecondFactorProof",
      "SignInOutcome",
    ]);
  });

  it.each(unions)(
    "%s: every arm has a fixture, two arms are refused, and no arm is refused unless fields beside the arms are sent",
    (type) => {
      const rows = fieldsOf(type);
      const named = [...fixtures.keys()].filter((n) => typeOf(n) === type);
      const bodies = named.map((n) => fixture(n) as Record<string, unknown>);
      expect([...new Set(bodies.map((b) => Object.keys(b)).flat())].sort()).toEqual(
        rows.map((x) => x.name).sort(),
      );
      expect(validatorFor(type)(Object.assign({}, ...bodies))).toBeUndefined();
      const beside = Object.fromEntries(
        rows.filter((x) => x.arm === undefined).map((x) => [x.name, bodies[0]?.[x.name]]),
      );
      if (Object.keys(beside).length === 0) {
        expect(validatorFor(type)({})).toBeUndefined();
      } else {
        expect(validatorFor(type)(beside)).toEqual(beside);
      }
    },
  );

  it.each(variants)(
    "%s validates, omits only optional fields, and needs its required ones",
    (name) => {
      const type = typeOf(name);
      const f = fixture(name);
      expect(validatorFor(type)(f)).toEqual(f);
      const present = new Set(Object.keys(f as object));
      for (const { name: field, optional } of fieldsOf(type)) {
        if (!present.has(field)) {
          expect(optional, field).toBe(true);
        } else if (!optional) {
          expect(validatorFor(type)(without(f, field)), field).toBeUndefined();
        }
      }
    },
  );

  it.each(["SetupPasswordRequest.noToken", "PasswordChangeRequest.noCurrent"])(
    "%s without password is refused",
    (name) => {
      expect(validatorFor(typeOf(name))(without(fixture(name), "password"))).toBeUndefined();
    },
  );

  // The security standard's rule 6.4: an admin never chooses a user's password, so the body
  // takes none, as accesshttp's strict decoder refuses one.
  it("refuses a NewUserRequest that carries a password", () => {
    const f = { ...(fixture("NewUserRequest") as object), password: "chosen-by-the-admin" };
    expect(validatorFor("NewUserRequest")(f)).toBeUndefined();
  });

  // ASVS 5.0 V6.3.8: the invite names its account, so acceptance takes no username and the
  // invite cannot go without one.
  it("refuses an InviteAcceptRequest that carries a username and an InviteRequest without one", () => {
    const accept = { ...(fixture("InviteAcceptRequest") as object), username: "chosen-at-accept" };
    expect(validatorFor("InviteAcceptRequest")(accept)).toBeUndefined();
    expect(
      validatorFor("InviteRequest")(without(fixture("InviteRequest"), "username")),
    ).toBeUndefined();
  });
});

interface EnumSite {
  readonly path: readonly (string | number)[];
  // The types.json row's path: path without list indexes.
  readonly row: string;
  readonly values: readonly string[];
  readonly open: boolean;
}

// Every field of v that types.json gives a value set, at any depth, by its path in v.
function enumSites(
  rows: readonly WireField[],
  v: unknown,
  at: readonly (string | number)[] = [],
): EnumSite[] {
  if (!isObject(v)) {
    return [];
  }
  return rows.flatMap((row) => {
    if (!Object.hasOwn(v, row.name)) {
      return [];
    }
    const x = v[row.name];
    const path = [...at, row.name];
    const values = row.values;
    const site = (p: readonly (string | number)[]): EnumSite[] =>
      values === undefined ? [] : [{ path: p, row: rowOf(p), values, open: row.open }];
    // A list of values (https_required) has a site per element.
    const here =
      Array.isArray(x) && values !== undefined
        ? x.flatMap((_: unknown, i) => site([...path, i]))
        : site(path);
    const fields = row.fields;
    if (fields === undefined) {
      return here;
    }
    const below = Array.isArray(x)
      ? x.flatMap((e: unknown, i) => enumSites(fields, e, [...path, i]))
      : enumSites(fields, x, path);
    return [...here, ...below];
  });
}

function rowOf(path: readonly (string | number)[]): string {
  return path.filter((p) => typeof p === "string").join(".");
}

// Every types.json row with a value set, at any depth.
function enumRows(rows: readonly WireField[], at = ""): string[] {
  return rows.flatMap((row) => {
    const here = at === "" ? row.name : `${at}.${row.name}`;
    return [...(row.values === undefined ? [] : [here]), ...enumRows(row.fields ?? [], here)];
  });
}

function withValue(v: unknown, path: readonly (string | number)[], value: unknown): unknown {
  const copy: unknown = structuredClone(v);
  let target = copy as Record<string | number, unknown>;
  for (const step of path.slice(0, -1)) {
    target = target[step] as Record<string | number, unknown>;
  }
  target[path[path.length - 1] as string | number] = value;
  return copy;
}

describe("value sets", () => {
  // A union's arms each live in their own fixture, so a union's sites are its fixtures' together.
  const fixturesOf = (t: string): string[] =>
    unions.includes(t) ? [...fixtures.keys()].filter((n) => typeOf(n) === t) : [t];
  const sites = new Map(
    described.map((t) => [
      t,
      fixturesOf(t).flatMap((n) =>
        enumSites(fieldsOf(t), fixture(n)).map((site) => ({ ...site, from: n })),
      ),
    ]),
  );
  const known: readonly (readonly string[])[] = [
    ROLES,
    METHODS,
    TOKEN_PURPOSES,
    ATTACHMENTS,
    LOG_CLASSES,
    HTTPS_FEATURES,
    SSO_MODES,
    REGISTRATION_MODES,
    NEXT_STEPS,
    PENDING_METHODS,
    LOST_ANSWERS,
    CODES,
  ];

  it.each(described)("%s: a fixture reaches every value set types.json lists", (type) => {
    const reached = new Set((sites.get(type) ?? []).map((x) => x.row));
    expect(enumRows(fieldsOf(type)).filter((row) => !reached.has(row))).toEqual([]);
  });

  it("each value set is one of wire.ts's constant lists, and each list is a value set", () => {
    const sets = [...sites.values()].flat().map((x) => x.values);
    expect(sets.length).toBeGreaterThan(0);
    for (const values of sets) {
      expect(known, values.join(",")).toContainEqual(values);
    }
    for (const list of known) {
      expect(sets, list.join(",")).toContainEqual(list);
    }
  });

  const typed = described.filter((t) => (sites.get(t) ?? []).length > 0);

  it.each(typed)(
    "%s: each enum field takes Go's values, and an unknown one exactly when open",
    (type) => {
      for (const { path, values, open, from } of sites.get(type) ?? []) {
        const f = fixture(from);
        const at = path.join(".");
        for (const value of values) {
          const v = withValue(f, path, value);
          expect(validatorFor(type)(v), `${at} = ${value}`).toEqual(v);
        }
        const v = withValue(f, path, "app_defined");
        expect(validatorFor(type)(v), `${at} = app_defined, open ${open}`).toEqual(
          open ? v : undefined,
        );
        for (const value of ["", 0, null, ["admin"]]) {
          expect(
            validatorFor(type)(withValue(f, path, value)),
            `${at} = ${JSON.stringify(value)}`,
          ).toBeUndefined();
        }
      }
    },
  );
});

describe("field narrowing", () => {
  const user = fixture("UserView") as Record<string, unknown>;

  it.each([0, -1, 1.5, 2 ** 53, "7", null])("refuses the user ID %s", (id) => {
    expect(parseUserView({ ...user, id })).toBeUndefined();
  });

  it("narrows every array element", () => {
    expect(parseUserView({ ...user, key_lineage: [3, "5"] })).toBeUndefined();
    expect(parseUserView({ ...user, key_lineage: {} })).toBeUndefined();
    const key = fixture("KeyView") as Record<string, unknown>;
    expect(parseKeyView({ ...key, scopes: ["read", 1] })).toBeUndefined();
  });

  // owner on the wire is only the owner flag (UserView, MeResponse).
  it("names a key's user username and refuses owner", () => {
    const key = fixture("KeyView") as Record<string, unknown>;
    expect(parseKeyView(key)?.username).toBe("alice");
    const { username, ...own } = key;
    expect(parseKeyView(own)?.username).toBeUndefined();
    expect(parseKeyView({ ...own, owner: username })).toBeUndefined();
  });

  it("reads a key's previous_until and refuses one that is not a time", () => {
    const key = fixture("KeyView") as Record<string, unknown>;
    expect(parseKeyView(key)?.previous_until).toBe(key["previous_until"]);
    expect(parseKeyView({ ...key, previous_until: "soon" })).toBeUndefined();
  });

  it("reads only own fields", () => {
    const inherited = Object.assign(Object.create({ name: "x" }) as object, {});
    expect(validatorFor("NameRequest")(inherited)).toBeUndefined();
  });

  it.each([null, [], "x", 1, true, undefined])("refuses %s as an object", (v) => {
    for (const type of index) {
      expect(validatorFor(type)(v), type).toBeUndefined();
    }
  });
});

// RFC 3339 §5.6 date-time as Go's time.Time JSON writes it (time.RFC3339Nano): an
// upper-case T, 0 to 9 fraction digits, Z or a ±hh:mm offset.
describe("RFC 3339 §5.6 instants", () => {
  const user = fixture("UserView") as Record<string, unknown>;
  const read = (created_at: unknown) => parseUserView({ ...user, created_at });

  it.each([
    "2026-01-02T03:04:05Z",
    "2026-01-02T03:04:05.12Z",
    "2026-01-02T03:04:05.123456789Z",
    "2026-01-02T03:04:05+02:00",
    "2026-01-02T03:04:05.123456-05:30",
    "2024-02-29T23:59:59Z",
  ])("decodes %s", (created_at) => {
    expect(read(created_at)).toEqual({ ...user, created_at });
  });

  // RFC 3339 §5.6 date-mday and §5.7: the day's range depends on the month and year.
  it("refuses 2026-02-30T00:00:00Z, a day its month does not have", () => {
    expect(read("2026-02-30T00:00:00Z")).toBeUndefined();
  });

  // RFC 3339 §5.6 permits a lower-case t and any number of fraction digits;
  // Go's time.Time JSON writes neither.
  it.each(["2026-01-02t03:04:05Z", "2026-01-02T03:04:05.1234567890Z"])(
    "refuses %s, which Go never writes",
    (created_at) => {
      expect(read(created_at)).toBeUndefined();
    },
  );

  it.each([0, null])("refuses %s, which is not a string", (created_at) => {
    expect(read(created_at)).toBeUndefined();
  });

  // ECMA-262 21.4.1.32 specifies Date.parse only for exactly three fraction digits, and
  // lets an engine answer NaN for any other count.
  it("decodes any fraction where Date.parse reads only three digits", () => {
    const parse = Date.parse.bind(Date);
    vi.spyOn(Date, "parse").mockImplementation((s) => {
      const fraction = /\.(\d+)/.exec(s)?.[1];
      return fraction !== undefined && fraction.length !== 3 ? Number.NaN : parse(s);
    });
    for (const created_at of ["2026-01-02T03:04:05.12Z", "2026-01-02T03:04:05.123456789+02:00"]) {
      expect(read(created_at), created_at).toEqual({ ...user, created_at });
    }
  });
});

// OpenID Connect Core 1.0 §2: a provider may state no auth_time, and such a session has no
// sign-in time to show.
describe("a session's auth_time", () => {
  const session = fixture("SessionView");
  const me = fixture("MeResponse");
  const current = isObject(me) ? me["session"] : undefined;

  it("reads a session view and a me view without one", () => {
    expect(parseSessionView(without(session, "auth_time"))).toEqual(without(session, "auth_time"));
    const bare = { ...without(me, "session"), session: without(current, "auth_time") };
    expect(parseMeResponse(bare)).toEqual(bare);
  });

  it.each(["", "2026-02-30T00:00:00Z", "yesterday", 0, null])("refuses the auth_time %j", (at) => {
    expect(parseSessionView({ ...without(session, "auth_time"), auth_time: at })).toBeUndefined();
    const bad = {
      ...without(me, "session"),
      session: { ...without(current, "auth_time"), auth_time: at },
    };
    expect(parseMeResponse(bad)).toBeUndefined();
  });
});

describe("StateResponse", () => {
  const state = fixture("StateResponse");

  it("reads a secure answer with no https_origin", () => {
    const secure = without(state, "https_origin");
    expect(parseStateResponse({ ...secure, https_required: [] })).toEqual({
      ...secure,
      https_required: [],
    });
  });

  // The password bounds are data, so a form words its own limit.
  it("reads password_length's bounds", () => {
    expect(parseStateResponse(state)?.password_length).toEqual({ min: 15, max: 128 });
  });

  it.each([
    undefined,
    null,
    { min: 15 },
    { min: -1, max: 128 },
    { min: 15, max: 1.5 },
    { min: 15, max: 128, unit: "runes" },
  ])("refuses the password_length %j", (bounds) => {
    expect(
      parseStateResponse({ ...without(state, "password_length"), password_length: bounds }),
    ).toBeUndefined();
  });

  it.each([null, "passkeys", [null]])("refuses the https_required %j", (list) => {
    expect(
      parseStateResponse({ ...without(state, "https_required"), https_required: list }),
    ).toBeUndefined();
  });

  it("reads oidc_provider, and an answer without it", () => {
    expect(parseStateResponse(state)?.oidc_provider).toBe("Authelia");
    const unnamed = without(state, "oidc_provider");
    expect(parseStateResponse(unnamed)).toEqual(unnamed);
  });

  // RFC 8266 §2.3: an enforced name is never empty, so the server omits the member instead.
  it.each(["", true, 1, null, ["Authelia"]])("refuses the oidc_provider %j", (name) => {
    expect(parseStateResponse({ ...(state as object), oidc_provider: name })).toBeUndefined();
  });

  it("refuses the boolean oidc member", () => {
    expect(parseStateResponse({ ...(state as object), oidc: true })).toBeUndefined();
  });

  it("HTTPS_FEATURES is the value set types.json lists, in order", () => {
    const row = fieldsOf("StateResponse").find((f) => f.name === "https_required");
    expect(row?.values).toEqual([...HTTPS_FEATURES]);
  });

  it("SSO_MODES is the sso value set types.json lists, in order", () => {
    const row = fieldsOf("StateResponse").find((f) => f.name === "sso");
    expect(row?.values).toEqual([...SSO_MODES]);
    expect(parseStateResponse({ ...(state as object), sso: "everyone" })).toBeUndefined();
  });
});

describe("SecurityLogView", () => {
  const page = fixture("SecurityLogView") as Record<string, unknown>;

  it("LOG_CLASSES is each class value set types.json lists, in order", () => {
    const sets = enumSites(fieldsOf("SecurityLogView"), page)
      .filter((x) => x.path[x.path.length - 1] === "class")
      .map((x) => x.values);
    expect(sets.length).toBeGreaterThanOrEqual(2);
    for (const values of sets) {
      expect(values).toEqual([...LOG_CLASSES]);
    }
  });

  it("takes an empty page", () => {
    const empty = { ...page, entries: [] };
    expect(parseSecurityLogView(empty)).toEqual(empty);
  });

  it.each(["entries", "classes"])("refuses %s as null", (key) => {
    expect(parseSecurityLogView({ ...page, [key]: null })).toBeUndefined();
  });

  it.each([0, -1, 1.5, 2 ** 53, "42"])("refuses the entry seq %s", (seq) => {
    const entry = (page["entries"] as Record<string, unknown>[])[0];
    expect(parseSecurityLogView({ ...page, entries: [{ ...entry, seq }] })).toBeUndefined();
  });

  it.each([-1, 1.5, 2 ** 53])("refuses the class count or evicted %s", (n) => {
    const classes = page["classes"] as Record<string, unknown>[];
    for (const key of ["count", "evicted"]) {
      const v = { ...page, classes: [{ ...classes[0], [key]: n }, ...classes.slice(1)] };
      expect(parseSecurityLogView(v), key).toBeUndefined();
    }
  });
});

// WebAuthn L3 §5.1.8 and §5.1.9: public_key is the bare options dictionary its route answers.
describe("CeremonyResponse.public_key", () => {
  const creation = {
    challenge: "Y2hhbGxlbmdl",
    rp: { name: "App", id: "app.example.com" },
    user: { id: "aGFuZGxl", name: "alice", displayName: "Alice" },
    pubKeyCredParams: [{ alg: -7, type: "public-key" }],
    authenticatorSelection: { residentKey: "required", userVerification: "preferred" },
    excludeCredentials: [{ id: "Y3JlZA", type: "public-key", transports: ["internal"] }],
    extensions: { credProps: true },
    timeout: 60000,
  };
  const request = {
    challenge: "Y2g",
    rpId: "app.example.com",
    userVerification: "required",
    allowCredentials: [{ id: "Y3JlZA", type: "public-key" }],
    timeout: 60000,
  };

  it("narrows creation options and request options", () => {
    expect(parseCreationCeremonyResponse({ ceremony: "c", public_key: creation })).toEqual({
      ceremony: "c",
      public_key: creation,
    });
    expect(parseRequestCeremonyResponse({ ceremony: "c", public_key: request })).toEqual({
      ceremony: "c",
      public_key: request,
    });
  });

  it("reads either dictionary as the wire type", () => {
    for (const public_key of [creation, request]) {
      expect(parseCeremonyResponse({ ceremony: "c", public_key })).toEqual({
        ceremony: "c",
        public_key,
      });
    }
  });

  it("fills an omitted pubKeyCredParams with an empty list", () => {
    const { pubKeyCredParams: _p, ...rest } = creation;
    const out = parseCreationCeremonyResponse({ ceremony: "c", public_key: rest });
    expect(out?.public_key).toEqual({ ...rest, pubKeyCredParams: [] });
  });

  it("drops an option member it does not know", () => {
    const c = parseCreationCeremonyResponse({
      ceremony: "c",
      public_key: { ...creation, futureOption: 1 },
    });
    expect(c?.public_key).toEqual(creation);
    const r = parseRequestCeremonyResponse({
      ceremony: "c",
      public_key: { ...request, futureOption: 1 },
    });
    expect(r?.public_key).toEqual(request);
  });

  it.each([
    ["a non-base64url challenge", { challenge: "a+b/" }],
    ["an impossible base64url length", { challenge: "abcde" }],
    ["a user without an id", { user: { name: "a", displayName: "A" } }],
    [
      "an algorithm that is not an integer",
      { pubKeyCredParams: [{ alg: "-7", type: "public-key" }] },
    ],
    ["a credential type other than public-key", { pubKeyCredParams: [{ alg: -7, type: "x" }] }],
    [
      "a resident-key value outside the spec",
      { authenticatorSelection: { residentKey: "always" } },
    ],
    ["a largeBlob extension", { extensions: { largeBlob: { support: "required" } } }],
    ["a prf extension", { extensions: { prf: {} } }],
    ["a negative timeout", { timeout: -1 }],
  ])("refuses creation options with %s", (_name, change) => {
    const public_key = { ...creation, ...change };
    expect(parseCreationCeremonyResponse({ ceremony: "c", public_key })).toBeUndefined();
  });

  // Credential Management Level 1 §2.3.1: {publicKey, mediation} is the page's get() argument,
  // never a begin's answer.
  it("refuses options wrapped in a publicKey member", () => {
    expect(
      parseCreationCeremonyResponse({ ceremony: "c", public_key: { publicKey: creation } }),
    ).toBeUndefined();
    expect(
      parseRequestCeremonyResponse({
        ceremony: "c",
        public_key: { publicKey: request, mediation: "conditional" },
      }),
    ).toBeUndefined();
  });

  it("refuses the other dictionary", () => {
    expect(parseCreationCeremonyResponse({ ceremony: "c", public_key: request })).toBeUndefined();
    expect(parseRequestCeremonyResponse({ ceremony: "c", public_key: creation })).toBeUndefined();
  });

  it("refuses a public_key that is not a dictionary", () => {
    for (const public_key of [{}, [], "x", null]) {
      expect(parseCeremonyResponse({ ceremony: "c", public_key })).toBeUndefined();
    }
  });
});

// The engine's own options dictionaries, as webauthn's TestWireGolden writes them: each decodes
// as its begin routes' answer and is refused as the other's (WebAuthn L3 §5.1.8, §5.1.9).
const engineOptions: ReadonlyMap<string, unknown> = new Map(
  Object.entries(
    import.meta.glob<unknown>("../testdata/webauthn/*.json", { eager: true, import: "default" }),
  ).map(([path, value]) => [path.slice(path.lastIndexOf("/") + 1, -".json".length), value]),
);

describe("the engine's options dictionaries", () => {
  it("are the two the engine writes", () => {
    expect([...engineOptions.keys()].sort()).toEqual([
      "PublicKeyCredentialCreationOptionsJSON",
      "PublicKeyCredentialRequestOptionsJSON",
    ]);
  });

  it("decode as a registration begin's answer only", () => {
    const public_key = engineOptions.get("PublicKeyCredentialCreationOptionsJSON");
    expect(public_key).toBeDefined();
    expect(parseCreationCeremonyResponse({ ceremony: "c", public_key })).toEqual({
      ceremony: "c",
      public_key,
    });
    expect(parseRequestCeremonyResponse({ ceremony: "c", public_key })).toBeUndefined();
  });

  it("decode as a sign-in, step-up or second-factor begin's answer only", () => {
    const public_key = engineOptions.get("PublicKeyCredentialRequestOptionsJSON");
    expect(public_key).toBeDefined();
    expect(parseRequestCeremonyResponse({ ceremony: "c", public_key })).toEqual({
      ceremony: "c",
      public_key,
    });
    expect(parseCreationCeremonyResponse({ ceremony: "c", public_key })).toBeUndefined();
  });
});

// The Signal API payloads as webauthn's TestWireGolden writes them, every member required: the
// arguments of PublicKeyCredential.signalAllAcceptedCredentials() (WebAuthn L3 §5.1.10.3,
// AllAcceptedCredentialsOptions) and signalCurrentUserDetails() (WebAuthn L3 §5.1.10.4,
// CurrentUserDetailsOptions).
const SIGNAL_MEMBERS: Readonly<Record<string, readonly string[]>> = {
  allAcceptedCredentials: ["rpId", "userId", "allAcceptedCredentialIds"],
  currentUserDetails: ["rpId", "userId", "name", "displayName"],
};

describe("the engine's Signal API payloads", () => {
  const signals = fixture("Signals") as Record<string, Record<string, unknown>>;

  it("hold the two dictionaries with WebAuthn's members", () => {
    expect(Object.keys(signals).sort()).toEqual(Object.keys(SIGNAL_MEMBERS).sort());
    for (const [dict, members] of Object.entries(SIGNAL_MEMBERS)) {
      expect(Object.keys(signals[dict] ?? {}).sort(), dict).toEqual([...members].sort());
    }
  });

  it("decode to an equal value", () => {
    expect(validatorFor("Signals")(signals)).toEqual(signals);
  });

  it.each(Object.entries(SIGNAL_MEMBERS))(
    "refuses %s without a required member",
    (dict, members) => {
      expect(validatorFor("Signals")(without(signals, dict))).toBeUndefined();
      for (const member of members) {
        expect(validatorFor("Signals")(withoutAt(signals, [dict, member])), member).toBeUndefined();
      }
    },
  );
});

describe("AuthCode", () => {
  it("is codes.json, in access.Codes() order", () => {
    expect([...CODES]).toEqual(codes);
  });

  it.each([...codes])("lifts %s from a server error", (code) => {
    expect(authCode(err(400, code))).toBe(code);
  });

  it.each(["constructor", "toString", "__proto__", "hasOwnProperty", "auth_newer_code", ""])(
    "gives undefined for %s",
    (code) => {
      expect(authCode(err(400, code))).toBeUndefined();
    },
  );

  it("gives undefined for the fetch instance's own failures", () => {
    expect(authCode(err(0, "auth_required"))).toBeUndefined();
    expect(authCode(err(200, "auth_required"))).toBeUndefined();
    expect(authCode(err(600, "auth_required"))).toBeUndefined();
    expect(authCode(err(401))).toBeUndefined();
  });
});

// An error body's fields, as access.FieldViews writes them: errcode's Field with a message,
// at most 100 items, range.of one of errcode's four RangeUnits.
describe("refusedFields", () => {
  it.each(["ErrorEnvelope", "ErrorEnvelope.invalid", "ErrorEnvelope.range", "ErrorEnvelope.query"])(
    "reads the golden %s",
    (name) => {
      const body = fixture(name) as { fields: unknown };
      expect(refusedFields(body)).toEqual(body.fields);
    },
  );

  it("reads a range with one bound", () => {
    expect(refusedFields(fixture("ErrorEnvelope.range"))[0]?.range).toEqual({
      max: 128,
      of: "characters",
    });
  });

  const item = { path: "ticket", code: "required", message: "This value is required." };
  it.each([
    ["no body", undefined],
    ["no fields member", { code: "bad_body" }],
    ["fields that are not a list", { fields: item }],
    ["an item missing path", { fields: [{ code: "required", message: "m" }] }],
    ["an empty path", { fields: [{ ...item, path: "" }] }],
    ["a code that is not a string", { fields: [{ ...item, code: 1 }] }],
    ["an unknown member", { fields: [{ ...item, extra: true }] }],
    [
      "a range outside the four units",
      { fields: [{ ...item, code: "range", range: { max: 1, of: "seconds" } }] },
    ],
    [
      "a bound that is no safe integer",
      { fields: [{ ...item, code: "range", range: { max: 2 ** 53, of: "value" } }] },
    ],
    ["a path that starts with a digit", { fields: [{ ...item, path: "1ticket" }] }],
    ["a path with an empty segment", { fields: [{ ...item, path: "a..b" }] }],
    ["a path with an empty element", { fields: [{ ...item, path: "scopes[]" }] }],
    ["an element holding a slash", { fields: [{ ...item, path: "custom[a/b]" }] }],
    ["an element holding a control character", { fields: [{ ...item, path: "custom[a\u0007]" }] }],
    ["an element of 129 bytes", { fields: [{ ...item, path: `custom[${"é".repeat(64)}a]` }] }],
    ["an element with a lone surrogate", { fields: [{ ...item, path: "custom[\ud800]" }] }],
    ["a code outside a-z, 0-9 and _", { fields: [{ ...item, code: "Required" }] }],
    [
      "a range on another code",
      { fields: [{ ...item, code: "too_long", range: { max: 1, of: "characters" } }] },
    ],
    [
      "a range whose min is above its max",
      { fields: [{ ...item, code: "range", range: { min: 2, max: 1, of: "value" } }] },
    ],
    ["one bad item among good ones", { fields: [item, { path: "x" }] }],
    ["101 items", { fields: Array.from({ length: MAX_FIELDS + 1 }, () => item) }],
  ])("answers none for %s", (_name, body) => {
    expect(refusedFields(body)).toEqual([]);
  });

  it("reads every path shape errcode allows", () => {
    const paths = ["expirationTime", "items[2].key", "custom[host.reenrol_required]", "a_1[x][y]"];
    const body = { fields: paths.map((path) => ({ ...item, path })) };
    expect(refusedFields(body).map((f) => f.path)).toEqual(paths);
    const long = `custom[${"é".repeat(64)}]`; // 128 bytes
    expect(refusedFields({ fields: [{ ...item, path: long }] })).toHaveLength(1);
  });

  it("reads 100 items", () => {
    expect(refusedFields({ fields: Array.from({ length: MAX_FIELDS }, () => item) })).toHaveLength(
      MAX_FIELDS,
    );
  });
});

describe("AuthReason", () => {
  it("is reasons.json, in accesshttp.Reasons() order", () => {
    expect([...REASONS]).toEqual(reasons);
  });

  it.each([...reasons])("lifts %s from a server error", (reason) => {
    expect(authReason(err(400, "invalid_body", reason))).toBe(reason);
  });

  it("reads an open reason as present but not known", () => {
    const e = err(400, "auth_oidc_failed", "provider_error:access_denied");
    expect(errorReason(e)).toBe("provider_error:access_denied");
    expect(authReason(e)).toBeUndefined();
  });

  it.each([
    ["status 0", err(0, undefined, "session_gone")],
    ["a 2xx decode failure", err(200, "decode", "session_gone")],
    ["no reason", err(401, "auth_session_expired")],
    ["an empty reason", err(403, "auth_recent_auth_required", "")],
  ])("gives undefined for %s", (_name, e) => {
    expect(errorReason(e)).toBeUndefined();
    expect(authReason(e)).toBeUndefined();
  });

  it("gives undefined for an inherited name", () => {
    expect(authReason(err(400, "invalid_body", "constructor"))).toBeUndefined();
    expect(errorReason(err(400, "invalid_body", "constructor"))).toBe("constructor");
  });
});

// A completion that creates an account waiting for approval answers
// { waiting_approval: true, recovery_code? }; a password registration binds no second factor,
// so its waiting answer carries no code.
describe("WaitingApproval", () => {
  it("decodes the waiting arm with and without its recovery code", () => {
    expect(parseEnrolmentOutcome({ waiting_approval: true })).toEqual({ waiting_approval: true });
    expect(parseEnrolmentOutcome({ waiting_approval: true, recovery_code: "C" })).toEqual({
      waiting_approval: true,
      recovery_code: "C",
    });
    expect(parseRegistrationOutcome({ waiting_approval: true })).toEqual({
      waiting_approval: true,
    });
  });

  it("refuses waiting_approval other than true, and a code on a password registration", () => {
    for (const v of [false, "true", 1, null]) {
      expect(parseEnrolmentOutcome({ waiting_approval: v }), String(v)).toBeUndefined();
      expect(parseRegistrationOutcome({ waiting_approval: v }), String(v)).toBeUndefined();
    }
    expect(
      parseRegistrationOutcome({ waiting_approval: true, recovery_code: "C" }),
    ).toBeUndefined();
  });

  // The set-credential step and its enrolment end signed in, so no answer carries credential_set.
  it("refuses credential_set on every outcome", () => {
    for (const parse of [parseSignInOutcome, parseEnrolmentOutcome, parseRegistrationOutcome]) {
      expect(parse({ credential_set: {} })).toBeUndefined();
    }
  });
});

// A redeemed admin code answers one keyed arm: { sign_in: username }, { pending } or
// { sso: true }; a half arm, an empty username or two arms are no answer.
describe("AdminCodeOutcome", () => {
  const pending = { ticket: "t", next: "set_credential", methods: ["password"] };

  it("decodes each arm", () => {
    expect(parseAdminCodeOutcome({ sign_in: "alice" })).toEqual({ sign_in: "alice" });
    expect(parseAdminCodeOutcome({ sso: true })).toEqual({ sso: true });
    expect(parseAdminCodeOutcome({ pending })).toEqual({ pending });
  });

  it("refuses an empty sign_in, sso other than true, two arms and the next key", () => {
    for (const v of [
      { sign_in: "" },
      { sso: false },
      { sso: "true" },
      { sign_in: "alice", sso: true },
      { sign_in: "alice", pending },
      { sso: true, pending },
      { next: "sign_in", username: "alice" },
      { next: "sso" },
      {},
    ]) {
      expect(parseAdminCodeOutcome(v), JSON.stringify(v)).toBeUndefined();
    }
  });
});

// routes.json states each route for a generator: its access level, its resend class, its path
// parameters and every code and reason it answers (RFC 9110 §9.2.2: GET is safe, so only a write
// states what a resend does).
describe("routes.json", () => {
  it.each(routes.map((r) => [r.name, r] as const))("%s: is described whole", (_, r) => {
    expect(r.resend === "", "resend class").toBe(r.method === "GET");
    const wildcards = [...r.path.matchAll(/\{(\w+)\}/g)]
      .map((m) => m[1])
      .filter((n) => n !== "prefix" && n !== "oidcPrefix");
    expect(r.params.map((p) => p.name)).toEqual(wildcards);
    expect(r.person_only).toBe(r.class === "session" || r.class === "recent_auth");
    expect(r.scope === "").toBe(r.class !== "key_scope" && r.class !== "key_permission");
    const known: readonly string[] = CODES;
    for (const a of r.codes) {
      expect(known, a.code).toContain(a.code);
      expect(a.reasons.length > 0 || a.open, a.code).toBe(true);
      for (const reason of a.reasons) {
        if (reason !== "") {
          expect(reasons, `${a.code} ${reason}`).toContain(reason);
        }
      }
    }
    const order = r.codes.map((a) => CODES.indexOf(a.code as (typeof CODES)[number]));
    expect(order).toEqual([...order].sort((x, y) => x - y));
    expect(r.markers.length > 0).toBe(r.kind === "redirect" && !r.well_known);
    // RFC 8615 §3: a well-known URI's path is fixed at the origin's root.
    expect(r.path.startsWith("/.well-known/")).toBe(r.well_known);
    // RFC 9110 §15.3.2 and §15.4.3: a create and a redirect name their target in Location.
    expect([200, 201, 204, 302]).toContain(r.status);
    expect(r.status === 302).toBe(r.kind === "redirect");
    expect(r.status === 204).toBe(r.response === null && r.kind === "json");
    expect(r.response_headers).toEqual(r.status === 201 || r.status === 302 ? ["Location"] : []);
  });

  it("the callback's auth_error marker takes each code it answers", () => {
    const cb = routes.find((r) => r.name === "authOIDCCallback");
    expect(cb?.markers.find((m) => m.key === "auth_error")?.values).toEqual(
      cb?.codes.map((a) => a.code),
    );
    expect(cb?.markers.find((m) => m.key === "oidc")?.values).toEqual([
      "confirmed",
      "linked",
      "not_linked",
      "stepped_up",
    ]);
  });

  it("serves only the state read over plain HTTP", () => {
    expect(routes.filter((r) => r.plain_http).map((r) => r.name)).toEqual(["authState"]);
  });

  // The standard's rule 5.1: a route refuses a plain request before it reads a credential unless
  // it is served over plain HTTP.
  it("marks plain exactly the routes that never answer auth_https_required", () => {
    for (const r of routes) {
      const refusesPlain = r.codes.some((c) => c.code === "auth_https_required");
      expect([r.name, refusesPlain]).toEqual([r.name, !r.plain_http]);
    }
  });

  // WebAuthn L3 §5.1.8 and §5.1.9: a finish's body is the browser's credential JSON as it came,
  // so the ceremony its begin answered travels in X-Auth-Ceremony.
  it("requires X-Auth-Ceremony exactly on the routes whose request is a credential JSON", () => {
    const credentialJSON = ["RegistrationResponseJSON", "AuthenticationResponseJSON"];
    const finishes = routes.filter((r) => credentialJSON.includes(r.request ?? ""));
    expect(finishes).toHaveLength(7);
    for (const r of routes) {
      expect(r.request_headers, r.name).toEqual(finishes.includes(r) ? ["X-Auth-Ceremony"] : []);
    }
  });
});

describe("EVENT_KINDS and AUDIT_KINDS", () => {
  it("EVENT_KINDS is eventkinds.json, in account.EventKinds() order with each kind's audience", () => {
    expect(EVENT_KINDS.map((e) => ({ kind: e.kind, audience: e.audience }))).toEqual(eventKinds);
  });

  it("AUDIT_KINDS is auditkinds.json, in accesshttp.AuditKinds() order", () => {
    expect([...AUDIT_KINDS]).toEqual(auditKinds);
  });

  it("every security-log fixture's kind is an EVENT_KINDS kind", () => {
    const known = new Set<string>(EVENT_KINDS.map((e) => e.kind));
    const view = fixture("SecurityLogView") as { entries: { kind: string }[] };
    for (const entry of view.entries) {
      expect(known.has(entry.kind), entry.kind).toBe(true);
    }
  });
});
