/** The HTTP methods the client sends: its own calls use GET, POST and DELETE, `request` any. */
export type AuthMethod = "GET" | "POST" | "PUT" | "PATCH" | "DELETE";

/** One request's options, as the client passes them to the transport. */
export interface AuthRequestOptions<T> {
  /** JSON-encoded and sent; absent on a request with no body. */
  readonly body?: unknown;
  readonly headers?: Readonly<Record<string, string>> | Headers;
  readonly signal?: AbortSignal;
  /** `"error"` refuses a redirect without contacting its target, answering code `"redirect"`. */
  readonly redirect?: "follow" | "error";
  /** Reads a 2xx JSON body, throwing on a body that is not the route's type. */
  readonly decoder?: (value: unknown) => T;
  /** A 2xx body is not read: the result's `data` is undefined. */
  readonly ignoreBody?: boolean;
  /**
   * On a write: the account the page was made for, `""` for nobody. The transport sends it as the
   * header `Account-Expect`, as `createFetch` does, in double quotes and with a quote or a
   * backslash in it escaped, which is what `JSON.stringify` writes. Without the header a page
   * writes for whoever signed in from another tab.
   */
  readonly expect?: string;
}

/** A 2xx answer. */
export interface AuthOk<T> {
  readonly ok: true;
  readonly status: number;
  readonly data: T;
  readonly headers: Headers;
}

/**
 * A failed request. `status` is the HTTP status, or 0 when no answer was received. On an answer
 * with a body, `code` and `reason` are what the client's refusal hook read from it.
 */
export interface AuthErr {
  readonly ok: false;
  readonly status: number;
  /**
   * On a network, timeout or cancelled failure: whether the request may have reached the server.
   * false on the client's own refusals, which send nothing.
   */
  readonly sent?: boolean;
  readonly error: string;
  readonly code?: string;
  readonly reason?: string;
  readonly serverMessage?: string;
  readonly requestId?: string;
  /** The answer came after following a redirect. */
  readonly redirected?: true;
  /** The answer's parsed JSON body: server-controlled, validate before reading it. */
  readonly body?: unknown;
  /** Present when an HTTP answer arrived. */
  readonly headers?: Headers;
}

/** What every client call resolves to; it never rejects for a failed request. */
export type AuthResult<T> = AuthOk<T> | AuthErr;

/**
 * What the client sends through. `@cplieger/reactive`'s `createFetch` instance satisfies it, and
 * so does any object whose `requestRaw` resolves a failure as an `AuthErr` instead of rejecting.
 * The client passes an absolute URL as `path`, so the transport joins no base URL to it, and
 * `redirect: "error"` on every call, which it honours without contacting the redirect's target.
 */
export interface AuthTransport {
  requestRaw<T>(
    method: AuthMethod,
    path: string,
    options?: AuthRequestOptions<T>,
  ): Promise<AuthResult<T>>;
}
