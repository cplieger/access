package account_test

import (
	"bufio"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/cplieger/access"
	"github.com/cplieger/access/account"
	"github.com/cplieger/go/core/masked"
)

// transportBound is how long a client waits for its held request to end
// after the revoke returns: well under the 15 s recheck, so only the
// revoke's own end meets it.
const transportBound = 10 * time.Second

// heldServer is a TLS server whose handlers hold their request as a
// net/http app does: Authenticate, admit, Hold, then serve until the held
// context ends.
type heldServer struct {
	*httptest.Server
	f       *fixture
	admit   func(access.Principal) error // the routes' admission, admitAll unless a test sets it
	holding chan struct{}                // receives once per handler that holds
	answer  chan struct{}                // closed to answer a pending wait 200
}

func newHeldServer(t *testing.T, f *fixture, fd *feed) *heldServer {
	t.Helper()
	s := &heldServer{f: f, admit: admitAll, holding: make(chan struct{}, 1), answer: make(chan struct{})}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /wait", s.wait)
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) { s.stream(w, r, fd) })
	mux.HandleFunc("GET /socket", s.socket)
	s.Server = httptest.NewTLSServer(mux)
	t.Cleanup(func() {
		close(s.answer)
		s.Close()
	})
	return s
}

// hold runs s.admit and Hold for r, answering the refusal with refuse when
// either refuses.
func (s *heldServer) hold(w http.ResponseWriter, r *http.Request, refuse func(http.ResponseWriter, error)) (held context.Context, release func(), ok bool) {
	p, err := s.f.authn.Authenticate(r)
	if err == nil {
		err = s.admit(p)
	}
	if err == nil {
		held, _, release, err = s.f.authn.Hold(r.Context(), p, s.admit)
	}
	if err != nil {
		refuse(w, err)
		return nil, nil, false
	}
	s.holding <- struct{}{}
	return held, release, true
}

// writeRefusal answers err as access.ErrorFor maps it, an unmapped
// access.ErrHoldEnded as 503 with a retry, since the credential may still
// verify, and anything else as 500.
func writeRefusal(w http.ResponseWriter, err error) {
	e, ok := access.ErrorFor(err)
	if !ok && errors.Is(err, access.ErrHoldEnded) {
		w.Header().Set("Retry-After", "1")
		http.Error(w, "held request ended", http.StatusServiceUnavailable)
		return
	}
	if !ok {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(e.Status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": string(e.Code)})
}

// refuseStream answers err as writeRefusal does, except an unmapped
// access.ErrHoldEnded, which it answers as an empty event stream: WHATWG
// HTML's EventSource reopens a stream that ends, and fails one answered
// with any other status for good.
func refuseStream(w http.ResponseWriter, err error) {
	if _, ok := access.ErrorFor(err); !ok && errors.Is(err, access.ErrHoldEnded) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		return
	}
	writeRefusal(w, err)
}

// wait is a long wait: 200 once s.answer closes, the hold's refusal once
// the held context ends first.
func (s *heldServer) wait(w http.ResponseWriter, r *http.Request) {
	held, release, ok := s.hold(w, r, writeRefusal)
	if !ok {
		return
	}
	defer release()
	select {
	case <-s.answer:
		w.WriteHeader(http.StatusOK)
	case <-held.Done():
		writeRefusal(w, context.Cause(held))
	}
}

// stream is an SSE stream of fd's events, opened with a keepalive comment
// and a ready event, that returns once the held context ends.
func (s *heldServer) stream(w http.ResponseWriter, r *http.Request, fd *feed) {
	held, release, ok := s.hold(w, r, refuseStream)
	if !ok {
		return
	}
	defer release()
	defer close(fd.gone)
	close(fd.ready)
	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	if held.Err() != nil {
		return
	}
	_, _ = io.WriteString(w, ": keepalive\n\nevent: ready\ndata: {}\n\n")
	_ = rc.Flush()
	for {
		select {
		case <-held.Done():
			return
		case ev := <-fd.events:
			// The event and the end can be ready at once: an ended hold
			// writes nothing more.
			if held.Err() != nil {
				return
			}
			_, _ = io.WriteString(w, "event: "+string(ev.Kind)+"\ndata: {}\n\n")
			_ = rc.Flush()
			fd.acks <- struct{}{}
		}
	}
}

// socket upgrades to a WebSocket (RFC 6455 section 4.2.2) and, once the held
// context ends, sends a close frame with status 1008, policy violation
// (RFC 6455 section 7.4.1), then closes after the client's close frame.
func (s *heldServer) socket(w http.ResponseWriter, r *http.Request) {
	key := r.Header.Get("Sec-WebSocket-Key")
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") || r.Header.Get("Sec-WebSocket-Version") != "13" || key == "" {
		http.Error(w, "not a websocket handshake", http.StatusBadRequest)
		return
	}
	held, release, ok := s.hold(w, r, writeRefusal)
	if !ok {
		return
	}
	defer release()
	conn, rw, err := http.NewResponseController(w).Hijack()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	_, _ = rw.WriteString("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: " + websocketAccept(key) + "\r\n\r\n")
	if rw.Flush() != nil {
		return
	}
	<-held.Done()
	_, _ = conn.Write([]byte{0x88, 2, 0x03, 0xF0}) // FIN, close; 1008
	_ = conn.SetReadDeadline(time.Now().Add(transportBound))
	_, _ = readFrame(rw.Reader)
}

// websocketAccept is RFC 6455 section 4.2.2's Sec-WebSocket-Accept for key.
func websocketAccept(key string) string {
	sum := sha1.Sum([]byte(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"))
	return base64.StdEncoding.EncodeToString(sum[:])
}

// frame is one WebSocket frame as read off the wire, unmasked.
type frame struct {
	opcode  byte
	payload []byte
}

// readFrame reads one frame of up to 125 payload bytes (RFC 6455 section
// 5.2), unmasking a masked one.
func readFrame(r *bufio.Reader) (frame, error) {
	var head [2]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return frame{}, err
	}
	n := int(head[1] & 0x7F)
	if n > 125 {
		return frame{}, errors.New("frame longer than a control frame")
	}
	var mask [4]byte
	masked := head[1]&0x80 != 0
	if masked {
		if _, err := io.ReadFull(r, mask[:]); err != nil {
			return frame{}, err
		}
	}
	payload := make([]byte, n)
	if _, err := io.ReadFull(r, payload); err != nil {
		return frame{}, err
	}
	if masked {
		for i := range payload {
			payload[i] ^= mask[i%4]
		}
	}
	return frame{opcode: head[0] & 0x0F, payload: payload}, nil
}

// feed hands each OnEvent delivery to the one SSE stream listening, and
// waits until the stream has written it or returned.
type feed struct {
	events chan account.Event
	acks   chan struct{}
	ready  chan struct{} // closed once the stream listens
	gone   chan struct{} // closed once the stream returns
}

func newFeed() *feed {
	return &feed{events: make(chan account.Event), acks: make(chan struct{}), ready: make(chan struct{}), gone: make(chan struct{})}
}

// publish is the OnEvent an app's live feed is: nothing before the stream
// listens.
func (fd *feed) publish(ev account.Event) {
	select {
	case <-fd.ready:
	default:
		return
	}
	select {
	case fd.events <- ev:
	case <-fd.gone:
		return
	}
	select {
	case <-fd.acks:
	case <-fd.gone:
	}
}

// heldSession stores a session of u and returns its principal and token.
func heldSession(t *testing.T, f *fixture, u *access.User) (access.Principal, masked.Secret) {
	t.Helper()
	now := time.Now()
	return f.principalOf(t, &access.Session{ID: newSessionID(t), UserID: u.ID, AuthMethod: access.MethodPassword, CreatedAt: now, LastActivity: now, AuthTime: now})
}

// request is a GET of path on s carrying token as the session cookie.
func (s *heldServer) request(t *testing.T, path string, token masked.Secret) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.URL+path, http.NoBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	cookie := s.f.authn.Cookie()
	req.AddCookie(&http.Cookie{Name: cookie.CookieName(), Value: token.Reveal()})
	return req
}

// awaitHolding waits until a handler holds its request.
func (s *heldServer) awaitHolding(t *testing.T) {
	t.Helper()
	select {
	case <-s.holding:
	case <-time.After(transportBound):
		t.Fatal("the handler never held its request")
	}
}

// TestHeldWaitEndsOnRevoke: the standard's rule 2.10 (a held request ends
// when its session is revoked) over a long wait, answered 401
// (RFC 9110 section 15.5.2) once the hold ends before its answer.
func TestHeldWaitEndsOnRevoke(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	s := newHeldServer(t, w.f, newFeed())
	p, token := heldSession(t, w.f, w.alice)
	type result struct {
		status int
		code   string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		resp, err := s.Client().Do(s.request(t, "/wait", token))
		if err != nil {
			done <- result{err: err}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		var body struct{ Code string }
		err = json.NewDecoder(resp.Body).Decode(&body)
		done <- result{status: resp.StatusCode, code: body.Code, err: err}
	}()
	s.awaitHolding(t)
	if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("the wait: %v", got.err)
		}
		if got.status != http.StatusUnauthorized || got.code != string(access.CodeSessionExpired) {
			t.Errorf("the wait answered %d %q, want 401 %q", got.status, got.code, access.CodeSessionExpired)
		}
	case <-time.After(transportBound):
		t.Fatalf("the wait was still pending %v after the revoke", transportBound)
	}
}

// TestSSEStreamEndsOnRevoke: the standard's rule 2.10 over a WHATWG HTML
// server-sent events stream: once the revoke returns, the server closes the
// stream, so the client reads its end and no event published after the
// revoke's commit, its own included.
func TestSSEStreamEndsOnRevoke(t *testing.T) {
	t.Parallel()
	fd := newFeed()
	w := newAdminWorld(t, options{edit: func(c *account.Config) {
		record := c.OnEvent
		c.OnEvent = func(ev account.Event) {
			record(ev)
			fd.publish(ev)
		}
	}}, nil)
	s := newHeldServer(t, w.f, fd)
	p, token := heldSession(t, w.f, w.alice)
	resp, err := s.Client().Do(s.request(t, "/events", token))
	if err != nil {
		t.Fatalf("GET /events: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK || resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatalf("GET /events = %d %q, want 200 text/event-stream", resp.StatusCode, resp.Header.Get("Content-Type"))
	}
	body := bufio.NewReader(resp.Body)
	for {
		line, err := body.ReadString('\n')
		if err != nil {
			t.Fatalf("reading to the ready event: %v", err)
		}
		if line == "event: ready\n" {
			break
		}
	}
	if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	type rest struct {
		text string
		err  error
	}
	done := make(chan rest, 1)
	go func() {
		b, err := io.ReadAll(body)
		done <- rest{string(b), err}
	}()
	select {
	case got := <-done:
		if got.err != nil {
			t.Fatalf("reading to the stream's end: %v", got.err)
		}
		for line := range strings.Lines(got.text) {
			if strings.HasPrefix(line, "event:") {
				t.Errorf("read %q after the revoke returned, want the stream's end first", strings.TrimSpace(line))
			}
		}
	case <-time.After(transportBound):
		t.Fatalf("the stream was still open %v after the revoke", transportBound)
	}
}

// TestWebSocketClosesOnRevoke: the standard's rule 2.10 over a real
// WebSocket: the RFC 6455 handshake (section 4.2.2, its sample key and
// accept value), then a close frame with status 1008 (sections 5.5.1 and
// 7.4.1) once the revoke returns.
func TestWebSocketClosesOnRevoke(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	s := newHeldServer(t, w.f, newFeed())
	p, token := heldSession(t, w.f, w.alice)
	cfg := s.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	cfg.NextProtos = []string{"http/1.1"}
	conn, err := tls.Dial("tcp", s.Listener.Addr().String(), cfg)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(3 * transportBound))
	req := s.request(t, "/socket", token)
	req.Header.Set("Upgrade", "websocket")
	req.Header.Set("Connection", "Upgrade")
	req.Header.Set("Sec-WebSocket-Version", "13")
	req.Header.Set("Sec-WebSocket-Key", "dGhlIHNhbXBsZSBub25jZQ==") // gitleaks:allow (RFC 6455's sample nonce)
	if err := req.Write(conn); err != nil {
		t.Fatalf("writing the handshake: %v", err)
	}
	rd := bufio.NewReader(conn)
	resp, err := http.ReadResponse(rd, req)
	if err != nil {
		t.Fatalf("reading the handshake: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Sec-WebSocket-Accept") != "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=" {
		t.Fatalf("handshake = %d accept %q, want 101 %q", resp.StatusCode, resp.Header.Get("Sec-WebSocket-Accept"), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")
	}
	s.awaitHolding(t)
	if err := w.f.svc.RevokeSession(t.Context(), p, p.SessionID); err != nil {
		t.Fatalf("RevokeSession: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(transportBound))
	got, err := readFrame(rd)
	if err != nil {
		t.Fatalf("reading the close frame %v after the revoke: %v", transportBound, err)
	}
	if got.opcode != 0x8 || len(got.payload) < 2 || binary.BigEndian.Uint16(got.payload) != 1008 {
		t.Fatalf("frame opcode %#x payload %x, want close (0x8) with status 1008", got.opcode, got.payload)
	}
	// The client's close frame, masked as RFC 6455 section 5.3 requires.
	if _, err := conn.Write([]byte{0x88, 0x82, 1, 2, 3, 4, 0x03 ^ 1, 0xF0 ^ 2}); err != nil {
		t.Fatalf("writing the client's close frame: %v", err)
	}
	if _, err := rd.ReadByte(); !errors.Is(err, io.EOF) {
		t.Errorf("after the close handshake, read err %v, want io.EOF", err)
	}
}

// TestHeldRequestEndedTwiceWhileRegistering: the standard's rule 2.10 for a
// registration two changes end, which Hold refuses with an ErrHoldEnded
// that ErrorFor does not map, since the credential may still verify. A
// server-sent event stream answers it with status 200 and an empty
// text/event-stream, which WHATWG HTML's EventSource reopens (it fails the
// connection for good on any other status or type); a long wait and a
// WebSocket handshake answer 503 with Retry-After (RFC 9110 sections 15.6.4
// and 10.2.3).
func TestHeldRequestEndedTwiceWhileRegistering(t *testing.T) {
	t.Parallel()
	w := newAdminWorld(t, options{}, nil)
	s := newHeldServer(t, w.f, newFeed())
	s.admit = func(p access.Principal) error {
		w.f.authn.EndHolds(p.User.ID)
		return nil
	}
	_, token := heldSession(t, w.f, w.alice)
	get := func(path string, header http.Header) (status int, got http.Header, body string) {
		t.Helper()
		req := s.request(t, path, token)
		maps.Copy(req.Header, header)
		resp, err := s.Client().Do(req)
		if err != nil {
			t.Fatalf("GET %s: %v", path, err)
		}
		defer func() { _ = resp.Body.Close() }()
		b, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatalf("reading GET %s: %v", path, err)
		}
		return resp.StatusCode, resp.Header, string(b)
	}
	status, got, body := get("/events", nil)
	if status != http.StatusOK || got.Get("Content-Type") != "text/event-stream" || body != "" {
		t.Errorf("GET /events = %d %q body %q, want 200 text/event-stream with no body", status, got.Get("Content-Type"), body)
	}
	for _, tc := range []struct {
		path   string
		header http.Header
	}{
		{"/wait", nil},
		{"/socket", http.Header{"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-Websocket-Version": {"13"}, "Sec-Websocket-Key": {"dGhlIHNhbXBsZSBub25jZQ=="}}}, // gitleaks:allow (RFC 6455's sample nonce)
	} {
		status, got, _ := get(tc.path, tc.header)
		if status != http.StatusServiceUnavailable || got.Get("Retry-After") != "1" {
			t.Errorf("GET %s = %d Retry-After %q, want 503 with Retry-After 1", tc.path, status, got.Get("Retry-After"))
		}
	}
}
