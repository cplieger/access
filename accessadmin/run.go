package accessadmin

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/cplieger/go/ownersock"
)

// Path is where an app mounts [Handler] on its admin socket, and [Run] asks.
const Path = "/accounts"

const (
	callTimeout = time.Minute // the slowest part of a command is a password hash
	maxAnswer   = 64 << 10
)

// Command is one run of "<program> admin <verb>".
type Command struct {
	// Stdout gets the secret alone, so that a script can take it, and Stderr
	// everything else. Nil is the process's own.
	Stdout, Stderr io.Writer
	Program        string   // the program's name in the texts
	Socket         string   // the admin socket's path, as given to ownersock.Listen
	Args           []string // the verb and what follows it
}

// Run asks the running server for c and returns the process's exit code: 0,
// 1 for a refusal or a server that does not answer, or 2 for arguments that
// make no command.
func Run(ctx context.Context, c Command) int {
	out, errs := io.Writer(os.Stdout), io.Writer(os.Stderr)
	if c.Stdout != nil {
		out = c.Stdout
	}
	if c.Stderr != nil {
		errs = c.Stderr
	}
	say := func(format string, args ...any) { _, _ = fmt.Fprintf(errs, c.Program+": "+format+"\n", args...) }
	req, err := parse(c.Args)
	if err != nil {
		say("%v\n\n%s", err, usage(c.Program))
		return 2
	}
	ans, err := ask(ctx, c.Socket, &req)
	switch {
	case err != nil:
		say("%s", unanswered(err))
		if _, notSent := errors.AsType[*ownersock.Error](err); !notSent {
			say("%s", perhaps(&req))
		}
		return 1
	case ans.Code != "":
		say("%s (%s)", ans.Say, ans.Code)
		return 1
	}
	_, _ = fmt.Fprintln(errs, ans.Say)
	if ans.Secret == "" {
		return 0
	}
	if _, err := fmt.Fprintln(out, ans.Secret); err != nil {
		if req.Verb == createKey {
			say("the key could not be written, and is shown only once: revoke the key %q in the app, then run the command again", req.Label)
		} else {
			say("the secret could not be written; run the command again")
		}
		return 1
	}
	return 0
}

func usage(program string) string {
	lines := make([]string, 0, 2*len(verbs))
	for _, v := range verbs {
		lines = append(lines, strings.TrimSpace("  "+program+" admin "+v.Name+" "+v.Args), "    "+v.Help)
	}
	return strings.Join(lines, "\n")
}

func ask(ctx context.Context, socket string, req *request) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, callTimeout)
	defer cancel()
	body, err := json.Marshal(req)
	if err != nil {
		return answer{}, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://admin"+Path, bytes.NewReader(body))
	if err != nil {
		return answer{}, err
	}
	r.Header.Set("Content-Type", "application/json")
	resp, err := ownersock.Client(socket).Do(r)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	var ans answer
	err = json.NewDecoder(io.LimitReader(resp.Body, maxAnswer)).Decode(&ans)
	if err == nil && (ans.Say == "" || (resp.StatusCode == http.StatusOK) != (ans.Code == "")) {
		err = errors.New("accessadmin: something else answers on the socket")
	}
	return ans, err
}

// perhaps says what may have happened although no answer came.
func perhaps(req *request) string {
	if req.Verb == createKey {
		return fmt.Sprintf("the key may have been made all the same: look for %q in the app and revoke it before you run the command again", req.Label)
	}
	return "the command may have done its work all the same, so look in the app before you run it again"
}

// unanswered says why no answer came.
func unanswered(err error) string {
	if e, ok := errors.AsType[*ownersock.Error](err); ok {
		return cmp.Or(e.Hint, e.Code)
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return "the server did not answer in time; its log may say why"
	}
	return "the server's answer could not be read; its log may say why"
}
