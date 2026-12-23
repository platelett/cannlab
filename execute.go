package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net/http"
	"strings"
)

type limited struct {
	bytes.Buffer
	cut bool
}

func (b *limited) Write(p []byte) (int, error) {
	n := min(len(p), 1048576-b.Len())
	if n < len(p) {
		b.cut = true
	}
	_, _ = b.Buffer.Write(p[:n])
	return len(p), nil
}
func (s store) executeHTTP(ctx context.Context, w http.ResponseWriter, r *http.Request, p permit, key string, item instance) {
	var body struct {
		User string
		Argv []string `json:"argv"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF || len(body.Argv) == 0 || body.Argv[0] == "" {
		deny(w, 400)
		return
	}
	for _, s := range body.Argv {
		if strings.ContainsRune(s, 0) {
			deny(w, 400)
			return
		}
	}
	t := target{p.accountID, string(item.ID)}
	var u person
	check := func() error {
		return s.locked(func(b *book) error {
			_, gr, ok := b.matchKey(key)
			v := b.People[subject{t, body.User}]
			if !ok || !gr.permits(t, body.User, "exec") || !v.Enabled || v.Name == item.user() || !validLogin(v.Name) || s.token(b.Accounts[t.Account]) != p.token {
				return deniedKeys
			}
			u = v
			return nil
		})
	}
	if check() != nil {
		deny(w, 403)
		return
	}
	s.record(p.keyName, "exec", t, u.Name, "authorized")
	up, e := cloudSSH(ctx, sshAccess{route: binding{t.Account, t.ID, item.user(), item.Name}, token: p.token})
	if e != nil {
		deny(w, 502)
		return
	}
	defer up.Close()
	if s.reconcile(ctx, t, item, p.token, up) != nil || check() != nil {
		deny(w, 409)
		return
	}
	var parts []string
	for _, arg := range body.Argv {
		parts = append(parts, shellArg(arg))
	}
	command, e := asUser(u, strings.Join(parts, " "), false)
	if e != nil {
		deny(w, 403)
		return
	}
	sess, e := up.NewSession()
	if e != nil {
		deny(w, 502)
		return
	}
	defer sess.Close()
	var stdout, stderr limited
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	e = sess.Run(command)
	code := 0
	if e != nil {
		var exit *ssh.ExitError
		if !errors.As(e, &exit) || exit.ExitStatus() < 0 {
			deny(w, 502)
			return
		}
		code = exit.ExitStatus()
	}
	sendJSON(w, 200, map[string]any{"exit": code, "stdout": stdout.String(), "stderr": stderr.String(), "truncated": stdout.cut || stderr.cut})
}
