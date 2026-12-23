package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func TestOfflineLifecycleAndPersistence(t *testing.T) {
	s := demo(t)
	addTwo(t, s)
	k := target{"user-alice", "machine"}
	stopped := 4
	item := instance{ID: "machine", Username: "developer", Status: &stopped}
	call := func(action, name string) userReport {
		rep, e := s.users(context.Background(), "local", "", k, item, userRequest{action, name})
		if e != nil {
			t.Fatal(e)
		}
		return rep
	}
	for _, n := range []string{"developer", "root", "-a", "bad name", "a/b", ""} {
		if _, e := s.users(context.Background(), "local", "", k, item, userRequest{"add", n}); e == nil {
			t.Fatal(n)
		}
	}
	call("add", "alice")
	r := call("add", "bob")
	if r.Sync.State != "pending" || r.Users[0].UID != 2001 || r.Users[1].GID != 2002 {
		t.Fatal("allocation")
	}
	pub, _ := publicFixture(t)
	if _, e := s.managePub("local", "", k, registration{"alice", "add", "mac", pub}); e != nil {
		t.Fatal(e)
	}
	r = call("disable", "alice")
	if r.Users[0].Enabled || r.Users[0].KeyCount != 1 {
		t.Fatal("disable")
	}
	call("enable", "alice")
	r = call("remove", "alice")
	if r.Users[0].Enabled || r.Users[0].KeyCount != 0 {
		t.Fatal("retirement")
	}
	r = call("add", "charlie")
	if r.Users[2].UID != 2003 {
		t.Fatal("uid reused")
	}
	info, e := os.Stat(filepath.Join(s.dir, "gateway.db"))
	if e != nil || info.Mode().Perm() != 0600 {
		t.Fatal("permissions")
	}
	var audit strings.Builder
	if e = s.history(&audit); e != nil || !strings.Contains(audit.String(), "user.disable") || strings.Contains(audit.String(), "secret-") {
		t.Fatal("audit")
	}
}

func TestSessionIdentity(t *testing.T) {
	p := person{Name: "alice", UID: 2001, GID: 2001, Enabled: true}
	for _, kind := range []string{"exec", "shell", "subsystem"} {
		req := &ssh.Request{Type: kind}
		if kind != "shell" {
			v := "sftp"
			if kind == "exec" {
				v = "printf '%s' hello"
			}
			req.Payload = ssh.Marshal(struct{ Value string }{v})
		}
		op, data, ok := rewrite(p, req)
		var v struct{ Value string }
		if !ok || op != "exec" || ssh.Unmarshal(data, &v) != nil || !strings.HasPrefix(v.Value, "sudo -n -H -u alice -- /usr/bin/env -i HOME=/home/alice ") {
			t.Fatal(kind)
		}
		if kind == "subsystem" && !strings.Contains(v.Value, "sftp-server") {
			t.Fatal("sftp")
		}
	}
	p.Enabled = false
	if _, _, ok := rewrite(p, &ssh.Request{Type: "shell"}); ok {
		t.Fatal("disabled")
	}
}
func TestKeyDeadline(t *testing.T) {
	g := grant{Users: []string{"alice"}, Scopes: []string{"ssh"}, IDs: []string{"account"}, Instances: []string{"id"}, Expires: time.Now().Add(-1 * time.Second)}
	if g.permits(target{"account", "id"}, "alice", "ssh") {
		t.Fatal("expired")
	}
}
