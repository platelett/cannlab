package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"net/http"
	"testing"
	"time"
)

func publicFixture(t *testing.T) (string, string) {
	t.Helper()
	p, _, e := ed25519.GenerateKey(rand.Reader)
	if e != nil {
		t.Fatal(e)
	}
	k, e := ssh.NewPublicKey(p)
	if e != nil {
		t.Fatal(e)
	}
	return string(ssh.MarshalAuthorizedKey(k)), ssh.FingerprintSHA256(k)
}
func twoInstances(t *testing.T) (store, *gateway) {
	s := demo(t)
	addTwo(t, s)
	s.transport = handler(func(r *http.Request) (*http.Response, error) {
		if r.Method != "GET" {
			t.Fatal("unexpected cloud write")
		}
		return reply(`{"content":[{"id":"a","status":2,"username":"developer"},{"id":"b","status":2,"username":"developer"}]}`), nil
	})
	if e := s.locked(func(b *book) error {
		b.Ports = map[int]binding{2210: {"user-alice", "a", "developer", "a"}, 2211: {"user-alice", "b", "developer", "b"}}
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	return s, newGateway(s)
}
func TestManagedIdentities(t *testing.T) {
	s, g := twoInstances(t)
	staff := target{"user-alice", "a"}
	other := target{"user-alice", "b"}
	if e := s.locked(func(b *book) error {
		for _, scope := range []target{staff, other} {
			for _, name := range []string{"anna", "ben"} {
				if e := b.revise(scope, userRequest{"add", name}); e != nil {
					return e
				}
			}
			b.Sync[scope] = syncState{State: "ready", Revision: 2}
		}
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	admin, e := s.issueFor("admin", []string{"alice"}, validScopes, time.Hour, []string{"*"})
	if e != nil {
		t.Fatal(e)
	}
	guest, e := s.issueFor("guest", []string{"alice"}, []string{"read", "ssh", "users", "exec"}, time.Hour, []string{"ben"}, "a")
	if e != nil {
		t.Fatal(e)
	}
	const root = "/v1/accounts/alice/instances/"
	req := func(k, id string, r registration, code int) {
		raw, _ := json.Marshal(r)
		w := invoke(g, k, "POST", root+id+"/ssh-keys", string(raw))
		if w.Code != code {
			t.Fatalf("want %d got %d %s", code, w.Code, w.Body)
		}
	}
	pub, fp := publicFixture(t)
	a := registration{User: "anna", Action: "add", Label: "mac", Public: pub}
	req(guest, "a", a, 403)
	req(guest, "b", a, 404)
	req(admin, "a", a, 200)
	if _, e = s.access(2210, "anna", fp); e != nil {
		t.Fatal(e)
	}
	for _, v := range []struct {
		port int
		name string
	}{{2210, "ben"}, {2210, "developer"}, {2211, "anna"}} {
		if _, e = s.access(v.port, v.name, fp); e == nil {
			t.Fatal("cross user or instance")
		}
	}
	for _, cmd := range []string{"disable", "add"} {
		if w := invoke(g, guest, "POST", root+"a/users", `{"action":"`+cmd+`","user":"anna"}`); w.Code != 403 {
			t.Fatal(w.Code)
		}
	}
	if w := invoke(g, guest, "POST", root+"a/exec", `{"user":"anna","argv":["id"]}`); w.Code != 403 {
		t.Fatal(w.Code)
	}
	if e := s.locked(func(b *book) error {
		if e := b.revise(staff, userRequest{"disable", "anna"}); e != nil {
			return e
		}
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "anna", fp); e == nil {
		t.Fatal("disabled")
	}
	if e := s.locked(func(b *book) error {
		if e := b.revise(staff, userRequest{"enable", "anna"}); e != nil {
			return e
		}
		if b.People[subject{staff, "anna"}].UID != 2001 {
			t.Fatal("UID changed")
		}
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "anna", fp); e == nil {
		t.Fatal("pending")
	}
	if e := s.locked(func(b *book) error {
		b.Sync[staff] = syncState{State: "ready"}
		delete(b.Keys, "admin")
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "anna", fp); e == nil {
		t.Fatal("no grant")
	}
	if _, e = s.issueFor("replacement", []string{"alice"}, []string{"read", "ssh"}, time.Hour, []string{"anna"}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "anna", fp); e != nil {
		t.Fatal("key should belong to user", e)
	}
}
