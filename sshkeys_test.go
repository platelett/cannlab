package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"golang.org/x/crypto/ssh"
	"io"
	"net/http"
	"strings"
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
		return reply(pair), nil
	})
	if e := s.locked(func(b *book) error {
		b.Ports = map[int]binding{2210: {"user-alice", "a", "developer", "a"}, 2211: {"user-alice", "b", "developer", "b"}}
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	return s, newGateway(s)
}
func TestPerInstanceKeys(t *testing.T) {
	s, g := twoInstances(t)
	scopes := []string{"read", "ssh", "ssh-keys"}
	issue := func(name string, scopes []string, ids ...string) string {
		k, e := s.issue(name, []string{"alice"}, scopes, time.Hour, ids...)
		if e != nil {
			t.Fatal(e)
		}
		return k
	}
	owner := issue("owner", scopes)
	other := issue("other", scopes)
	ordinary := issue("normal", []string{"read", "ssh"})
	viewer := issue("viewer", []string{"read"})
	restricted := issue("one", append(scopes, "delete", "exec", "start", "stop"), "a")
	const root = "/v1/accounts/alice/instances"
	request := func(key, id, action, label, public string, expected int) string {
		t.Helper()
		raw, _ := json.Marshal(registration{action, label, public})
		w := invoke(g, key, "POST", root+"/"+id+"/ssh-keys", string(raw))
		if w.Code != expected {
			t.Fatalf("%s %s %d (expected %d): %s", action, id, w.Code, expected, w.Body)
		}
		return w.Body.String()
	}
	pub, fp := publicFixture(t)
	second, fp2 := publicFixture(t)
	request(ordinary, "a", "add", "mac", pub, 403)
	request(viewer, "a", "list", "", "", 403)
	request(owner, "a", "add", "mac", pub, 200)
	request(owner, "a", "add", "mac", pub, 200)
	request(owner, "a", "add", "mac", second, 409)
	request(other, "a", "add", "other", pub, 409)
	request(other, "a", "remove", "mac", "", 409)
	request(ordinary, "a", "remove", "mac", "", 403)
	if _, e := s.access(2211, "developer", fp); e == nil {
		t.Fatal("wrong instance")
	}
	a, e := s.access(2210, "developer", fp)
	if e != nil || a.name != "owner" {
		t.Fatal("owner")
	}
	if strings.Contains(request(ordinary, "a", "list", "", "", 200), fp) {
		t.Fatal("cross-key disclosure")
	}
	request(other, "b", "add", "mac", pub, 200)
	request(owner, "a", "add", "laptop", second, 200)
	if _, e = s.access(2210, "developer", fp2); e != nil {
		t.Fatal(e)
	}
	if strings.Contains(invoke(g, viewer, "GET", root, "").Body.String(), "ssh_port") {
		t.Fatal("viewer got ssh target")
	}
	if got := strings.Count(invoke(g, owner, "GET", root, "").Body.String(), "ssh_port"); got != 1 {
		t.Fatal(got)
	}
	if strings.Contains(invoke(g, restricted, "GET", root, "").Body.String(), `"id":"b"`) {
		t.Fatal("instance list leak")
	}
	request(restricted, "b", "add", "mac", second, 404)
	for _, op := range []string{"start", "stop", "exec", "spec", "delete"} {
		if invoke(g, restricted, "POST", root+"/b/"+op, "{}").Code != 404 {
			t.Fatal("out of bounds", op)
		}
	}
	w := invoke(g, restricted, "POST", root+"/a/delete", `{"confirm":"a,b"}`)
	if w.Code != 409 || strings.Contains(w.Body.String(), "a,b") {
		t.Fatal("paired target outside grant")
	}
	request(owner, "a", "remove", fp, "", 200)
	if _, e = s.access(2210, "developer", fp); e == nil {
		t.Fatal("revoked")
	}
	if _, e = s.access(2210, "developer", fp2); e != nil {
		t.Fatal("unrelated key removed")
	}
	request(owner, "a", "add", "mac", pub, 200)
	if v, e := s.access(2210, "developer", fp); e != nil || v.bindingID == a.bindingID {
		t.Fatal("stale session")
	}
	if e = s.keyCommand([]string{"revoke", "owner"}, io.Discard); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "developer", fp); e == nil {
		t.Fatal("grant revoked")
	}
	if _, e = s.access(2211, "developer", fp); e != nil {
		t.Fatal("unrelated instance revoked")
	}
}
func TestLegacyAndRebinding(t *testing.T) {
	s, _ := twoInstances(t)
	_, e := s.issue("key", []string{"alice"}, []string{"read", "ssh"}, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	pub, fp := publicFixture(t)
	if e = s.locked(func(b *book) error {
		g := b.Keys["key"]
		if e := json.Unmarshal([]byte(`{"Fingerprints":["legacy"]}`), &g); e != nil {
			return e
		}
		b.Keys["key"] = g
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "developer", "legacy"); e == nil {
		t.Fatal("legacy account-wide access")
	}
	if e = s.locked(func(b *book) error {
		if _, e := b.applyKey("key", "user-alice", "a", registration{"add", "device", pub}, false); e != nil {
			return e
		}
		v := b.Ports[2210]
		v.ID = "fresh"
		b.Ports[2210] = v
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "developer", fp); e == nil {
		t.Fatal("reused port")
	}
	if _, e = s.change("alice", true); e != nil {
		t.Fatal(e)
	}
	if _, e = s.add(context.Background(), "bad token", false, false, false); e == nil {
		t.Fatal("bad login")
	}
	if e = s.keyCommand([]string{"list"}, new(bytes.Buffer)); e != nil {
		t.Fatal(e)
	}
}
