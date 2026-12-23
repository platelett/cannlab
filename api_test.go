package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func demo(t *testing.T) store {
	t.Helper()
	return store{t.TempDir(), t.TempDir(), handler(func(r *http.Request) (*http.Response, error) {
		if r.URL.Host == "api.gitcode.com" {
			name := "alice"
			if r.Header.Get("Authorization") == "Bearer secret-b" {
				name = "bob"
			} else if r.Header.Get("Authorization") != "Bearer secret-a" {
				return &http.Response{StatusCode: 401, Body: http.NoBody}, nil
			}
			x := httptest.NewRecorder()
			json.NewEncoder(x).Encode(map[string]string{"login": name, "id": "user-" + name})
			return x.Result(), nil
		}
		if r.URL.Host != "dev.gitcode.com" {
			t.Fatal("bad target")
		}
		if r.Method != "GET" {
			return reply("null"), nil
		}
		data := strings.Replace(stopped, `"id":"a"`, `"id":"a","name":"alice-instance"`, 1)
		if r.Header.Get("access-token") == "secret-b" {
			data = strings.Replace(data, "alice", "bob", 1)
		}
		return reply(data), nil
	})}
}
func addTwo(t *testing.T, s store) {
	t.Helper()
	if _, e := s.add(context.Background(), "secret-a", true, false, false); e != nil {
		t.Fatal(e)
	}
	if _, e := s.add(context.Background(), "secret-b", false, false, false); e != nil {
		t.Fatal(e)
	}
}
func TestAccounts(t *testing.T) {
	s := demo(t)
	addTwo(t, s)
	if _, e := s.add(context.Background(), "invalid", false, false, false); e == nil {
		t.Fatal("invalid token")
	}
	if tok, _, _ := s.selectToken(""); tok != "secret-b" {
		t.Fatal("wrong default")
	}
	if _, e := s.change("alice", false); e != nil {
		t.Fatal(e)
	}
	if tok, _, _ := s.selectToken("bob"); tok != "secret-b" {
		t.Fatal("wrong override")
	}
	if tok, _, _ := s.selectToken(""); tok != "secret-a" {
		t.Fatal("default changed")
	}
	var out bytes.Buffer
	if e := s.status(context.Background(), &out, true, true); e != nil || strings.Contains(out.String(), "secret-") {
		t.Fatal("bad status")
	}
	data, _ := os.ReadFile(filepath.Join(s.dir, "gateway.db"))
	if bytes.Contains(data, []byte("secret-b")) {
		t.Fatal("tmp credential persisted")
	}
	s.tmp = t.TempDir()
	if tok, _, _ := s.selectToken(""); tok != "secret-a" {
		t.Fatal("lost saved account")
	}
	if _, _, e := s.selectToken("bob"); e == nil {
		t.Fatal("fallback")
	}
	if _, e := s.change("alice", true); e != nil {
		t.Fatal(e)
	}
	if _, _, e := s.selectToken(""); e == nil {
		t.Fatal("implicit switch")
	}
}
func invoke(h http.Handler, key, method, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "https://gateway.example.com"+path, strings.NewReader(body))
	if key != "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}
func TestAPIIsolation(t *testing.T) {
	s := demo(t)
	addTwo(t, s)
	g := newGateway(s)
	key, e := s.issue("laptop", []string{"alice"}, []string{"read"}, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	data, _ := os.ReadFile(filepath.Join(s.dir, "gateway.db"))
	if bytes.Contains(data, []byte(key)) {
		t.Fatal("plaintext API key")
	}
	const root = "/v1/accounts"
	const inst = root + "/alice/instances"
	for _, test := range []struct {
		path, method, key string
		code              int
	}{
		{root, "GET", "", 401}, {root, "GET", "invalid", 401}, {root, "GET", key, 200}, {inst, "GET", key, 200}, {inst + "/a", "GET", key, 200},
		{root + "/bob/instances", "GET", key, 404}, {inst + "/a/start", "POST", key, 403}, {inst + "/a/stop", "POST", key, 403}, {inst + "/a/ssh", "GET", key, 404}, {inst + "/a/exec", "POST", key, 403}, {inst + "/a/delete", "POST", key, 403}, {inst, "POST", key, 403},
	} {
		w := invoke(g, test.key, test.method, test.path, "")
		if w.Code != test.code || strings.Contains(w.Body.String(), "bob") || strings.Contains(w.Body.String(), "secret-") || strings.Contains(w.Body.String(), key) {
			t.Fatalf("%s expected %d got %d", test.path, test.code, w.Code)
		}
	}
	if !strings.Contains(invoke(g, key, "GET", inst, "").Body.String(), "alice-instance") {
		t.Fatal("wrong account")
	}
	if _, e = s.change("alice", true); e != nil {
		t.Fatal(e)
	}
	if _, e = s.add(context.Background(), "secret-a", false, false, false); e != nil {
		t.Fatal(e)
	}
	if invoke(g, key, "GET", inst, "").Code != 401 {
		t.Fatal("logout did not revoke")
	}
}
func TestGrants(t *testing.T) {
	s := demo(t)
	addTwo(t, s)
	g := newGateway(s)
	key, e := s.issueFor("both", []string{"alice", "bob"}, validScopes, time.Hour, []string{"demo"})
	if e != nil {
		t.Fatal(e)
	}
	const inst = "/v1/accounts/alice/instances"
	for _, v := range []struct {
		path, body string
		status     int
	}{
		{inst, `{"stage":` + specJSON + "}", 200}, {inst, `{"stage":` + specJSON + `,"apply":true}`, 202},
		{inst + "/a/delete", "{}", 200}, {inst + "/a/delete", `{"confirm":"wrong"}`, 409}, {inst + "/a/delete", `{"confirm":"a"}`, 202},
		{inst + "/a/start", "", 202}, {inst + "/a/stop", "", 200},
	} {
		if w := invoke(g, key, "POST", v.path, v.body); w.Code != v.status {
			t.Fatalf("%s got %d", v.path, w.Code)
		}
	}
	if _, e = s.change("alice", true); e != nil {
		t.Fatal(e)
	}
	if invoke(g, key, "GET", inst, "").Code != 404 || invoke(g, key, "GET", "/v1/accounts/bob/instances", "").Code != 200 {
		t.Fatal("logout scope")
	}
	if e = s.keyCommand([]string{"revoke", "both"}, new(bytes.Buffer)); e != nil {
		t.Fatal(e)
	}
	if invoke(g, key, "GET", "/v1/accounts", "").Code != 401 {
		t.Fatal("revoked key")
	}
}
