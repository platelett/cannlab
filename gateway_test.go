package main

import (
	"golang.org/x/crypto/ssh"
	"testing"
	"time"
)

func TestPortAccess(t *testing.T) {
	s := demo(t)
	addTwo(t, s)
	_, e := s.issue("mac", []string{"alice"}, []string{"ssh"}, time.Hour)
	if e != nil {
		t.Fatal(e)
	}
	e = s.locked(func(b *book) error {
		g := b.Keys["mac"]
		g.SSHKeys = []sshBinding{{Account: "user-alice", Instance: "a", Fingerprint: "alice-public", Serial: "serial"}}
		b.Keys["mac"] = g
		b.Ports = map[int]binding{2210: {"user-alice", "a", "developer", "alpha"}, 2211: {"user-bob", "b", "developer", "beta"}}
		return s.save(b)
	})
	if e != nil {
		t.Fatal(e)
	}
	for _, x := range []struct {
		port      int
		user, key string
		want      bool
	}{
		{2210, "developer", "alice-public", true}, {2210, "root", "alice-public", false}, {2210, "developer", "bob-public", false}, {2211, "developer", "alice-public", false}, {2212, "developer", "alice-public", false},
	} {
		auth, e := s.access(x.port, x.user, x.key)
		if (e == nil) != x.want || x.want && (auth.route.ID != "a" || auth.token != "secret-a") {
			t.Fatal("port access mismatch")
		}
	}
	if e := s.locked(func(b *book) error {
		g := b.Keys["mac"]
		g.Expires = time.Now().Add(-time.Hour)
		b.Keys["mac"] = g
		return s.save(b)
	}); e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(2210, "developer", "alice-public"); e == nil {
		t.Fatal("expired")
	}
}
func TestForwarding(t *testing.T) {
	for _, in := range []struct {
		host string
		port uint32
		ok   bool
	}{{"localhost", 8888, true}, {"::1", 10000, true}, {"127.0.0.1", 22, true}, {"example.org", 443, false}, {"127.0.0.1", 0, false}} {
		b := ssh.Marshal(struct {
			Host       string
			Port       uint32
			Source     string
			SourcePort uint32
		}{in.host, in.port, "localhost", 1000})
		if allowedChannel("direct-tcpip", b) != in.ok {
			t.Fatal(in.host)
		}
	}
	if allowedChannel("forwarded-tcpip", nil) || allowedChannel("auth-agent@openssh.com", nil) {
		t.Fatal("unwanted channel")
	}
}
