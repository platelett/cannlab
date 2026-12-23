package main

import (
	"golang.org/x/crypto/ssh"
	"testing"
)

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
