package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"golang.org/x/crypto/ssh"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestOnlyPublicFile(t *testing.T) {
	p, _, _ := ed25519.GenerateKey(rand.Reader)
	k, _ := ssh.NewPublicKey(p)
	f := filepath.Join(t.TempDir(), "id.pub")
	pub := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(k)))
	for _, test := range []struct {
		body string
		ok   bool
	}{{"not a key", false}, {pub + "\n" + pub, false}, {pub + " local-comment", true}} {
		if e := os.WriteFile(f, []byte(test.body), 0600); e != nil {
			t.Fatal(e)
		}
		_, data, e := publicFile(f)
		if (e == nil) != test.ok || strings.Contains(data, "local-comment") {
			t.Fatal("file filter")
		}
	}
	if _, _, e := publicFile(strings.TrimSuffix(f, ".pub")); e == nil {
		t.Fatal("private path")
	}
}
