package main

import "testing"

func TestEndpoints(t *testing.T) {
	api, ssh, e := endpoints("https://GATEWAY.example.com:8443/", "ssh.example.com")
	if e != nil || api != "https://gateway.example.com:8443/v1/accounts" || ssh != "ssh.example.com" {
		t.Fatal(api, ssh, e)
	}
	if serverID(api) == serverID("https://example.com/v1/accounts") {
		t.Fatal("key storage collision")
	}
	for _, v := range []string{"", "http://example.org", "https://user@example.org", "https://example.org/?key=a", "https://example.org/api", "https://example.org:0", "https://example.org:99999"} {
		if _, _, e = endpoints(v, ""); e == nil {
			t.Fatal(v)
		}
	}
	if _, _, e = endpoints("https://example.org", "example.org\nUser extra"); e == nil {
		t.Fatal("bad hostname")
	}
}
