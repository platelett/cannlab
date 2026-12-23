package main

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type handler func(*http.Request) (*http.Response, error)

func (h handler) RoundTrip(r *http.Request) (*http.Response, error) { return h(r) }
func reply(result string) *http.Response {
	return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"error_code":"0000","result":` + result + "}"))}
}

const stopped = `{"content":[{"id":"a","status":4,"pair_id":null}]}`
const pair = `{"content":[{"id":"a","status":4,"pair_id":"p"},{"id":"b","status":4,"pair_id":"p"}]}`
const specJSON = `{"type":"Container","name":"new","template_id":"T"}`

func TestChanges(t *testing.T) {
	for _, test := range []struct {
		name, cmd, page, method, path string
		reject                        bool
	}{
		{"create preview", "create", stopped, "", "", false},
		{"create", "create --apply", stopped, "POST", "/instances", false},
		{"delete preview", "delete a", stopped, "", "", false},
		{"delete", "delete a --confirm a", stopped, "DELETE", "/instances", false},
		{"reject wrong ID", "delete a --confirm b", stopped, "", "", true},
		{"reject unspecified pair", "delete a --confirm a", `{"content":[{"id":"a","status":4}]}`, "", "", true},
		{"reject running", "delete a --confirm a", strings.Replace(stopped, ":4", ":2", 1), "", "", true},
		{"incomplete page", "delete a --confirm a", `{"total":2,"content":[{"id":"a","status":4,"pair_id":null}]}`, "", "", true},
		{"reject partial pair", "delete a --confirm a", pair, "", "", true},
		{"delete both", "delete b --confirm a,b", pair, "DELETE", "/pairs/p", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			writes := 0
			c := &client{token: "test", transport: handler(func(req *http.Request) (*http.Response, error) {
				if req.Header.Get("access-token") != "test" || req.URL.Host != "dev.gitcode.com" || req.URL.Scheme != "https" {
					t.Fatal("unexpected request")
				}
				if req.Method == "GET" {
					return reply(test.page), nil
				}
				writes++
				if req.Method != test.method || req.URL.Path != base+test.path {
					t.Fatal("wrong operation")
				}
				if test.path == "/instances" {
					var body map[string]any
					if json.NewDecoder(req.Body).Decode(&body) != nil {
						t.Fatal("body")
					}
					if test.method == "POST" {
						var stage map[string]any
						if json.Unmarshal([]byte(body["stage_json"].(string)), &stage) != nil || stage["name"] != "new" || body["source"] != "vscode" {
							t.Fatal("wrong stage")
						}
					} else if body["devEnvId"] != "a" || req.URL.Query().Get("source") != "vscode" {
						t.Fatal("wrong deletion")
					}
				}
				return reply("null"), nil
			})}
			err := manage(context.Background(), c, strings.NewReader(specJSON), io.Discard, strings.Fields(test.cmd))
			if (err != nil) != test.reject || writes > 1 || (test.method != "") != (writes == 1) {
				t.Fatalf("writes=%d err=%v", writes, err)
			}
		})
	}
}
func TestPower(t *testing.T) {
	for _, op := range []string{"start", "stop"} {
		t.Run(op, func(t *testing.T) {
			before, after := 4, 2
			if op == "stop" {
				before, after = after, before
			}
			writes := 0
			c := &client{transport: handler(func(req *http.Request) (*http.Response, error) {
				if req.Method == "GET" {
					if after == 4 {
						return reply(stopped), nil
					}
					return reply(strings.Replace(stopped, ":4", ":2", 1)), nil
				}
				writes++
				if req.Method != "POST" || req.URL.Path != base+"/instances/"+op {
					t.Fatal("wrong operation")
				}
				var b map[string]string
				if json.NewDecoder(req.Body).Decode(&b) != nil || b["devEnvId"] != "a" || b["source"] != "vscode" {
					t.Fatal("wrong power request")
				}
				return reply("null"), nil
			})}
			if e := power(context.Background(), c, instance{ID: "a", Status: &before}, op, time.Millisecond); e != nil || writes != 1 {
				t.Fatalf("power %v", e)
			}
			if e := power(context.Background(), c, instance{ID: "a", Status: &after}, op, time.Millisecond); e != nil || writes != 1 {
				t.Fatal("idempotency")
			}
		})
	}
}
func TestSafeSpec(t *testing.T) {
	s, e := specification(instance{Content: json.RawMessage(`{"type":"Container","template_id":"t","image_id":7,"conditions":{},"gitconfig":"private","script":"private","environment_variables":{"x":"private"}}`)}, "safe")
	b, _ := json.Marshal(s)
	if e != nil || strings.Contains(string(b), "private") {
		t.Fatal("sensitive fields copied")
	}
}
func TestFrame(t *testing.T) {
	for _, ext := range [][]byte{nil, {1, 2, 3, 4}} {
		s := channel{31000, 99, ext}
		data := s.packet([]byte("abc"), false)
		copy(data[8:12], []byte{0, 22, 121, 24})
		if b, e := s.unpack(data); e != nil || string(b) != "abc" {
			t.Fatal("decode", e)
		}
		for i := range data {
			if _, e := s.unpack(data[:i]); e == nil {
				t.Fatal("accepted truncated data")
			}
		}
		data[15]++
		if b, _ := s.unpack(data); len(b) != 0 {
			t.Fatal("accepted unrelated frame")
		}
	}
}
func TestNoRedirect(t *testing.T) {
	calls := 0
	c := &client{transport: handler(func(req *http.Request) (*http.Response, error) {
		calls++
		return &http.Response{StatusCode: 302, Header: http.Header{"Location": {"https://example.invalid/"}}, Body: http.NoBody}, nil
	})}
	if _, e := inventory(context.Background(), c); e == nil || calls != 1 {
		t.Fatal("redirect followed")
	}
}
func TestRejectAmbiguous(t *testing.T) {
	if _, e := find([]instance{{ID: "1", Name: "box"}, {ID: "2", Name: "Box"}}, "box"); e == nil {
		t.Fatal("ambiguous")
	}
}
