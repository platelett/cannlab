package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"
)

type gateway struct {
	s       store
	slots   chan struct{}
	streams chan struct{}
}

func newGateway(s store) *gateway {
	return &gateway{s, make(chan struct{}, 32), make(chan struct{}, 8)}
}
func (s store) apiCommand(a []string) error {
	if len(a) != 1 || a[0] != "serve" {
		return errors.New("用法: cannlab api serve（仅在 Caddy 内网运行）")
	}
	if e := s.watchPorts(); e != nil {
		return e
	}
	go s.monitor()
	server := &http.Server{Addr: ":8080", Handler: newGateway(s), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 75 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16 << 10}
	return server.ListenAndServe()
}

type permit struct {
	keyName, accountID, token string
	accounts, scopes          []string
	ports                     map[string]int
	logins                    map[string][]string
	linux                     []string
	instances                 []string
}

func (g *gateway) authorize(key, user, scope string) (permit, int) {
	var p permit
	code := 401
	e := g.s.locked(func(b *book) error {
		name, k, ok := b.matchKey(key)
		if !ok {
			return nil
		}
		p.keyName = name
		p.scopes = k.Scopes
		p.linux = k.Users
		p.instances = k.Instances
		for _, id := range k.IDs {
			a, ok := b.Accounts[id]
			if !ok {
				continue
			}
			p.accounts = append(p.accounts, a.Login)
			if strings.EqualFold(a.Login, user) && user != "" {
				p.accountID = id
				p.ports = map[string]int{}
				p.logins = map[string][]string{}
				for port, v := range b.Ports {
					if v.Account != id {
						continue
					}
					t := target{id, v.ID}
					for _, person := range b.people(t) {
						if person.Enabled && len(person.Keys) > 0 && k.permits(t, person.Name, "ssh") && person.Name != v.User {
							p.ports[v.ID] = port
							p.logins[v.ID] = append(p.logins[v.ID], person.Name)
						}
					}
				}
				p.token = g.s.token(a)
			}
		}
		sort.Strings(p.accounts)
		if user == "" {
			code = 200
			return nil
		}
		if p.accountID == "" {
			code = 404
			return nil
		}
		if !slices.Contains(k.Scopes, scope) {
			code = 403
			return nil
		}
		if p.token == "" {
			code = 503
			return nil
		}
		code = 200
		return nil
	})
	if e != nil {
		return permit{}, 503
	}
	return p, code
}
func sendJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}
func deny(w http.ResponseWriter, code int) {
	if code == 401 {
		w.Header().Set("WWW-Authenticate", `Bearer realm="cannlab"`)
	}
	sendJSON(w, code, map[string]string{"error": http.StatusText(code)})
}
func (p permit) summary(r instance) map[string]any {
	return map[string]any{"id": r.ID, "name": r.Name, "status": r.state(), "users": p.logins[string(r.ID)], "desc": r.Desc}
}
func (g *gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		deny(w, 429)
		return
	}
	h := r.Header.Values("Authorization")
	if len(h) != 1 || !strings.HasPrefix(h[0], "Bearer ") {
		deny(w, 401)
		return
	}
	key := strings.TrimPrefix(h[0], "Bearer ")
	if r.URL.RawQuery != "" || r.URL.RawPath != "" || r.Header.Get("Origin") != "" {
		deny(w, 400)
		return
	}
	path := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(path) < 2 || path[0] != "v1" || path[1] != "accounts" {
		deny(w, 404)
		return
	}
	if len(path) == 2 && r.Method == "GET" {
		p, code := g.authorize(key, "", "")
		if code != 200 {
			deny(w, code)
			return
		}
		sendJSON(w, 200, map[string]any{"accounts": p.accounts, "scopes": p.scopes, "users": p.linux})
		return
	}
	if len(path) < 4 || path[2] == "" || path[3] != "instances" || len(path) > 6 {
		deny(w, 404)
		return
	}
	user := path[2]
	id, scope, action := "", "read", "list"
	if len(path) >= 5 {
		id = path[4]
		if !safeID.MatchString(id) {
			deny(w, 404)
			return
		}
		action = "show"
	}
	if len(path) == 6 {
		action = path[5]
		switch action {
		case "start", "stop", "delete", "exec", "users":
			scope = action
		case "spec":
		case "ssh-keys":
			scope = "ssh"
		default:
			deny(w, 404)
			return
		}
	} else if len(path) == 4 && r.Method == "POST" {
		scope = "create"
		action = scope
	}
	method := "POST"
	if action == "list" || action == "show" {
		method = "GET"
	}
	p, code := g.authorize(key, user, scope)
	if code != 200 {
		deny(w, code)
		return
	}
	if id != "" && !permitsInstance(p.instances, id) {
		deny(w, 404)
		return
	}
	if action == "create" && len(p.instances) > 0 {
		deny(w, 403)
		return
	}
	if r.Method != method {
		deny(w, 405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	g.s.record(p.keyName, "api."+action, target{p.accountID, id}, "", "request")
	log.Printf("key=%s account=%q action=%s id=%s", p.keyName, user, action, id)
	c := &client{token: p.token, transport: g.s.transport, allowedInstances: p.instances}
	if action == "create" || action == "delete" || action == "spec" {
		g.manageHTTP(ctx, c, w, r, id, action)
		return
	}
	rows, e := inventory(ctx, c)
	if e != nil {
		deny(w, 502)
		return
	}
	if action == "list" {
		result := make([]map[string]any, 0, len(rows))
		for _, v := range rows {
			if !permitsInstance(p.instances, string(v.ID)) {
				continue
			}
			m := p.summary(v)
			if port := p.ports[string(v.ID)]; port > 0 {
				m["ssh_port"] = port
			}
			result = append(result, m)
		}
		sendJSON(w, 200, result)
		return
	}
	item, e := byID(rows, id)
	if e != nil {
		deny(w, 404)
		return
	}
	switch action {
	case "users":
		g.usersHTTP(w, r, key, p, item)
	case "ssh-keys":
		g.sshKeysHTTP(w, r, key, p, id)
	case "show":
		m := p.summary(item)
		if port := p.ports[id]; port > 0 {
			m["ssh_port"] = port
		}
		sendJSON(w, 200, m)
	case "start", "stop":
		if r.ContentLength != 0 {
			deny(w, 400)
			return
		}
		goal, from := "RUNNING", "STOPPED"
		if action == "stop" {
			goal, from = from, goal
		}
		if item.state() == goal {
			sendJSON(w, 200, p.summary(item))
			return
		}
		if item.state() != from && !(action == "stop" && item.state() == "EXCEPTION") {
			deny(w, 409)
			return
		}
		if e := c.Do(ctx, "POST", base+"/instances/"+action, nil, map[string]string{"devEnvId": id, "source": "vscode"}, nil); e != nil {
			deny(w, 502)
			return
		}
		g.s.markBoot(target{p.accountID, id})
		sendJSON(w, 202, map[string]string{"submitted": action, "id": id})
	case "exec":
		if item.state() != "RUNNING" {
			deny(w, 409)
			return
		}
		select {
		case g.streams <- struct{}{}:
			defer func() { <-g.streams }()
		default:
			deny(w, 429)
			return
		}
		g.s.executeHTTP(ctx, w, r, p, key, item)
	default:
		deny(w, 404)
	}
}
func (g *gateway) manageHTTP(ctx context.Context, c *client, w http.ResponseWriter, r *http.Request, id, action string) {
	var body struct {
		Stage   json.RawMessage `json:"stage"`
		Apply   bool            `json:"apply"`
		Confirm string          `json:"confirm"`
		Name    string          `json:"name"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1100000))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF {
		deny(w, 400)
		return
	}
	a := []string{action}
	committed := false
	switch action {
	case "create":
		if len(body.Stage) == 0 || body.Name != "" || body.Confirm != "" {
			deny(w, 400)
			return
		}
		if body.Apply {
			a = append(a, "--apply")
			committed = true
		}
	case "delete":
		if body.Apply || body.Name != "" || body.Stage != nil {
			deny(w, 400)
			return
		}
		a = append(a, id)
		if body.Confirm != "" {
			a = append(a, "--confirm", body.Confirm)
			committed = true
		}
	case "spec":
		if body.Name == "" || body.Confirm != "" || body.Apply || body.Stage != nil {
			deny(w, 400)
			return
		}
		a = append(a, id, body.Name)
	}
	var out bytes.Buffer
	if e := manage(ctx, c, bytes.NewReader(body.Stage), &out, a); e != nil {
		sendJSON(w, 409, map[string]string{"error": e.Error()})
		return
	}
	if action == "spec" {
		sendJSON(w, 200, json.RawMessage(out.Bytes()))
		return
	}
	code := 200
	if committed {
		code = 202
	}
	sendJSON(w, code, map[string]any{"submitted": committed, "message": out.String()})
}
