package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"time"
)

type target struct{ Account, ID string }
type subject struct {
	target
	Name string
}
type person struct {
	Name    string    `json:"name"`
	UID     int       `json:"uid"`
	GID     int       `json:"gid"`
	Enabled bool      `json:"enabled"`
	Keys    []userKey `json:"-"`
}
type syncState struct {
	Revision int    `json:"revision"`
	State    string `json:"state"`
	Checked  int64  `json:"checked"`
	Detail   string `json:"detail,omitempty"`
}
type userRequest struct {
	Action string `json:"action"`
	User   string `json:"user"`
}
type summaryUser struct {
	person
	KeyCount int `json:"key_count"`
}
type userReport struct {
	Users []summaryUser `json:"users"`
	Sync  syncState     `json:"sync"`
}

var loginRE = regexp.MustCompile("^[a-z][a-z0-9_-]{0,30}$")

func validLogin(n string) bool {
	return loginRE.MatchString(n) && !slices.Contains([]string{"developer", "root", "nobody", "daemon", "bin", "sys", "sudo", "wheel", "ssh", "sshd", "ubuntu", "systemd", "www-data", "operator", "sync"}, n)
}
func (b *book) invalidate(t target) {
	b.Sync[t] = syncState{Revision: b.Sync[t].Revision + 1, State: "pending"}
}
func (b *book) people(t target) []person {
	var all []person
	for k, p := range b.People {
		if k.target == t {
			all = append(all, p)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].UID < all[j].UID })
	return all
}
func (b *book) revise(t target, r userRequest) error {
	if !validLogin(r.User) {
		return errors.New("保留或无效的 Linux 用户名")
	}
	k := subject{t, r.User}
	u, ok := b.People[k]
	switch r.Action {
	case "add":
		if ok {
			return errors.New("用户已存在，请用 enable 重新启用")
		}
		id := 2001
		for _, v := range b.people(t) {
			if v.UID >= id {
				id = v.UID + 1
			}
		}
		if id > 2999 {
			return errors.New("已用尽保留 UID 段")
		}
		u = person{Name: r.User, UID: id, GID: id, Enabled: true}
	case "enable", "disable", "remove":
		if !ok {
			return errors.New("未知用户")
		}
		u.Enabled = r.Action == "enable"
		if r.Action == "remove" {
			u.Keys = nil
		}
	default:
		return errors.New("不支持的操作")
	}
	b.People[k] = u
	b.invalidate(t)
	return nil
}
func (s store) users(ctx context.Context, actor, key string, t target, item instance, r userRequest) (userReport, error) {
	report := userReport{Users: []summaryUser{}}
	var token string
	e := s.locked(func(b *book) error {
		if r.Action != "list" && r.Action != "sync" && r.User == item.user() {
			return deniedKeys
		}
		if key != "" {
			name, g, ok := b.matchKey(key)
			if !ok || name != actor || !slices.Contains(g.Scopes, "users") || !slices.Contains(g.IDs, t.Account) || !permitsInstance(g.Instances, t.ID) {
				return deniedKeys
			}
			if r.Action == "sync" && !slices.Contains(g.Users, "*") {
				return deniedKeys
			}
			if r.Action != "list" && r.Action != "sync" && !g.permits(t, r.User, "users") {
				return deniedKeys
			}
		}
		token = s.token(b.Accounts[t.Account])
		if token == "" {
			return errLoggedOut
		}
		if r.Action != "list" && r.Action != "sync" {
			if e := b.revise(t, r); e != nil {
				return e
			}
			if e := audit(b.tx.Tx, actor, "user."+r.Action, t, r.User, "desired"); e != nil {
				return e
			}
			return s.save(b)
		}
		return nil
	})
	if e != nil {
		return report, e
	}
	if r.Action != "list" && item.state() == "RUNNING" {
		if e = s.reconcile(ctx, t, item, token, nil); e != nil {
			return report, fmt.Errorf("已保存目标状态，初始化未完成: %w", e)
		}
	}
	e = s.locked(func(b *book) error {
		report.Sync = b.Sync[t]
		if report.Sync.State == "" {
			report.Sync.State = "empty"
		}
		for _, v := range b.people(t) {
			if key != "" && !b.Keys[actor].permits(t, v.Name, "users") {
				continue
			}
			report.Users = append(report.Users, summaryUser{v, len(v.Keys)})
		}
		return nil
	})
	return report, e
}
func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 24000))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(new(any)) != io.EOF {
		deny(w, 400)
		return false
	}
	return true
}
func (g *gateway) usersHTTP(w http.ResponseWriter, r *http.Request, key string, p permit, item instance) {
	var req userRequest
	if !readJSON(w, r, &req) {
		return
	}
	rep, e := g.s.users(r.Context(), p.keyName, key, target{p.accountID, string(item.ID)}, item, req)
	if errors.Is(e, deniedKeys) {
		deny(w, 403)
		return
	}
	if e != nil {
		sendJSON(w, 409, map[string]string{"error": e.Error()})
		return
	}
	sendJSON(w, 200, rep)
}
func (s store) localUser(ctx context.Context, accountName string, item instance, op string, args []string) error {
	var t target
	e := s.locked(func(b *book) error { id, e := b.lookup(accountName); t = target{id, string(item.ID)}; return e })
	if e != nil {
		return e
	}
	var out any
	if op == "user" {
		if len(args) < 2 || len(args) > 3 {
			return errors.New("用法: user add|list|enable|disable|remove|sync 实例 [用户名]")
		}
		req := userRequest{Action: args[0]}
		if len(args) == 3 {
			req.User = args[2]
		}
		out, e = s.users(ctx, "local", "", t, item, req)
	} else {
		if len(args) < 3 || len(args) > 4 {
			return errors.New("用法: ssh-key add|list|remove 实例 用户 [标签]")
		}
		req := registration{Action: args[0], User: args[2]}
		if len(args) == 4 {
			req.Label = args[3]
		}
		if req.Action == "add" {
			data, err := io.ReadAll(io.LimitReader(os.Stdin, 16385))
			if err != nil {
				return err
			}
			req.Public = string(data)
		}
		out, e = s.managePub("local", "", t, req)
	}
	if e != nil {
		return e
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
func (s store) monitor() {
	last := map[target]string{}
	for {
		tokens := map[target]string{}
		_ = s.locked(func(b *book) error {
			for t := range b.Sync {
				if token := s.token(b.Accounts[t.Account]); token != "" {
					tokens[t] = token
				}
			}
			return nil
		})
		for t, token := range tokens {
			ctx, cancel := context.WithTimeout(context.Background(), 55*time.Second)
			rows, e := inventory(ctx, &client{token: token})
			if e == nil {
				item, e := byID(rows, t.ID)
				if e == nil {
					var st syncState
					_ = s.locked(func(b *book) error { st = b.Sync[t]; return nil })
					if item.state() == "RUNNING" && (last[t] != "RUNNING" || st.State != "ready" || time.Now().Unix()-st.Checked > 600) {
						_ = s.reconcile(ctx, t, item, token, nil)
					}
					if item.state() != "RUNNING" && st.State == "ready" {
						_ = s.locked(func(b *book) error { b.invalidate(t); return s.save(b) })
					}
					last[t] = item.state()
				}
			}
			cancel()
		}
		time.Sleep(45 * time.Second)
	}
}
func (s store) markBoot(t target) {
	_ = s.locked(func(b *book) error {
		if _, ok := b.Sync[t]; !ok {
			return nil
		}
		b.invalidate(t)
		return s.save(b)
	})
}
