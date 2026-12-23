package main

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"sort"
	"strings"
	"time"
)

// Account IDs are stable even if the GitCode login changes.
type grant struct {
	Instances []string
	Users     []string
	Digest    string
	IDs       []string
	Scopes    []string
	Expires   time.Time
}

var validScopes = []string{"read", "start", "stop", "create", "delete", "ssh", "exec", "ssh-keys", "users"}

const keyHelp = `key create --name 名称 --accounts 账号 [--instances ID1,ID2] [--users 用户1,用户2] [--scopes read,start,stop,create,delete,ssh,exec,ssh-keys,users] [--ttl 720h]
key list
key revoke 名称
默认只读。Linux 用户范围必须显式指定，* 代表全部。`

func (s store) issue(name string, accounts, scopes []string, ttl time.Duration, ids ...string) (string, error) {
	return s.issueFor(name, accounts, scopes, ttl, nil, ids...)
}
func (s store) issueFor(name string, users, scopes []string, ttl time.Duration, linux []string, instances ...string) (string, error) {
	for _, n := range linux {
		if n != "*" && !validLogin(n) {
			return "", errors.New("无效的 Linux 用户名")
		}
	}
	for _, scope := range scopes {
		if slices.Contains([]string{"users", "ssh", "exec", "ssh-keys"}, scope) && len(linux) == 0 {
			return "", errors.New("请用 --users 明确授权 Linux 用户")
		}
	}
	if len(instances) > 0 {
		if len(users) != 1 || slices.Contains(scopes, "create") {
			return "", errors.New("限定实例时应指定单个账号，不能授予账号级 create")
		}
		for _, id := range instances {
			if !safeID.MatchString(id) {
				return "", errors.New("请提供完整实例 ID")
			}
		}
	}
	if slices.Contains(scopes, "ssh-keys") && (!slices.Contains(scopes, "ssh") || !slices.Contains(scopes, "read")) {
		return "", errors.New("公钥管理还需要 read 和 ssh")
	}

	if !safeID.MatchString(name) || len(name) > 64 || len(users) == 0 || len(scopes) == 0 || ttl < time.Minute || ttl > 365*24*time.Hour {
		return "", errors.New("需要唯一名称、非空账号及权限，期限应为 1 分钟至 365 天")
	}
	for _, scope := range scopes {
		if !slices.Contains(validScopes, scope) {
			return "", errors.New("不支持的权限")
		}
	}
	key := "cl_" + base64.RawURLEncoding.EncodeToString(generateBytes(32))
	sum := sha256.Sum256([]byte(key))
	g := grant{Users: linux, Instances: instances, Digest: hex.EncodeToString(sum[:]), Scopes: scopes, Expires: time.Now().UTC().Add(ttl).Truncate(time.Second)}
	e := s.locked(func(b *book) error {
		if _, exists := b.Keys[name]; exists {
			return errors.New("Key 名称已存在")
		}
		for _, user := range users {
			if user == "" || user == "*" {
				return errors.New("必须逐一指定账号")
			}
			id, e := b.lookup(user)
			if e != nil {
				return e
			}
			if s.token(b.Accounts[id]) == "" {
				return errors.New("存在未登录的账号")
			}
			if !slices.Contains(g.IDs, id) {
				g.IDs = append(g.IDs, id)
			}
		}
		if b.Keys == nil {
			b.Keys = map[string]grant{}
		}
		b.Keys[name] = g
		if e := audit(b.tx.Tx, "local", "key.create", target{}, name, "ok"); e != nil {
			return e
		}
		return s.save(b)
	})
	if e != nil {
		return "", e
	}
	return key, nil
}
func generateBytes(n int) []byte { b := make([]byte, n); rand.Read(b); return b }
func (b *book) dropAccess(id string) {
	for name, g := range b.Keys {

		g.IDs = slices.DeleteFunc(g.IDs, func(x string) bool { return x == id })
		if len(g.IDs) == 0 {
			delete(b.Keys, name)
		} else {
			b.Keys[name] = g
		}
	}
}
func (b *book) matchKey(key string) (string, grant, bool) {
	if len(key) != 46 || !strings.HasPrefix(key, "cl_") {
		return "", grant{}, false
	}
	sum := sha256.Sum256([]byte(key))
	for name, g := range b.Keys {
		digest, e := hex.DecodeString(g.Digest)
		if e == nil && subtle.ConstantTimeCompare(sum[:], digest) == 1 && time.Now().Before(g.Expires) {
			return name, g, true
		}
	}
	return "", grant{}, false
}
func (s store) keyCommand(a []string, out io.Writer) error {
	if len(a) == 0 || a[0] == "help" {
		fmt.Fprintln(out, keyHelp)
		return nil
	}
	switch a[0] {
	case "create":
		fs := flag.NewFlagSet("create", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		name := fs.String("name", "", "")
		users := fs.String("accounts", "", "")
		scopes := fs.String("scopes", "read", "")
		linux := fs.String("users", "", "")
		targets := fs.String("instances", "", "")
		ttl := fs.Duration("ttl", 720*time.Hour, "")
		if fs.Parse(a[1:]) != nil || fs.NArg() != 0 {
			return errors.New(keyHelp)
		}
		var ids []string
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "instances" {
				ids = strings.Split(*targets, ",")
			}
		})
		var allowed []string
		if *linux != "" {
			allowed = strings.Split(*linux, ",")
		}
		key, e := s.issueFor(*name, strings.Split(*users, ","), strings.Split(*scopes, ","), *ttl, allowed, ids...)
		if e != nil {
			return e
		}
		_, e = fmt.Fprintln(out, key)
		return e
	case "list":
		return s.locked(func(b *book) error {
			names := []string{}
			for name := range b.Keys {
				names = append(names, name)
			}
			sort.Strings(names)
			fmt.Fprintln(out, "NAME  ACCOUNTS  SCOPES  EXPIRES_UTC  USERS  INSTANCES")
			for _, name := range names {
				g := b.Keys[name]
				var users []string
				for _, id := range g.IDs {
					users = append(users, b.Accounts[id].Login)
				}
				bounds := "all"
				if len(g.Instances) > 0 {
					bounds = strings.Join(g.Instances, ",")
				}
				fmt.Fprintln(out, name, strings.Join(users, ","), strings.Join(g.Scopes, ","), g.Expires.Format(time.RFC3339), strings.Join(g.Users, ","), bounds)
			}
			return nil
		})
	case "revoke":
		if len(a) != 2 {
			return errors.New(keyHelp)
		}
		return s.locked(func(b *book) error {
			if _, ok := b.Keys[a[1]]; !ok {
				return errors.New("没有该 Key")
			}
			delete(b.Keys, a[1])
			if e := audit(b.tx.Tx, "local", "key.revoke", target{}, a[1], "ok"); e != nil {
				return e
			}
			return s.save(b)
		})
	}
	return errors.New(keyHelp)
}
