package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"golang.org/x/crypto/ssh"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"
)

type sshBinding struct{ Account, Instance, Fingerprint, Label, Serial string }
type publicEntry struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}
type registration struct {
	Action string `json:"action"`
	Label  string `json:"label"`
	Public string `json:"public_key"`
}

var labelPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
var deniedKeys = errors.New("当前授权不允许管理该实例的 SSH 公钥")

func permitsInstance(ids []string, id string) bool   { return len(ids) == 0 || slices.Contains(ids, id) }
func (k sshBinding) belongs(account, id string) bool { return k.Account == account && k.Instance == id }
func (g grant) entries(account, id string) []publicEntry {
	rows := []publicEntry{}
	for _, k := range g.SSHKeys {
		if k.belongs(account, id) {
			rows = append(rows, publicEntry{k.Label, k.Fingerprint})
		}
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Label < rows[j].Label })
	return rows
}
func publicFingerprint(raw string) (string, error) {
	pub, _, options, rest, e := ssh.ParseAuthorizedKey([]byte(raw))
	if e != nil || len(raw) > 16384 || len(options) > 0 || strings.TrimSpace(string(rest)) != "" || strings.ContainsAny(strings.TrimSpace(raw), "\r\n") {
		return "", errors.New("需要一行 OpenSSH 公钥")
	}
	if _, cert := pub.(*ssh.Certificate); cert {
		return "", errors.New("只接受普通公钥")
	}
	return ssh.FingerprintSHA256(pub), nil
}

// Runs under the storage lock. Remote changes are restricted to the
// authenticated grant. Local operators may maintain a delegated key.
func (b *book) applyKey(name, account, id string, r registration, remote bool) ([]publicEntry, error) {
	g, ok := b.Keys[name]
	if !ok || account == "" || !safeID.MatchString(id) || !slices.Contains(g.IDs, account) || !permitsInstance(g.Instances, id) {
		return nil, deniedKeys
	}
	if remote || r.Action == "add" {
		if !time.Now().Before(g.Expires) || !slices.Contains(g.Scopes, "ssh") {
			return nil, deniedKeys
		}
	}
	if remote && r.Action != "list" && !slices.Contains(g.Scopes, "ssh-keys") {
		return nil, deniedKeys
	}
	switch r.Action {
	case "list":
		return g.entries(account, id), nil
	case "add":
		if !labelPattern.MatchString(r.Label) {
			return nil, errors.New("公钥标签仅允许 1–64 个字母、数字、点、横线或下划线，以字母数字开头")
		}
		fp, e := publicFingerprint(r.Public)
		if e != nil {
			return nil, e
		}
		for other, v := range b.Keys {
			if !time.Now().Before(v.Expires) {
				continue
			}
			for _, k := range v.SSHKeys {
				if !k.belongs(account, id) {
					continue
				}
				if other == name && k.Label == r.Label && k.Fingerprint == fp {
					return g.entries(account, id), nil
				}
				if k.Fingerprint == fp || other == name && k.Label == r.Label {
					return nil, errors.New("此实例的公钥或标签已登记。请核对原授权后再改动")
				}
			}
		}
		g.SSHKeys = append(g.SSHKeys, sshBinding{account, id, fp, r.Label, hex.EncodeToString(generateBytes(16))})
	case "remove":
		i := slices.IndexFunc(g.SSHKeys, func(k sshBinding) bool {
			return k.belongs(account, id) && (k.Label == r.Label || k.Fingerprint == r.Label)
		})
		if i < 0 {
			return nil, errors.New("此实例没有匹配的公钥")
		}
		g.SSHKeys = slices.Delete(g.SSHKeys, i, i+1)
	default:
		return nil, errors.New("未知公钥操作")
	}
	b.Keys[name] = g
	return g.entries(account, id), nil
}
func (s store) localKeys(a []string, out io.Writer) error {
	if a[0] == "ssh-manage" {
		if len(a) != 3 || a[2] != "on" && a[2] != "off" {
			return errors.New(keyHelp)
		}
		return s.locked(func(b *book) error {
			g, ok := b.Keys[a[1]]
			if !ok {
				return deniedKeys
			}
			g.Scopes = slices.DeleteFunc(g.Scopes, func(v string) bool { return v == "ssh-keys" })
			if a[2] == "on" {
				if !slices.Contains(g.Scopes, "ssh") || !slices.Contains(g.Scopes, "read") {
					return deniedKeys
				}
				g.Scopes = append(g.Scopes, "ssh-keys")
			}
			b.Keys[a[1]] = g
			return s.save(b)
		})
	}
	if len(a) < 4 || a[2] == "" || a[3] == "" {
		return errors.New(keyHelp)
	}
	r := registration{Action: strings.TrimPrefix(a[0], "ssh-")}
	if r.Action == "list" {
		if len(a) != 4 {
			return errors.New(keyHelp)
		}
	} else {
		if len(a) != 5 {
			return errors.New(keyHelp)
		}
		r.Label = a[4]
		if r.Action == "add" {
			raw, e := io.ReadAll(io.LimitReader(os.Stdin, 16385))
			if e != nil {
				return e
			}
			r.Public = string(raw)
		}
	}
	return s.locked(func(b *book) error {
		account, e := b.lookup(a[2])
		if e != nil {
			return e
		}
		if r.Action == "add" {
			ok := false
			for _, v := range b.Ports {
				if v.Account == account && v.ID == a[3] {
					ok = true
				}
			}
			if !ok {
				return errors.New("请先为该账号和实例 ID 绑定端口")
			}
		}
		rows, e := b.applyKey(a[1], account, a[3], r, false)
		if e != nil {
			return e
		}
		if r.Action != "list" {
			if e = s.save(b); e != nil {
				return e
			}
		}
		return json.NewEncoder(out).Encode(rows)
	})
}
func (g *gateway) sshKeysHTTP(w http.ResponseWriter, r *http.Request, key string, p permit, id string) {
	var req registration
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 20000))
	d.DisallowUnknownFields()
	if d.Decode(&req) != nil || d.Decode(new(any)) != io.EOF || !slices.Contains([]string{"list", "add", "remove"}, req.Action) {
		deny(w, 400)
		return
	}
	var entries []publicEntry
	err := g.s.locked(func(b *book) error {
		name, k, ok := b.matchKey(key)
		if !ok || name != p.keyName || !slices.Contains(k.Scopes, "read") || g.s.token(b.Accounts[p.accountID]) != p.token {
			return deniedKeys
		}
		var e error
		entries, e = b.applyKey(name, p.accountID, id, req, true)
		if e != nil || req.Action == "list" {
			return e
		}
		return g.s.save(b)
	})
	if errors.Is(err, deniedKeys) {
		deny(w, 403)
		return
	}
	if err != nil {
		sendJSON(w, 409, map[string]string{"error": err.Error()})
		return
	}
	sendJSON(w, 200, entries)
}
