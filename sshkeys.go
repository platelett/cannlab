package main

import (
	"encoding/hex"
	"errors"
	"golang.org/x/crypto/ssh"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"
)

type userKey struct{ Label, Fingerprint, Serial string }
type publicEntry struct {
	Label       string `json:"label"`
	Fingerprint string `json:"fingerprint"`
}
type registration struct {
	User   string `json:"user"`
	Action string `json:"action"`
	Label  string `json:"label"`
	Public string `json:"public_key"`
}

var labelPattern = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")
var deniedKeys = errors.New("当前授权不允许管理该实例的 SSH 公钥")

func permitsInstance(ids []string, id string) bool { return len(ids) == 0 || slices.Contains(ids, id) }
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

func (g grant) permits(t target, n, scope string) bool {
	return time.Now().Before(g.Expires) && slices.Contains(g.IDs, t.Account) && permitsInstance(g.Instances, t.ID) && slices.Contains(g.Scopes, scope) && (slices.Contains(g.Users, n) || slices.Contains(g.Users, "*"))
}
func (s store) managePub(principal string, key string, t target, r registration) ([]publicEntry, error) {
	rows := []publicEntry{}
	e := s.locked(func(b *book) error {
		k := subject{t, r.User}
		p, ok := b.People[k]
		if !ok || !validLogin(r.User) {
			return deniedKeys
		}
		if key != "" {
			name, g, ok := b.matchKey(key)
			if !ok || name != principal || !g.permits(t, r.User, "ssh") || !slices.Contains(g.Scopes, "read") || r.Action != "list" && !slices.Contains(g.Scopes, "ssh-keys") {
				return deniedKeys
			}
		}
		switch r.Action {
		case "list":
		case "add":
			if !p.Enabled || !labelPattern.MatchString(r.Label) {
				return errors.New("用户已停用或公钥标签无效")
			}
			fp, e := publicFingerprint(r.Public)
			if e != nil {
				return e
			}
			duplicate := false
			for _, x := range p.Keys {
				if x.Label == r.Label && x.Fingerprint == fp {
					duplicate = true
					continue
				}
				if x.Label == r.Label || x.Fingerprint == fp {
					return errors.New("该用户存在重复标签或指纹")
				}
			}
			if !duplicate {
				p.Keys = append(p.Keys, userKey{r.Label, fp, hex.EncodeToString(generateBytes(16))})
			}
		case "remove":
			i := slices.IndexFunc(p.Keys, func(x userKey) bool { return x.Label == r.Label || x.Fingerprint == r.Label })
			if i < 0 {
				return errors.New("找不到此用户的公钥")
			}
			p.Keys = slices.Delete(p.Keys, i, i+1)
		default:
			return errors.New("未知操作")
		}
		if r.Action != "list" {
			b.People[k] = p
			if e := audit(b.tx.Tx, principal, "ssh-key."+r.Action, t, p.Name, "ok"); e != nil {
				return e
			}
			if e := s.save(b); e != nil {
				return e
			}
		}
		for _, x := range p.Keys {
			rows = append(rows, publicEntry{x.Label, x.Fingerprint})
		}
		return nil
	})
	return rows, e
}
func (g *gateway) sshKeysHTTP(w http.ResponseWriter, r *http.Request, key string, p permit, id string) {
	var req registration
	if !readJSON(w, r, &req) {
		return
	}
	entries, e := g.s.managePub(p.keyName, key, target{p.accountID, id}, req)
	if errors.Is(e, deniedKeys) {
		deny(w, 403)
		return
	}
	if e != nil {
		sendJSON(w, 409, map[string]string{"error": e.Error()})
		return
	}
	sendJSON(w, 200, entries)
}
