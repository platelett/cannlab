package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
	"unicode"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type store struct {
	dir, tmp  string
	transport http.RoundTripper
}

var localAuth = store{dir: "/auth", tmp: "/home/lab"}

type account struct {
	Login string
	Saved string `json:",omitempty"`
	Temp  string `json:",omitempty"`
	Host  bool   `json:",omitempty"`
}
type book struct {
	Ports    map[int]binding
	Keys     map[string]grant
	Active   string
	Accounts map[string]account
}
type identity struct {
	ID    scalar
	Login string
}

var errLoggedOut = errors.New("未登录。请执行 cannlab auth login 或 ./lab auth login")

const loginHelp = "用法: auth login [--with-token] [--persist]。请勿把 Token 放在参数中"

func (s store) profile(ctx context.Context, token string) (identity, error) {
	var p identity
	h := http.Client{Transport: s.transport, Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, e := http.NewRequestWithContext(ctx, "GET", "https://api.gitcode.com/api/v5/user", nil)
	if e != nil {
		return p, e
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, e := h.Do(req)
	if e != nil {
		return p, errors.New("连接 GitCode 账号服务失败")
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return p, fmt.Errorf("GitCode 身份验证失败，HTTP %d", resp.StatusCode)
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&p) != nil || !safeID.MatchString(string(p.ID)) || p.Login == "" || strings.IndexFunc(p.Login, func(r rune) bool { return !unicode.IsPrint(r) || unicode.IsSpace(r) }) >= 0 {
		return p, errors.New("GitCode 未返回有效的用户 ID 和登录名")
	}
	return p, nil
}
func (s store) verify(ctx context.Context, token string) (identity, error) {
	p, e := s.profile(ctx, token)
	if e != nil {
		return p, e
	}
	if _, e = inventory(ctx, &client{token: token, transport: s.transport}); e != nil {
		return p, fmt.Errorf("CANNLab 访问验证失败: %w", e)
	}
	return p, nil
}

// Serialise updates across separate docker exec processes. Network operations
// run outside the lock. A command takes a single account snapshot.
func (s store) locked(fn func(*book) error) error {
	dir, e := os.Open(s.dir)
	if e != nil {
		return e
	}
	defer dir.Close()
	if e = unix.Flock(int(dir.Fd()), unix.LOCK_EX); e != nil {
		return e
	}
	var b book
	raw, e := os.ReadFile(filepath.Join(s.dir, "accounts.json"))
	if e == nil {
		if json.Unmarshal(raw, &b) != nil || b.Accounts == nil {
			return errors.New("无法读取账号索引，已停止操作")
		}
	} else if !os.IsNotExist(e) {
		return e
	}
	return fn(&b)
}
func (s store) save(b *book) error {
	data, e := json.Marshal(b)
	if e != nil {
		return e
	}
	f, e := os.CreateTemp(s.dir, ".accounts-*")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.Write(data)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), filepath.Join(s.dir, "accounts.json"))
}
func (s store) temporary(a account) string {
	if !strings.HasPrefix(a.Temp, ".login-") || filepath.Base(a.Temp) != a.Temp {
		return ""
	}
	return filepath.Join(s.tmp, a.Temp)
}
func (s store) token(a account) string {
	if a.Saved != "" {
		return a.Saved
	}
	path := s.temporary(a)
	if path == "" {
		return ""
	}
	b, e := os.ReadFile(path)
	if e != nil {
		return ""
	}
	return string(b)
}
func (s store) eraseTemp(a account) error {
	if path := s.temporary(a); path != "" {
		if e := os.Remove(path); e != nil && !os.IsNotExist(e) {
			return e
		}
	}
	return nil
}
func (b *book) lookup(user string) (string, error) {
	if user == "" {
		if _, ok := b.Accounts[b.Active]; ok {
			return b.Active, nil
		}
		return "", errLoggedOut
	}
	for id, a := range b.Accounts {
		if strings.EqualFold(a.Login, user) {
			return id, nil
		}
	}
	return "", errors.New("未找到该账号，请先执行 auth status")
}
func (s store) selectToken(user string) (string, string, error) {
	var token, name string
	e := s.locked(func(b *book) error {
		id, e := b.lookup(user)
		if e != nil {
			return e
		}
		a := b.Accounts[id]
		name = a.Login
		token = s.token(a)
		if token == "" {
			return fmt.Errorf("账号 %s 的临时凭证已清除，请重新登录或切换账号", name)
		}
		return nil
	})
	return token, name, e
}
func (s store) add(ctx context.Context, token string, persist, host, auto bool) (string, error) {
	if len(token) == 0 || len(token) > 8192 || strings.IndexFunc(token, func(r rune) bool { return r < 33 || r > 126 }) >= 0 {
		return "", errors.New("Token 为空、过长或含有无效字符")
	}
	p, e := s.verify(ctx, token)
	if e != nil {
		return "", e
	}
	id := string(p.ID)
	e = s.locked(func(b *book) error {
		if auto && b.Accounts != nil && (b.Active != id || !b.Accounts[id].Host || s.token(b.Accounts[id]) != "") {
			return errors.New("宿主机账号或容器登录状态已变化，请显式登录")
		}
		if b.Accounts == nil {
			b.Accounts = map[string]account{}
		}
		for other, a := range b.Accounts {
			if other != id && strings.EqualFold(a.Login, p.Login) {
				return errors.New("同名账号的 GitCode ID 已变化，请先核对账号")
			}
		}
		old := b.Accounts[id]
		a := account{Login: p.Login, Host: host}
		if persist {
			a.Saved = token
		} else {
			f, e := os.CreateTemp(s.tmp, ".login-*")
			if e != nil {
				return e
			}
			a.Temp = filepath.Base(f.Name())
			_, e = f.WriteString(token)
			ce := f.Close()
			if e != nil || ce != nil {
				_ = s.eraseTemp(a)
				return errors.New("无法保存临时 Token")
			}
		}
		b.Accounts[id] = a
		b.Active = id
		if e := s.save(b); e != nil {
			_ = s.eraseTemp(a)
			return e
		}
		return s.eraseTemp(old)
	})
	return p.Login, e
}
func (s store) change(user string, logout bool) (string, error) {
	var name string
	e := s.locked(func(b *book) error {
		if !logout && user == "" {
			for id, a := range b.Accounts {
				if id == b.Active || s.token(a) == "" {
					continue
				}
				if user != "" {
					return errors.New("请用 auth switch -u 用户名 指定目标")
				}
				user = a.Login
			}
			if user == "" {
				return errors.New("没有可切换的其他已登录账号")
			}
		}
		id, e := b.lookup(user)
		if e != nil {
			return e
		}
		a := b.Accounts[id]
		name = a.Login
		if logout {
			delete(b.Accounts, id)
			b.dropAccess(id)
			if b.Active == id {
				b.Active = ""
			}
			if e := s.save(b); e != nil {
				return e
			}
			return s.eraseTemp(a)
		}
		if s.token(a) == "" {
			return errors.New("该账号的临时凭证已清除，请重新登录")
		}
		b.Active = id
		return s.save(b)
	})
	return name, e
}

type accountView struct {
	Login   string `json:"login"`
	Active  bool   `json:"active"`
	Storage string `json:"storage"`
	Status  string `json:"status"`
}

func (s store) status(ctx context.Context, out io.Writer, asJSON, check bool) error {
	rows := []accountView{}
	type checkInfo struct{ id, token string }
	checks := map[string]checkInfo{}
	e := s.locked(func(b *book) error {
		for id, a := range b.Accounts {
			row := accountView{a.Login, id == b.Active, "tmpfs", "loaded"}
			if a.Saved != "" {
				row.Storage = "volume"
			} else if a.Host {
				row.Storage = "gitcode-cli"
			}
			token := s.token(a)
			if token == "" {
				row.Status = "login-required"
			} else if check {
				checks[a.Login] = checkInfo{id, token}
			}
			rows = append(rows, row)
		}
		return nil
	})
	if e != nil {
		return e
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].Login < rows[j].Login })
	failed := false
	for i, row := range rows {
		if v, ok := checks[row.Login]; ok {
			p, e := s.verify(ctx, v.token)
			if e != nil || string(p.ID) != v.id || p.Login != row.Login {
				rows[i].Status = "check-failed"
				failed = true
			} else {
				rows[i].Status = "verified"
			}
		} else if check {
			failed = true
		}
	}
	if asJSON {
		if e = json.NewEncoder(out).Encode(rows); e != nil {
			return e
		}
	} else {
		if len(rows) == 0 {
			fmt.Fprintln(out, "尚未登录，请执行 auth login")
		}
		for _, row := range rows {
			marker := " "
			if row.Active {
				marker = "*"
			}
			fmt.Fprintf(out, "%s %s  %s  %s\n", marker, row.Login, row.Storage, row.Status)
		}
	}
	if failed {
		return errors.New("部分账号未通过验证，请核对网络或重新登录")
	}
	return nil
}
func readLogin(pipe bool) (string, error) {
	if term.IsTerminal(int(os.Stdin.Fd())) {
		if pipe {
			return "", errors.New("--with-token 需要从标准输入管道读取")
		}
		fmt.Fprint(os.Stderr, "GitCode Token（隐藏输入）> ")
		raw, e := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if e != nil {
			return "", errors.New("未能读取 Token")
		}
		defer clear(raw)
		return string(raw), nil
	}
	raw, e := io.ReadAll(io.LimitReader(os.Stdin, 8195))
	defer clear(raw)
	if e != nil || len(raw) > 8194 {
		return "", errors.New("读取 Token 失败")
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r"), nil
}
func (s store) command(ctx context.Context, a []string) error {
	if a[0] == "auth" {
		a = a[1:]
	}
	if len(a) == 0 {
		return errors.New("用法: auth login | status | switch | logout")
	}
	args := a[1:]
	switch a[0] {
	case "login":
		var pipe, persist, host, auto bool
		for _, flag := range args {
			switch flag {
			case "--token":
			case "--with-token", "--token-stdin":
				pipe = true
			case "--persist":
				persist = true
			case "--from-cli", "--auto-cli":
				pipe = true
				host = true
				auto = flag == "--auto-cli"
			default:
				return errors.New(loginHelp)
			}
		}
		if persist {
			fmt.Fprintln(os.Stderr, "--persist 会将 Token 明文保存在本机 Docker 卷中。")
		}
		token, e := readLogin(pipe)
		if e != nil {
			return e
		}
		login, e := s.add(ctx, token, persist, host, auto)
		if e != nil {
			return e
		}
		if !auto {
			fmt.Fprintln(os.Stdout, "当前账号", login)
		}
		return nil
	case "ready":
		return s.locked(func(b *book) error {
			a := b.Accounts[b.Active]
			if b.Accounts == nil || a.Host && s.token(a) == "" {
				fmt.Println("auto")
			} else {
				fmt.Println("local")
			}
			return nil
		})
	case "status", "list":
		var check, asJSON bool
		for _, f := range args {
			switch f {
			case "--check":
				check = true
			case "--json":
				asJSON = true
			default:
				return errors.New("用法: auth status [--check] [--json]")
			}
		}
		return s.status(ctx, os.Stdout, asJSON, check)
	case "switch", "logout":
		user := ""
		if len(args) == 2 && (args[0] == "-u" || args[0] == "--user") && args[1] != "" {
			user = args[1]
		} else if len(args) == 1 && !strings.HasPrefix(args[0], "-") && args[0] != "" {
			user = args[0]
		} else if len(args) != 0 {
			return errors.New("请用 -u 用户名 指定账号")
		}
		logout := a[0] == "logout"
		name, e := s.change(user, logout)
		if e != nil {
			return e
		}
		if logout {
			fmt.Println("已从容器退出", name)
		} else {
			fmt.Println("当前账号", name)
		}
		return nil
	}
	return errors.New("未知账号操作")
}
