// Standalone remote client. Never reads GitCode credentials.
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/term"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
)

var api string
var domain string

const help = `cannlab v3.0.0
设置 CANNLAB_API_URL=https://gateway.example.com，可选 CANNLAB_SSH_HOST=ssh.example.com
cannlab auth login [--with-token]   登录 API Key，支持隐藏输入或管道
cannlab auth status                 列出该 Key 授权的账号
cannlab auth switch -u 用户名        切换默认账号
cannlab auth logout                 移除这台机器的 API Key
cannlab [-u 用户名] list [--json]
cannlab show 实例 [--json]
cannlab start 实例 | cannlab stop 实例
cannlab spec 实例 新名称 > stage.json
cannlab create [--apply] < stage.json
cannlab delete 实例 [--confirm 确认值]
cannlab user add|enable|disable|remove 实例 用户名
cannlab user list|sync 实例 [--json]
cannlab ssh 实例 [--user 用户名] [-- 命令 参数...]
cannlab ssh-config [实例]
cannlab ssh-key list 实例 用户名
cannlab ssh-key add 实例 用户名 文件.pub [标签]
cannlab ssh-key remove 实例 用户名 标签或指纹
cannlab exec 实例 --user 用户名 -- 命令 参数...
实例可用唯一名称或完整 ID。SSH 调用系统 OpenSSH，默认不自动开机。`

type client struct{ key, path, account string }
type grant struct{ Accounts, Scopes, Users []string }
type instance struct {
	ID, Name, Status, User, Desc string
	Users                        []string
	Port                         int `json:"ssh_port"`
}

func keyPath() (string, error) {
	if p := os.Getenv("CANNLAB_KEY_FILE"); p != "" {
		return p, nil
	}
	dir, e := os.UserHomeDir()
	if e != nil {
		return "", e
	}
	return filepath.Join(dir, ".config", "cannlab-remote", serverID(api), "client.key"), nil
}
func save(path, value string) error {
	dir := filepath.Dir(path)
	if e := os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	f, e := os.CreateTemp(dir, ".login-")
	if e != nil {
		return e
	}
	defer os.Remove(f.Name())
	_, e = f.WriteString(value + "\n")
	ce := f.Close()
	if e != nil {
		return e
	}
	if ce != nil {
		return ce
	}
	return os.Rename(f.Name(), path)
}
func readKey(path string) (string, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", errors.New("请先运行 cannlab auth login")
	}
	defer f.Close()
	stat, e := f.Stat()
	if e != nil || !stat.Mode().IsRegular() || runtime.GOOS != "windows" && stat.Mode()&0077 != 0 {
		return "", errors.New("API Key 文件需要是仅本人可读的普通文件")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 256))
	if e != nil {
		return "", e
	}
	return strings.TrimSpace(string(raw)), nil
}
func (c client) call(suffix string, data any, out any) error {
	method := "GET"
	var body bytes.Buffer
	if data != nil {
		method = "POST"
		if e := json.NewEncoder(&body).Encode(data); e != nil {
			return e
		}
	}
	if !strings.HasPrefix(c.key, "cl_") || len(c.key) != 46 {
		return errors.New("需要 CANNLab 网关 API Key，不要输入 GitCode Token")
	}
	req, e := http.NewRequest(method, api+suffix, &body)
	if e != nil {
		return e
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	if data != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	h := http.Client{Transport: &http.Transport{}, Timeout: 72 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := h.Do(req)
	if e != nil {
		return fmt.Errorf("请求失败，请检查连接和实例状态: %w", e)
	}
	defer resp.Body.Close()
	d := json.NewDecoder(io.LimitReader(resp.Body, 16<<20))
	if resp.StatusCode/100 != 2 {
		var errBody struct{ Error string }
		_ = d.Decode(&errBody)
		switch resp.StatusCode {
		case 401:
			return errors.New("API Key 无效、已撤销或已过期")
		case 403:
			return errors.New("当前 Key 没有执行此操作的权限")
		case 503:
			return errors.New("服务端账号需要重新登录")
		}
		return fmt.Errorf("HTTP %d %s", resp.StatusCode, errBody.Error)
	}
	if e = d.Decode(out); e != nil {
		return errors.New("网关响应格式错误")
	}
	return nil
}
func (c *client) accounts() (grant, error) {
	var g grant
	e := c.call("", nil, &g)
	if e != nil {
		return g, e
	}
	if c.account == "" {
		if b, e := os.ReadFile(c.path + ".account"); e == nil {
			c.account = strings.TrimSpace(string(b))
		}
		if c.account == "" && len(g.Accounts) == 1 {
			c.account = g.Accounts[0]
		}
	}
	if c.account != "" {
		for _, v := range g.Accounts {
			if strings.EqualFold(c.account, v) {
				c.account = v
				return g, nil
			}
		}
	}
	c.account = ""
	return g, nil
}
func (c *client) auth(a []string) error {
	if len(a) == 0 {
		return errors.New(help)
	}
	if a[0] == "logout" && len(a) == 1 {
		for _, p := range []string{c.path, c.path + ".account"} {
			if e := os.Remove(p); e != nil && !os.IsNotExist(e) {
				return e
			}
		}
		return nil
	}
	if a[0] == "login" {
		if len(a) > 2 || len(a) == 2 && a[1] != "--with-token" {
			return errors.New("请勿将 Key 写在命令中")
		}
		var raw []byte
		var e error
		if term.IsTerminal(int(os.Stdin.Fd())) {
			if len(a) > 1 {
				return errors.New("--with-token 需要管道输入")
			}
			fmt.Fprint(os.Stderr, "CANNLab API Key（隐藏输入）> ")
			raw, e = term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Fprintln(os.Stderr)
		} else {
			raw, e = io.ReadAll(io.LimitReader(os.Stdin, 256))
		}
		if e != nil {
			return e
		}
		c.key = strings.TrimSpace(string(raw))
		clear(raw)
	} else {
		var e error
		c.key, e = readKey(c.path)
		if e != nil {
			return e
		}
	}
	if a[0] == "switch" {
		if len(a) == 3 && (a[1] == "-u" || a[1] == "--user") {
			c.account = a[2]
		} else if len(a) == 2 {
			c.account = a[1]
		} else {
			return errors.New(help)
		}
		if c.account == "" {
			return errors.New("缺少用户名")
		}
	} else if a[0] != "login" && a[0] != "status" {
		return errors.New(help)
	}
	g, e := c.accounts()
	if e != nil {
		return e
	}
	if a[0] == "login" {
		if e = save(c.path, c.key); e != nil {
			return e
		}
		if c.account == "" && len(g.Accounts) == 1 {
			c.account = g.Accounts[0]
		}
	}
	if a[0] == "switch" && c.account == "" {
		return errors.New("该 Key 未授权此账号")
	}
	if a[0] == "switch" || a[0] == "login" {
		if e = save(c.path+".account", c.account); e != nil {
			return e
		}
	}
	for _, name := range g.Accounts {
		m := " "
		if name == c.account {
			m = "*"
		}
		fmt.Println(m, name)
	}
	fmt.Println("权限", strings.Join(g.Scopes, ", "))
	fmt.Println("Linux 用户", strings.Join(g.Users, ", "))
	return nil
}
func target(v instance) error {
	if v.Port < 2210 || v.Port > 2219 || !regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_.-]*$").MatchString(v.User) {
		return errors.New("该实例没有当前 API Key 可用的 SSH 绑定，请检查 ssh 权限、实例公钥和端口")
	}
	return nil
}
func printConfig(v instance) error {
	if e := target(v); e != nil {
		return e
	}
	fmt.Printf("Host cannlab-%d-%s\n    HostName %s\n    Port %d\n    User %s\n    ForwardAgent no\n\n", v.Port, v.User, domain, v.Port, v.User)
	return nil
}
func quote(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func safe(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}
func (c *client) run(a []string) error {
	if len(a) == 0 || a[0] == "help" || a[0] == "--help" {
		fmt.Println(help)
		return nil
	}
	if a[0] == "auth" {
		return c.auth(a[1:])
	}
	if a[0] == "-u" || a[0] == "--user" {
		if len(a) < 3 || a[1] == "" {
			return errors.New(help)
		}
		c.account = a[1]
		a = a[2:]
	}
	var e error
	c.key, e = readKey(c.path)
	if e != nil {
		return e
	}
	wanted := c.account
	if _, e = c.accounts(); e != nil {
		return e
	}
	if c.account == "" || wanted != "" && !strings.EqualFold(c.account, wanted) {
		return errors.New("请用 -u 明确指定授权账号")
	}
	root := "/" + url.PathEscape(c.account) + "/instances"
	op := a[0]
	args := a[1:]
	var message struct{ Message string }
	if op == "create" {
		if len(args) > 1 || len(args) == 1 && args[0] != "--apply" {
			return errors.New(help)
		}
		data, e := io.ReadAll(io.LimitReader(os.Stdin, 1048577))
		if e != nil || len(data) > 1048576 || !json.Valid(data) {
			return errors.New("请在标准输入提供有效的创建规格")
		}
		fmt.Fprintln(os.Stderr, "操作账号", c.account)
		if e = c.call(root, map[string]any{"stage": json.RawMessage(data), "apply": len(args) == 1}, &message); e != nil {
			return e
		}
		fmt.Print(message.Message)
		return nil
	}
	keyAction := ""
	if op == "ssh-key" || op == "user" {
		if len(args) < 2 {
			return errors.New(help)
		}
		keyAction = args[0]
		args = args[1:]
	}
	var rows []instance
	if e = c.call(root, nil, &rows); e != nil {
		return e
	}
	asJSON := false
	if (op == "list" || op == "show" || op == "status") && len(args) > 0 && args[len(args)-1] == "--json" {
		asJSON = true
		args = args[:len(args)-1]
	}
	if op == "ssh-config" && len(args) == 0 {
		for _, v := range rows {
			if v.Port != 0 {
				if e = allConfigs(v); e != nil {
					return e
				}
			}
		}
		return nil
	}
	var v instance
	if op != "list" {
		if len(args) == 0 {
			return errors.New(help)
		}
		var matches []instance
		for _, item := range rows {
			if item.ID == args[0] || strings.EqualFold(item.Name, args[0]) {
				matches = append(matches, item)
			}
		}
		if len(matches) != 1 {
			return errors.New("实例不存在或名称不唯一，请用完整 ID")
		}
		v = matches[0]
		rows = matches
		args = args[1:]
	}
	path := root + "/" + url.PathEscape(v.ID)
	switch op {
	case "list", "status", "show":
		if len(args) > 0 {
			return errors.New(help)
		}
		if asJSON {
			return json.NewEncoder(os.Stdout).Encode(rows)
		}
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "ACCOUNT\tID\tNAME\tSTATE\tSSH\tCOMPUTE")
		for _, v := range rows {
			addr := "-"
			if v.Port > 0 {
				addr = fmt.Sprintf("%s@%s:%d", strings.Join(v.Users, ","), domain, v.Port)
			}
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", c.account, safe(v.ID), safe(v.Name), safe(v.Status), safe(addr), safe(v.Desc))
		}
		return w.Flush()
	case "ssh-config":
		return allConfigs(v)
	case "user":
		return c.manageUsers(path, keyAction, args)
	case "ssh-key":
		return c.keyAction(path, keyAction, args)
	case "ssh", "exec":
		if len(args) >= 2 && args[0] == "--user" {
			v.User = args[1]
			args = args[2:]
		} else if len(v.Users) == 1 {
			v.User = v.Users[0]
		}
		if v.User == "" {
			return errors.New("请用 --user 指定 Linux 用户名")
		}
		if v.Status != "RUNNING" {
			return errors.New("实例未开机")
		}
		if len(args) > 0 && (len(args) < 2 || args[0] != "--") {
			return errors.New(help)
		}
		if op == "exec" {
			if len(args) < 2 {
				return errors.New(help)
			}
			var result struct {
				Exit           int
				Stdout, Stderr string
				Truncated      bool
			}
			if e = c.call(path+"/exec", map[string]any{"user": v.User, "argv": args[1:]}, &result); e != nil {
				return e
			}
			fmt.Print(result.Stdout)
			fmt.Fprint(os.Stderr, result.Stderr)
			if result.Truncated {
				fmt.Fprintln(os.Stderr, "输出已截断，请使用 ssh")
			}
			if result.Exit != 0 {
				return exitCode(result.Exit)
			}
			return nil
		}
		if !slices.Contains(v.Users, v.User) {
			return errors.New("该用户未绑定此实例的 SSH 端口和公钥")
		}
		if e = target(v); e != nil {
			return e
		}
		ids, e := c.identities(path, v)
		if e != nil {
			return e
		}
		sshArgs := []string{"-F", os.DevNull, "-o", "IdentitiesOnly=yes", "-o", "ControlMaster=no", "-o", "ControlPath=none", "-p", strconv.Itoa(v.Port), "-o", "ForwardAgent=no"}
		for _, id := range ids {
			sshArgs = append(sshArgs, "-i", id)
		}
		sshArgs = append(sshArgs, v.User+"@"+domain)
		if len(args) > 0 {
			for _, arg := range args[1:] {
				sshArgs = append(sshArgs, quote(arg))
			}
		}
		cmd := exec.Command("ssh", sshArgs...)
		cmd.Stdin = os.Stdin
		cmd.Stdout = os.Stdout
		cmd.Stderr = os.Stderr
		return cmd.Run()
	case "spec":
		if len(args) != 1 {
			return errors.New(help)
		}
		var result json.RawMessage
		if e = c.call(path+"/spec", map[string]string{"name": args[0]}, &result); e != nil {
			return e
		}
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(result)
	case "delete":
		confirm := ""
		if len(args) == 2 && args[0] == "--confirm" {
			confirm = args[1]
		} else if len(args) != 0 {
			return errors.New(help)
		}
		fmt.Fprintln(os.Stderr, "操作账号", c.account)
		if e = c.call(path+"/delete", map[string]string{"confirm": confirm}, &message); e != nil {
			return e
		}
		fmt.Print(message.Message)
		return nil
	case "start", "stop":
		if len(args) > 0 {
			return errors.New(help)
		}
		fmt.Fprintln(os.Stderr, "操作账号", c.account, "实例", safe(v.Name), v.ID)
		req, e := http.NewRequest("POST", api+path+"/"+op, nil)
		if e != nil {
			return e
		}
		req.Header.Set("Authorization", "Bearer "+c.key)
		h := http.Client{Transport: &http.Transport{}, Timeout: 65 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		resp, e := h.Do(req)
		if e != nil {
			return e
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			return fmt.Errorf("HTTP %d，请查询状态后再操作", resp.StatusCode)
		}
		goal := "RUNNING"
		if op == "stop" {
			goal = "STOPPED"
		}
		for i := 0; i < 60; i++ {
			if e = c.call(path, nil, &v); e != nil {
				return e
			}
			if v.Status == goal {
				fmt.Println(safe(v.Name), goal)
				return nil
			}
			if v.Status == "FAILED" || v.Status == "EXCEPTION" {
				return errors.New(v.Status)
			}
			time.Sleep(5 * time.Second)
		}
		return errors.New("等待超时，请用 show 核实")
	}
	return errors.New(help)
}

type exitCode int

func (e exitCode) Error() string { return "remote exit" }
func main() {
	args := os.Args[1:]
	if len(args) == 0 || args[0] == "help" || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(help)
		return
	}
	if args[0] == "version" || args[0] == "--version" {
		fmt.Println("cannlab v3.0.0")
		return
	}
	var e error
	api, domain, e = endpoints(os.Getenv("CANNLAB_API_URL"), os.Getenv("CANNLAB_SSH_HOST"))
	if e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(2)
	}
	path, e := keyPath()
	if e == nil {
		c := client{path: path}
		e = c.run(os.Args[1:])
	}
	if e != nil {
		if x, ok := e.(exitCode); ok {
			os.Exit(int(x))
		}
		var x *exec.ExitError
		if errors.As(e, &x) && x.ExitCode() > 0 {
			os.Exit(x.ExitCode())
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
