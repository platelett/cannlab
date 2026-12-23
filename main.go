package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"text/tabwriter"
	"time"
)

const origin = "https://dev.gitcode.com"
const prefix = "/api/v1/proxy/"
const service = "/DevContainerService/open-api-inner/v1/devenv"
const base = prefix + "vscode" + service

type scalar string

func (s *scalar) UnmarshalJSON(raw []byte) error {
	if string(raw) == "null" {
		*s = ""
		return nil
	}
	var v string
	if json.Unmarshal(raw, &v) == nil {
		*s = scalar(v)
		return nil
	}
	var num json.Number
	if json.Unmarshal(raw, &num) != nil {
		return errors.New("字段类型异常")
	}
	*s = scalar(num.String())
	return nil
}

type client struct {
	allowedInstances []string
	token            string
	transport        http.RoundTripper
}

func (c *client) Do(ctx context.Context, method, path string, q url.Values, body, out any) error {
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return err
		}
	}
	endpoint := origin + path
	if len(q) > 0 {
		endpoint += "?" + q.Encode()
	}
	req, e := http.NewRequestWithContext(ctx, method, endpoint, &buf)
	if e != nil {
		return errors.New("请求参数错误")
	}
	req.Header.Set("access-token", c.token)
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	h := http.Client{Timeout: 20 * time.Second, Transport: c.transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, e := h.Do(req)
	if e != nil {
		return fmt.Errorf("GitCode 服务连接失败 (%T)", e)
	}
	defer resp.Body.Close()
	if resp.StatusCode == 401 || resp.StatusCode == 403 {
		return errors.New("GitCode 未授权，请检查账号权限或重新登录")
	}
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("GitCode HTTP %d", resp.StatusCode)
	}
	var d struct {
		Code   scalar `json:"error_code"`
		Result json.RawMessage
	}
	if json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&d) != nil {
		return errors.New("CANNLab 返回格式异常")
	}
	if d.Code != "0000" && d.Code != "0" {
		return fmt.Errorf("CANNLab 拒绝了请求，错误码 %.48q", d.Code)
	}
	if out != nil && (string(d.Result) == "null" || json.Unmarshal(d.Result, out) != nil) {
		return errors.New("缺少有效的 result")
	}
	return nil
}
func statusName(n int) string {
	names := []string{"PENDING", "CREATING", "RUNNING", "BOOTING", "STOPPED", "STOPPING", "DELETING", "ARCHIVING", "RESTARTING", "EXCEPTION"}
	if n == -1 {
		return "FAILED"
	}
	if n < 0 || n >= len(names) {
		return "UNKNOWN"
	}
	return names[n]
}
func (r instance) state() string {
	if r.Status == nil {
		return "UNKNOWN"
	}
	return statusName(*r.Status)
}
func (r instance) user() string {
	if r.Username != "" {
		return r.Username
	}
	var s struct{ Username string }
	var content string
	if json.Unmarshal(r.Content, &content) == nil {
		r.Content = json.RawMessage(content)
	}
	_ = json.Unmarshal(r.Content, &s)
	return s.Username
}
func find(rows []instance, s string) (instance, error) {
	var found []instance
	for _, r := range rows {
		if string(r.ID) == s || string(r.Stage) == s || strings.EqualFold(r.Name, s) {
			found = append(found, r)
		}
	}
	if len(found) != 1 || s == "" {
		return instance{}, errors.New("未匹配到唯一实例，请检查 list 的完整 ID")
	}
	return found[0], nil
}
func report(rows []instance, asJSON bool) error {
	var data = []map[string]any{}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	if !asJSON {
		fmt.Fprintln(w, "ID\tNAME\tSTATE\tUSER\tCOMPUTE")
	}
	for _, r := range rows {
		if asJSON {
			data = append(data, map[string]any{"id": r.ID, "devstage_id": r.Stage, "name": r.Name, "status": r.Status, "status_name": r.state(), "username": r.user(), "desc": r.Desc, "pair_id": r.Pair})
		} else {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", r.ID, clean(r.Name), r.state(), clean(r.user()), clean(r.Desc))
		}
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(data)
	}
	return w.Flush()
}
func clean(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return ' '
		}
		return r
	}, s)
}
func main() {
	if e := run(context.Background(), os.Args[1:]); e != nil {
		var child *exec.ExitError
		if errors.As(e, &child) && child.ExitCode() > 0 {
			os.Exit(child.ExitCode())
		}
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
func run(ctx context.Context, a []string) error {
	if len(a) == 0 {
		return errors.New("请用宿主机 ./lab help 查看操作")
	}
	user := ""
	if a[0] == "-u" || a[0] == "--user" {
		if len(a) < 3 || a[1] == "" {
			return errors.New("用法: -u 用户名 操作")
		}
		user = a[1]
		a = a[2:]
	}
	op := a[0]
	switch op {
	case "audit":
		return localAuth.history(os.Stdout)
	case "port":
		return localAuth.portCommand(ctx, a[1:], os.Stdout)
	case "key":
		return localAuth.keyCommand(a[1:], os.Stdout)
	case "api":
		return localAuth.apiCommand(a[1:])
	case "version":
		fmt.Println("cannlab v3.0.0")
		return nil
	case "login", "logout", "ready", "auth":
		if user != "" {
			return errors.New("请将 -u 放在 auth 子命令后")
		}
		return localAuth.command(ctx, a)
	}
	token, name, e := localAuth.selectToken(user)
	if e != nil {
		return e
	}
	cl := &client{token: token}
	if op == "create" || op == "delete" || op == "start" || op == "stop" {
		fmt.Fprintln(os.Stderr, "操作账号", name)
	}
	if op == "spec" || op == "create" || op == "delete" {
		return manage(ctx, cl, os.Stdin, os.Stdout, a)
	}
	rows, e := inventory(ctx, cl)
	if e != nil {
		return e
	}
	if op == "list" {
		if len(a) > 2 || len(a) == 2 && a[1] != "--json" {
			return errors.New("用法: list [--json]")
		}
		return report(rows, len(a) == 2)
	}
	if len(a) < 2 {
		return errors.New("缺少实例名或 ID")
	}
	if op == "user" || op == "ssh-key" {
		if len(a) < 3 {
			return errors.New("缺少实例名")
		}
		r, e := find(rows, a[2])
		if e != nil {
			return e
		}
		return localAuth.localUser(ctx, name, r, op, a[1:])
	}
	r, e := find(rows, a[1])
	if e != nil {
		return e
	}
	switch op {
	case "show", "status":
		if len(a) > 3 || len(a) == 3 && a[2] != "--json" {
			return errors.New("用法: show ID [--json]")
		}
		return report([]instance{r}, len(a) == 3)
	case "start", "stop":
		if len(a) != 2 {
			return errors.New("开关机只接受单个目标")
		}
		if e = power(ctx, cl, r, op, 4*time.Second); e != nil {
			return e
		}
		var t target
		e = localAuth.locked(func(b *book) error { id, err := b.lookup(name); t = target{id, string(r.ID)}; return err })
		if e != nil {
			return e
		}
		if op == "stop" {
			localAuth.markBoot(t)
			return nil
		}
		return localAuth.reconcile(ctx, t, r, token, nil)
	case "ssh", "exec":
		return errors.New("普通用户请使用远端 CLI。管理会话仅允许本机显式 admin-ssh")
	case "admin-ssh":
		if r.state() != "RUNNING" || len(a) != 2 {
			return errors.New("admin-ssh 仅支持已开机的单个实例")
		}
		localAuth.record("local", "admin-ssh", target{ID: string(r.ID)}, r.user(), "request")
		return connect(ctx, cl, r, nil)
	}
	return errors.New("未知命令")
}
func power(ctx context.Context, cl *client, r instance, op string, interval time.Duration) error {
	goal := "RUNNING"
	from := "STOPPED"
	if op == "stop" {
		goal, from = from, goal
	}
	if r.state() == goal {
		return report([]instance{r}, false)
	}
	if r.state() != from && !(op == "stop" && r.state() == "EXCEPTION") {
		return fmt.Errorf("当前状态 %s 不适用 %s", r.state(), op)
	}
	if e := cl.Do(ctx, "POST", base+"/instances/"+op, nil, map[string]string{"devEnvId": string(r.ID), "source": "vscode"}, nil); e != nil {
		return fmt.Errorf("请查询状态后再操作: %w", e)
	}
	fmt.Fprintln(os.Stderr, "请求已提交，等待", goal)
	deadline := time.Now().Add(5 * time.Minute)
	for time.Now().Before(deadline) {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(interval):
		}
		rows, e := inventory(ctx, cl)
		if e != nil {
			return e
		}
		v, e := byID(rows, string(r.ID))
		if e != nil {
			return e
		}
		if v.state() == goal {
			return report([]instance{v}, false)
		}
		if v.state() == "FAILED" || v.state() == "EXCEPTION" {
			return fmt.Errorf("当前状态 %s", v.state())
		}
	}
	return errors.New("等待超时，请执行 show 确认状态")
}
