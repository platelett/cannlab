package main

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"strings"
	"time"
)

//go:embed reconcile.py
var script string

func runProvision(ctx context.Context, up *ssh.Client, people []person) error {
	sess, e := up.NewSession()
	if e != nil {
		return errors.New("无法打开初始化会话")
	}
	defer sess.Close()
	raw, e := json.Marshal(people)
	if e != nil {
		return e
	}
	sess.Stdin = bytes.NewReader(raw)
	var stdout, stderr limited
	sess.Stdout = &stdout
	sess.Stderr = &stderr
	done := make(chan error, 1)
	go func() { done <- sess.Run("sudo -n -- /usr/bin/python3 -I -S -c " + shellArg(script)) }()
	select {
	case <-ctx.Done():
		return errors.New("同步超时")
	case e = <-done:
		if e != nil || strings.TrimSpace(stdout.String()) != "ready" {
			for _, safe := range []string{"UID/GID collision", "unmanaged user", "unexpected supplementary groups", "group collision", "home ownership mismatch", "NPU access denied", "unsafe home parent"} {
				if strings.Contains(stderr.String(), safe) {
					return errors.New(safe)
				}
			}
			return errors.New("同步失败，请检查管理账号 sudo、Python 3、账号工具和主目录权限")
		}
	}
	return nil
}
func (s store) reconcile(parent context.Context, t target, item instance, token string, up *ssh.Client) error {
	ctx, cancel := context.WithTimeout(parent, 50*time.Second)
	defer cancel()
	var people []person
	var rev int
	e := s.locked(func(b *book) error {
		if token == "" || s.token(b.Accounts[t.Account]) != token {
			return errLoggedOut
		}
		rev = b.Sync[t].Revision
		people = b.people(t)
		for _, p := range people {
			if p.Name == item.user() || !validLogin(p.Name) {
				return errors.New("保留用户名")
			}
		}
		return nil
	})
	if e != nil || len(people) == 0 {
		return e
	}
	if up == nil {
		up, e = cloudSSH(ctx, sshAccess{route: binding{t.Account, t.ID, item.user(), item.Name}, token: token})
		if e == nil {
			defer up.Close()
		}
	}
	if e == nil {
		e = runProvision(ctx, up, people)
	}
	result := syncState{Revision: rev, Checked: time.Now().Unix(), State: "ready"}
	if e != nil {
		result.State = "failed"
		result.Detail = e.Error()
	}
	saveErr := s.locked(func(b *book) error {
		if b.Sync[t].Revision != rev || s.token(b.Accounts[t.Account]) != token {
			return errors.New("同步期间目标状态变化，请重试")
		}
		b.Sync[t] = result
		if err := audit(b.tx.Tx, "system", "sync", t, "", result.State); err != nil {
			return err
		}
		return s.save(b)
	})
	if saveErr != nil {
		return saveErr
	}
	return e
}

// No untrusted text is evaluated before the switch to an unprivileged UID.
// Do not import the manager's environment, working directory or credentials.
func asUser(p person, command string, interactive bool) (string, error) {
	if !validLogin(p.Name) || !p.Enabled || p.UID < 2001 || p.UID > 2999 || p.UID != p.GID || strings.ContainsRune(command, 0) {
		return "", errors.New("无效用户会话")
	}
	home := "/home/" + p.Name
	shell := "exec /bin/bash -l"
	if !interactive {
		shell = "exec /bin/bash -c " + shellArg(command)
	}
	startup := fmt.Sprintf("test \"$(/usr/bin/id -u)\" = %d && test \"$(/usr/bin/id -g)\" = %d || exit 126; cd \"$HOME\" || exit 126; umask 077; ", p.UID, p.GID)
	return "sudo -n -H -u " + p.Name + " -- /usr/bin/env -i HOME=" + home + " USER=" + p.Name + " LOGNAME=" + p.Name + " SHELL=/bin/bash LANG=C.UTF-8 TERM=xterm-256color LD_LIBRARY_PATH=/usr/local/Ascend/driver/lib64/common:/usr/local/Ascend/driver/lib64/driver:/usr/local/Ascend/driver/lib64 PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin /bin/sh -c " + shellArg(startup+shell), nil
}
func rewrite(p person, req *ssh.Request) (string, []byte, bool) {
	var v struct{ Value string }
	switch req.Type {
	case "shell":
		if len(req.Payload) != 0 {
			return "", nil, false
		}
	case "exec":
		if ssh.Unmarshal(req.Payload, &v) != nil {
			return "", nil, false
		}
	case "subsystem":
		if ssh.Unmarshal(req.Payload, &v) != nil || v.Value != "sftp" {
			return "", nil, false
		}
		v.Value = "exec /usr/lib/openssh/sftp-server"
	case "pty-req", "window-change", "signal", "break":
		return req.Type, req.Payload, true
	default:
		return "", nil, false
	}
	cmd, e := asUser(p, v.Value, req.Type == "shell")
	if e != nil {
		return "", nil, false
	}
	v.Value = cmd
	return "exec", ssh.Marshal(v), true
}
