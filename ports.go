package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"log"
	"net"
	"os"
	"regexp"
	"strconv"
	"time"
)

type binding struct{ Account, ID, User, Name string }

const portHelp = `port bind 2210 账号 实例名或ID
port list
port config
port unbind 2210 完整实例ID
port hostkey`

var validUser = regexp.MustCompile("^[A-Za-z_][A-Za-z0-9_.-]*$")

func (s store) portCommand(ctx context.Context, a []string, out io.Writer) error {
	if len(a) == 0 || a[0] == "help" {
		fmt.Fprintln(out, portHelp)
		return nil
	}
	if a[0] == "hostkey" {
		k, e := hostSigner(false)
		if e != nil {
			return e
		}
		_, e = out.Write(ssh.MarshalAuthorizedKey(k.PublicKey()))
		return e
	}
	if a[0] == "list" || a[0] == "config" {
		return s.locked(func(b *book) error {
			for port := 2210; port <= 2219; port++ {
				v, ok := b.Ports[port]
				if !ok {
					continue
				}
				if a[0] == "config" {
					for _, u := range b.people(target{v.Account, v.ID}) {
						if u.Enabled {
							fmt.Fprintf(out, "Host cannlab-%d-%s\n    HostName %s\n    Port %d\n    User %s\n    ForwardAgent no\n\n", port, u.Name, publicSSHHost(), port, u.Name)
						}
					}
				} else {
					fmt.Fprintln(out, port, b.Accounts[v.Account].Login, clean(v.Name), v.ID)
				}
			}
			return nil
		})
	}
	if len(a) < 3 {
		return errors.New(portHelp)
	}
	port, e := strconv.Atoi(a[1])
	if e != nil || port < 2210 || port > 2219 {
		return errors.New(portHelp)
	}
	if a[0] == "unbind" && len(a) == 3 {
		return s.locked(func(b *book) error {
			if b.Ports[port].ID == "" || b.Ports[port].ID != a[2] {
				return errors.New("目标 ID 不一致")
			}
			delete(b.Ports, port)
			return s.save(b)
		})
	}
	if a[0] != "bind" || len(a) != 4 || a[2] == "" {
		return errors.New(portHelp)
	}
	token, _, e := s.selectToken(a[2])
	if e != nil {
		return e
	}
	rows, e := inventory(ctx, &client{token: token, transport: s.transport})
	if e != nil {
		return e
	}
	r, e := find(rows, a[3])
	if e != nil {
		return e
	}
	if !validUser.MatchString(r.user()) {
		return errors.New("云实例缺少有效登录用户名")
	}
	return s.locked(func(b *book) error {
		id, e := b.lookup(a[2])
		if e != nil || s.token(b.Accounts[id]) != token {
			return errors.New("登录状态已变化")
		}
		if b.Ports == nil {
			b.Ports = map[int]binding{}
		}
		v := binding{id, string(r.ID), r.user(), r.Name}
		for n, x := range b.Ports {
			if n == port && v != x {
				return errors.New("端口已绑定其他实例，请先核实并解除旧映射")
			}
			if n != port && x.Account == id && x.ID == v.ID {
				return errors.New("该实例已有端口")
			}
		}
		b.Ports[port] = v
		if e = s.save(b); e != nil {
			return e
		}
		fmt.Fprintf(out, "已绑定 %s:%d，使用已同步的普通用户登录\n", publicSSHHost(), port)
		return nil
	})
}
func hostSigner(create bool) (ssh.Signer, error) {
	const path = "/auth/gateway_ed25519"
	raw, e := os.ReadFile(path)
	if os.IsNotExist(e) && create {
		_, key, e := ed25519.GenerateKey(rand.Reader)
		if e != nil {
			return nil, e
		}
		block, e := ssh.MarshalPrivateKey(key, "cannlab gateway")
		if e != nil {
			return nil, e
		}
		data := pem.EncodeToMemory(block)
		f, e := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if e != nil {
			return nil, e
		}
		_, e = f.Write(data)
		ce := f.Close()
		if e != nil {
			return nil, e
		}
		if ce != nil {
			return nil, ce
		}
		return ssh.NewSignerFromKey(key)
	}
	if e != nil {
		return nil, e
	}
	return ssh.ParsePrivateKey(raw)
}
func (s store) watchPorts() error {
	signer, e := hostSigner(true)
	if e != nil {
		return e
	}
	go func() {
		listeners := map[int]net.Listener{}
		slots := make(chan struct{}, 32)
		for {
			var targets map[int]binding
			_ = s.locked(func(b *book) error { targets = b.Ports; return nil })
			for n, l := range listeners {
				if _, ok := targets[n]; !ok {
					l.Close()
					delete(listeners, n)
				}
			}
			for port := range targets {
				if port < 2210 || port > 2219 || listeners[port] != nil {
					continue
				}
				l, e := net.Listen("tcp4", fmt.Sprintf(":%d", port))
				if e != nil {
					log.Printf("cannot listen on %d", port)
					continue
				}
				listeners[port] = l
				go func() {
					for {
						sock, e := l.Accept()
						if e != nil {
							return
						}
						select {
						case slots <- struct{}{}:
							go func() { defer func() { <-slots }(); s.serveSSH(port, signer, sock) }()
						default:
							sock.Close()
						}
					}
				}()
			}
			time.Sleep(2 * time.Second)
		}
	}()
	return nil
}

func publicSSHHost() string {
	h := os.Getenv("CANNLAB_SSH_HOST")
	if regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]*$").MatchString(h) {
		return h
	}
	return "localhost"
}
