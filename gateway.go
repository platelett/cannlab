package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"slices"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type sshAccess struct {
	route                  binding
	token, name, bindingID string
}

func (s store) access(port int, user, fp string) (sshAccess, error) {
	var x sshAccess
	e := s.locked(func(b *book) error {
		v, ok := b.Ports[port]
		if ok && user == v.User && fp != "" {
			for name, g := range b.Keys {
				if !time.Now().Before(g.Expires) || !slices.Contains(g.IDs, v.Account) || !slices.Contains(g.Scopes, "ssh") || !permitsInstance(g.Instances, v.ID) {
					continue
				}
				for _, entry := range g.SSHKeys {
					if !entry.belongs(v.Account, v.ID) || entry.Fingerprint != fp || entry.Serial == "" {
						continue
					}
					if x.bindingID != "" {
						return errors.New("ambiguous SSH grant")
					}
					if t := s.token(b.Accounts[v.Account]); t != "" {
						x = sshAccess{v, t, name, entry.Serial}
					}
				}
			}
		}
		if x.bindingID != "" {
			return nil
		}
		return errors.New("SSH access denied")
	})
	return x, e
}
func (s store) serveSSH(port int, signer ssh.Signer, sock net.Conn) {
	defer sock.Close()
	_ = sock.SetDeadline(time.Now().Add(20 * time.Second))
	cfg := &ssh.ServerConfig{MaxAuthTries: 5, PublicKeyCallback: func(m ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		fp := ssh.FingerprintSHA256(k)
		x, e := s.access(port, m.User(), fp)
		if e != nil {
			return nil, e
		}
		return &ssh.Permissions{Extensions: map[string]string{"fp": fp, "binding": x.bindingID}}, nil
	}}
	cfg.AddHostKey(signer)
	down, channels, requests, e := ssh.NewServerConn(sock, cfg)
	if e != nil {
		return
	}
	defer down.Close()
	_ = sock.SetDeadline(time.Time{})
	fp := down.Permissions.Extensions["fp"]
	grant, e := s.access(port, down.User(), fp)
	if e != nil || grant.bindingID != down.Permissions.Extensions["binding"] {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Hour)
	defer cancel()
	go func() { <-ctx.Done(); sock.Close() }()
	go func() { _ = down.Wait(); cancel() }()
	go func() {
		for req := range requests {
			if req.WantReply {
				_ = req.Reply(req.Type == "keepalive@openssh.com", nil)
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(5 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fresh, e := s.access(port, down.User(), fp)
				if e != nil || fresh != grant {
					cancel()
					return
				}
			}
		}
	}()
	log.Printf("SSH key=%s port=%d instance=%s", grant.name, port, grant.route.ID)
	up, e := cloudSSH(ctx, grant)
	if e != nil {
		log.Printf("upstream port=%d: %v", port, e)
		return
	}
	defer up.Close()
	go func() { _ = up.Wait(); cancel() }()
	slots := make(chan struct{}, 32)
	for ch := range channels {
		if !allowedChannel(ch.ChannelType(), ch.ExtraData()) {
			_ = ch.Reject(ssh.Prohibited, "channel denied")
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); forwardChannel(ch, up) }()
		default:
			_ = ch.Reject(ssh.ResourceShortage, "channel limit")
		}
	}
}

var trustMu sync.Mutex

func cloudHost(host string, _ net.Addr, k ssh.PublicKey) error {
	trustMu.Lock()
	defer trustMu.Unlock()
	const path = "/trust/known_hosts"
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	verify, e := knownhosts.New(path)
	if e != nil {
		return e
	}
	e = verify(host, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, k)
	if e == nil {
		return nil
	}
	var changed *knownhosts.KeyError
	if !errors.As(e, &changed) || len(changed.Want) > 0 {
		return errors.New("instance host key mismatch")
	}
	_, e = fmt.Fprintln(f, knownhosts.Line([]string{knownhosts.Normalize(host)}, k))
	return e
}
func cloudSSH(ctx context.Context, access sshAccess) (ssh.Conn, error) {
	c := &client{token: access.token}
	rows, e := inventory(ctx, c)
	if e != nil {
		return nil, errors.New("inventory unavailable")
	}
	r, e := byID(rows, access.route.ID)
	if e != nil || r.user() != access.route.User || r.state() != "RUNNING" {
		return nil, errors.New("instance unavailable or stopped")
	}
	key, e := identityKey(ctx, c, r)
	if e != nil {
		return nil, errors.New("instance login unavailable")
	}
	signer, e := ssh.ParsePrivateKey(key)
	clear(key)
	if e != nil {
		return nil, errors.New("unsupported instance identity")
	}
	ws, extension, e := allocate(ctx, c, access.route.ID)
	if e != nil {
		return nil, e
	}
	a, b := net.Pipe()
	nonce := generateBytes(6)
	ch := channel{20000 + binary.BigEndian.Uint16(nonce)%30000, binary.BigEndian.Uint32(nonce[2:]), extension}
	go func() { _ = ch.relay(b, ws) }()
	go func() { <-ctx.Done(); a.Close(); ws.Close() }()
	cfg := &ssh.ClientConfig{User: r.user(), Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: cloudHost}
	_ = a.SetDeadline(time.Now().Add(25 * time.Second))
	conn, opening, reqs, e := ssh.NewClientConn(a, "cannlab-"+access.route.ID+":22", cfg)
	if e != nil {
		a.Close()
		return nil, fmt.Errorf("instance SSH handshake failed (%T)", e)
	}
	_ = a.SetDeadline(time.Time{})
	go ssh.DiscardRequests(reqs)
	go func() {
		for ch := range opening {
			_ = ch.Reject(ssh.Prohibited, "no inbound forwarding")
		}
	}()
	return conn, nil
}
func allowedChannel(kind string, data []byte) bool {
	if kind == "session" {
		return len(data) == 0
	}
	if kind != "direct-tcpip" {
		return false
	}
	var p struct {
		Host       string
		Port       uint32
		Source     string
		SourcePort uint32
	}
	if ssh.Unmarshal(data, &p) != nil || p.Port < 1 || p.Port > 65535 {
		return false
	}
	return p.Host == "localhost" || p.Host == "127.0.0.1" || p.Host == "::1"
}
func forwardChannel(open ssh.NewChannel, up ssh.Conn) {
	dst, back, e := up.OpenChannel(open.ChannelType(), open.ExtraData())
	if e != nil {
		_ = open.Reject(ssh.ConnectionFailed, "upstream unavailable")
		return
	}
	defer dst.Close()
	src, front, e := open.Accept()
	if e != nil {
		return
	}
	defer src.Close()
	go func() { _, _ = io.Copy(dst, src); _ = dst.CloseWrite() }()
	go func() {
		for req := range front {
			allowed := slices.Contains([]string{"exec", "pty-req", "window-change", "shell", "subsystem", "signal", "break", "env"}, req.Type)
			if req.Type == "subsystem" {
				var v struct{ Name string }
				allowed = ssh.Unmarshal(req.Payload, &v) == nil && v.Name == "sftp"
			}
			if req.Type == "env" {
				var v struct{ Name, Value string }
				allowed = ssh.Unmarshal(req.Payload, &v) == nil && (v.Name == "LANG" || v.Name == "TERM" || len(v.Name) > 3 && v.Name[:3] == "LC_")
			}
			var ok bool
			if allowed {
				ok, _ = dst.SendRequest(req.Type, req.WantReply, req.Payload)
			}
			if req.WantReply {
				_ = req.Reply(ok, nil)
			}
		}
	}()
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); _, _ = io.Copy(src, dst) }()
	go func() { defer wg.Done(); _, _ = io.Copy(src.Stderr(), dst.Stderr()) }()
	// Keep reading channel requests while data is in flight; send the exit
	// result only after both output streams are drained.
	var exit *ssh.Request
	for req := range back {
		if req.Type == "exit-status" || req.Type == "exit-signal" {
			exit = req
		}
		if req.WantReply {
			_ = req.Reply(false, nil)
		}
	}
	wg.Wait()
	if exit != nil {
		_, _ = src.SendRequest(exit.Type, false, exit.Payload)
	}
	_ = src.CloseWrite()
}
