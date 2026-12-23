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
	"sort"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

type sshAccess struct {
	route                         binding
	token, name, bindingID, linux string
	uid                           int
}

func (x sshAccess) person() person {
	return person{Name: x.linux, UID: x.uid, GID: x.uid, Enabled: true}
}
func (s store) access(port int, user, fp string) (sshAccess, error) {
	var x sshAccess
	e := s.locked(func(b *book) error {
		v, ok := b.Ports[port]
		t := target{v.Account, v.ID}
		p := b.People[subject{t, user}]
		if ok && p.Enabled && validLogin(user) && user != v.User && b.Sync[t].State == "ready" && fp != "" {
			var allowed []string
			for name, g := range b.Keys {
				if g.permits(t, user, "ssh") {
					allowed = append(allowed, name)
				}
			}
			sort.Strings(allowed)
			if len(allowed) > 0 {
				for _, entry := range p.Keys {
					if entry.Fingerprint == fp && entry.Serial != "" {
						token := s.token(b.Accounts[v.Account])
						if token != "" {
							x = sshAccess{v, token, allowed[0], entry.Serial, user, p.UID}
							return nil
						}
					}
				}
			}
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
				if e != nil || fresh.route != grant.route || fresh.bindingID != grant.bindingID || fresh.token != grant.token || fresh.uid != grant.uid {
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
	t := target{grant.route.Account, grant.route.ID}
	if e := s.reconcile(ctx, t, instance{Username: grant.route.User}, grant.token, up); e != nil {
		log.Printf("sync port=%d: %v", port, e)
		return
	}
	if fresh, e := s.access(port, down.User(), fp); e != nil || fresh != grant {
		return
	}
	s.record(grant.name, "ssh.open", t, grant.linux, "ok")
	defer s.record(grant.name, "ssh.close", t, grant.linux, "closed")
	go func() { _ = up.Wait(); cancel() }()
	slots := make(chan struct{}, 32)
	for ch := range channels {
		if !allowedChannel(ch.ChannelType(), ch.ExtraData()) {
			_ = ch.Reject(ssh.Prohibited, "channel denied")
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() { defer func() { <-slots }(); forwardChannel(ch, up, grant.person()) }()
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
func cloudSSH(ctx context.Context, access sshAccess) (*ssh.Client, error) {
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
	// Prefer the algorithm already pinned by the OpenSSH administrator client.
	algorithms := []string{ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	alias := "cannlab-" + access.route.ID + ":22"
	if verify, err := knownhosts.New("/trust/known_hosts"); err == nil {
		var mismatch *knownhosts.KeyError
		if errors.As(verify(alias, &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 22}, signer.PublicKey()), &mismatch) && len(mismatch.Want) > 0 {
			var preferred []string
			for _, stored := range mismatch.Want {
				for _, alg := range algorithms {
					if stored.Key.Type() == alg || stored.Key.Type() == ssh.KeyAlgoRSA && (alg == ssh.KeyAlgoRSASHA512 || alg == ssh.KeyAlgoRSASHA256) {
						preferred = append(preferred, alg)
					}
				}
			}
			if len(preferred) > 0 {
				algorithms = preferred
			}
		}
	}
	cfg := &ssh.ClientConfig{HostKeyAlgorithms: algorithms, User: r.user(), Auth: []ssh.AuthMethod{ssh.PublicKeys(signer)}, HostKeyCallback: cloudHost}
	_ = a.SetDeadline(time.Now().Add(25 * time.Second))
	conn, opening, reqs, e := ssh.NewClientConn(a, alias, cfg)
	if e != nil {
		a.Close()
		if strings.Contains(e.Error(), "host key mismatch") {
			return nil, errors.New("instance host key mismatch")
		}
		if strings.Contains(e.Error(), "authenticate") {
			return nil, errors.New("instance SSH authentication failed")
		}
		return nil, fmt.Errorf("instance SSH handshake failed (%T)", e)
	}
	_ = a.SetDeadline(time.Time{})
	return ssh.NewClient(conn, opening, reqs), nil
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
func forwardChannel(open ssh.NewChannel, up ssh.Conn, p person) {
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
			kind, payload, allowed := rewrite(p, req)
			var ok bool
			if allowed {
				ok, _ = dst.SendRequest(kind, req.WantReply, payload)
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
