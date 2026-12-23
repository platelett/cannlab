package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/websocket"
)

// An independent WebIDE connection leaves the desktop channel available.
// Each SSH session gets exactly one loopback TCP socket and one WSS connection.
type ticket struct {
	URL        string
	Extensions struct{ Source scalar }
}

func allocate(ctx context.Context, c *client, id string) (*websocket.Conn, []byte, error) {
	route := prefix + id
	path := route + service + "/" + id + "/connections"
	var conn struct {
		ID scalar `json:"connection_id"`
	}
	if e := c.Do(ctx, "POST", path, url.Values{"source": {"webide"}}, map[string]string{"source": "webide"}, &conn); e != nil {
		return nil, nil, fmt.Errorf("分配通道失败: %w", e)
	}
	if !safeID.MatchString(string(conn.ID)) {
		return nil, nil, errors.New("未收到有效连接 ID")
	}
	var result struct {
		Status string
		Info   ticket `json:"connection_info"`
	}
	for i := 0; i < 15; i++ {
		if i > 0 {
			select {
			case <-ctx.Done():
				return nil, nil, ctx.Err()
			case <-time.After(time.Second):
			}
		}
		if e := c.Do(ctx, "GET", path+"/"+string(conn.ID), nil, nil, &result); e != nil {
			return nil, nil, e
		}
		if result.Status == "CONNECTED" {
			break
		}
		if result.Status == "FAILED" {
			return nil, nil, errors.New("云端未能创建 SSH 通道")
		}
	}
	if result.Status != "CONNECTED" {
		return nil, nil, errors.New("等待 SSH 通道超时")
	}
	u, e := url.Parse(result.Info.URL)
	if e != nil || u.Path == "" || u.Host == "" {
		return nil, nil, errors.New("无效的通道地址")
	}
	var ext []byte
	if src := string(result.Info.Extensions.Source); src != "" {
		n, e := strconv.ParseInt(src, 10, 64)
		if e != nil || n < -2147483648 || n > 4294967295 {
			return nil, nil, errors.New("无效的通道编号")
		}
		ext = binary.BigEndian.AppendUint32(nil, uint32(n))
		q := u.Query()
		q.Set("source", src)
		u.RawQuery = q.Encode()
	}
	endpoint := "wss://dev.gitcode.com" + route + "/" + strings.TrimLeft(u.EscapedPath(), "/")
	if u.RawQuery != "" {
		endpoint += "?" + u.RawQuery
	}
	d := websocket.Dialer{HandshakeTimeout: 15 * time.Second, Subprotocols: []string{"devenv"}}
	ws, resp, e := d.DialContext(ctx, endpoint, nil)
	if e != nil {
		if resp != nil {
			resp.Body.Close()
			return nil, nil, fmt.Errorf("WSS 握手失败，HTTP %d", resp.StatusCode)
		}
		return nil, nil, fmt.Errorf("WSS 连接失败 (%T)", e)
	}
	ws.SetReadLimit(1 << 17)
	return ws, ext, nil
}

type channel struct {
	port uint16
	tag  uint32
	ext  []byte
}

func (s channel) packet(data []byte, closing bool) []byte {
	// Header size is expressed in four-byte words. Ports reverse in replies.
	head := 16 + len(s.ext)
	b := make([]byte, head+len(data))
	b[0] = byte(head / 4)
	b[1] = 6
	binary.BigEndian.PutUint16(b[2:4], uint16(len(b)))
	b[7] = 255
	if closing {
		b[4] = 9
	}
	binary.BigEndian.PutUint16(b[8:10], s.port)
	binary.BigEndian.PutUint16(b[10:12], 22)
	binary.BigEndian.PutUint32(b[12:16], s.tag)
	copy(b[16:], s.ext)
	copy(b[head:], data)
	return b
}
func (s channel) unpack(b []byte) ([]byte, error) {
	if len(b) < 16 {
		return nil, errors.New("短帧")
	}
	off := int(b[0]) * 4
	if off < 16 || off > len(b) || int(binary.BigEndian.Uint16(b[2:4])) != len(b) {
		return nil, errors.New("通道帧长度异常")
	}
	if b[7] == 0 || binary.BigEndian.Uint16(b[8:10]) != 22 || binary.BigEndian.Uint16(b[10:12]) != s.port || binary.BigEndian.Uint32(b[12:16]) != s.tag {
		return nil, nil
	}
	if b[4] != 0 {
		return nil, io.EOF
	}
	if binary.BigEndian.Uint32(b[4:8]) != 255 {
		return nil, errors.New("未知的通道数据帧")
	}
	return b[off:], nil
}
func (s channel) relay(sock net.Conn, ws *websocket.Conn) error {
	defer sock.Close()
	defer ws.Close()
	done := make(chan error, 2)
	go func() {
		buf := make([]byte, 32<<10)
		for {
			n, e := sock.Read(buf)
			ws.SetWriteDeadline(time.Now().Add(20 * time.Second))
			if n > 0 {
				if err := ws.WriteMessage(websocket.BinaryMessage, s.packet(buf[:n], false)); err != nil {
					done <- err
					return
				}
			}
			if e != nil {
				_ = ws.WriteMessage(websocket.BinaryMessage, s.packet(nil, true))
				done <- e
				return
			}
		}
	}()
	go func() {
		refresh := func(string) error { return ws.SetReadDeadline(time.Now().Add(75 * time.Second)) }
		ws.SetPongHandler(refresh)
		for {
			_ = refresh("")
			kind, b, e := ws.ReadMessage()
			if e != nil {
				done <- e
				return
			}
			if kind != websocket.BinaryMessage {
				continue
			}
			data, e := s.unpack(b)
			if e != nil {
				done <- e
				return
			}
			if len(data) > 0 {
				if _, e = sock.Write(data); e != nil {
					done <- e
					return
				}
			}
		}
	}()
	ticker := time.NewTicker(20 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case e := <-done:
			return e
		case <-ticker.C:
			if e := ws.WriteControl(websocket.PingMessage, nil, time.Now().Add(5*time.Second)); e != nil {
				return e
			}
		}
	}
}
func shellArg(s string) string { return "'" + strings.ReplaceAll(s, "'", "'\"'\"'") + "'" }
func connect(ctx context.Context, c *client, r instance, command []string) error {
	return connectStreams(ctx, c, r, command, os.Stdin, os.Stdout, os.Stderr, false)
}
func connectStreams(ctx context.Context, c *client, r instance, command []string, in io.Reader, out, errOut io.Writer, interactive bool) error {
	user := r.user()
	if !regexp.MustCompile("^[a-zA-Z_][a-zA-Z0-9_.-]*$").MatchString(user) {
		return errors.New("未获得有效 SSH 用户名")
	}
	key, e := identityKey(ctx, c, r)
	if e != nil {
		return e
	}
	work, e := os.MkdirTemp("/home/lab", "ssh-")
	if e != nil {
		return e
	}
	defer os.RemoveAll(work)
	keyPath := work + "/identity"
	if e = os.WriteFile(keyPath, key, 0600); e != nil {
		return e
	}
	clear(key)
	listener, e := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if e != nil {
		return e
	}
	defer listener.Close()
	ws, ext, e := allocate(ctx, c, string(r.ID))
	if e != nil {
		return e
	}
	defer ws.Close()
	port := listener.Addr().(*net.TCPAddr).Port
	var rnd [4]byte
	rand.Read(rnd[:])
	pipe := channel{uint16(port), binary.BigEndian.Uint32(rnd[:]), ext}
	args := []string{"-e", "none", "-o", "ClearAllForwardings=yes", "-o", "ForwardX11=no", "-F", "/dev/null", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes", "-o", "ForwardAgent=no", "-o", "ConnectTimeout=20", "-o", "ServerAliveInterval=20", "-o", "ServerAliveCountMax=3", "-o", "StrictHostKeyChecking=accept-new", "-o", "UserKnownHostsFile=/trust/known_hosts", "-o", "HostKeyAlias=cannlab-" + string(r.ID), "-i", keyPath, "-p", strconv.Itoa(port)}
	if interactive {
		args = append(args, "-tt")
	} else if len(command) > 0 {
		args = append(args, "-T")
	}
	args = append(args, user+"@127.0.0.1")
	if len(command) > 0 {
		parts := make([]string, len(command))
		for i, v := range command {
			parts[i] = shellArg(v)
		}
		args = append(args, strings.Join(parts, " "))
	}
	ssh := exec.CommandContext(ctx, "/usr/bin/ssh", args...)
	ssh.Stdin = in
	ssh.Stdout = out
	ssh.Stderr = errOut
	ssh.Env = []string{"HOME=/home/lab", "PATH=/usr/bin:/bin", "TERM=xterm-256color"}
	if e = ssh.Start(); e != nil {
		return e
	}
	finished := make(chan error, 1)
	go func() {
		_ = listener.SetDeadline(time.Now().Add(22 * time.Second))
		socket, err := listener.AcceptTCP()
		listener.Close()
		if err == nil {
			err = pipe.relay(socket, ws)
		}
		finished <- err
	}()
	e = ssh.Wait()
	listener.Close()
	ws.Close()
	if err := <-finished; err != nil && !errors.Is(err, io.EOF) && e != nil {
		fmt.Fprintf(errOut, "通道结束 (%T)\n", err)
	}
	return e
}

func identityKey(ctx context.Context, c *client, r instance) ([]byte, error) {
	var encoded json.RawMessage
	if e := c.Do(ctx, "GET", base+"/instances/private-keys/"+string(r.ID), url.Values{"source": {"vscode"}}, nil, &encoded); e != nil {
		return nil, fmt.Errorf("申请当前实例 SSH 身份失败: %w", e)
	}
	var v string
	if json.Unmarshal(encoded, &v) != nil {
		return nil, errors.New("实例返回的 SSH 身份格式异常")
	}
	key, e := base64.StdEncoding.DecodeString(v)
	if e != nil || len(key) > 65536 || !strings.HasPrefix(string(key), "-----BEGIN ") {
		return nil, errors.New("实例 SSH 身份不可用")
	}
	return key, nil
}
