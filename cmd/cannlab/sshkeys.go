package main

import (
	"errors"
	"fmt"
	"golang.org/x/crypto/ssh"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

type pubRow struct{ Label, Fingerprint string }

func (c client) keys(path string, body map[string]string) ([]pubRow, error) {
	var rows []pubRow
	err := c.call(path+"/ssh-keys", body, &rows)
	return rows, err
}
func publicFile(path string) (ssh.PublicKey, string, error) {
	if !strings.HasSuffix(path, ".pub") {
		return nil, "", errors.New("只接受 .pub 公钥文件")
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, "", e
	}
	defer f.Close()
	stat, e := f.Stat()
	if e != nil || !stat.Mode().IsRegular() || stat.Size() > 16384 {
		return nil, "", errors.New("无效公钥文件")
	}
	raw, e := io.ReadAll(io.LimitReader(f, 16385))
	if e != nil {
		return nil, "", e
	}
	key, _, opts, rest, e := ssh.ParseAuthorizedKey(raw)
	if e != nil || len(opts) != 0 || strings.TrimSpace(string(rest)) != "" || strings.ContainsAny(strings.TrimSpace(string(raw)), "\r\n") {
		return nil, "", errors.New("文件必须仅含一行 OpenSSH 公钥")
	}
	if _, cert := key.(*ssh.Certificate); cert {
		return nil, "", errors.New("请提供普通公钥")
	}
	return key, string(ssh.MarshalAuthorizedKey(key)), nil
}
func (c client) keyAction(path, action string, args []string) error {
	if len(args) < 1 {
		return errors.New(help)
	}
	body := map[string]string{"action": action, "user": args[0]}
	args = args[1:]
	switch action {
	case "add":
		if len(args) != 1 && len(args) != 2 {
			return errors.New(help)
		}
		_, pub, e := publicFile(args[0])
		if e != nil {
			return e
		}
		label := strings.TrimSuffix(filepath.Base(args[0]), ".pub")
		if len(args) == 2 {
			label = args[1]
		}
		body["label"] = label
		body["public_key"] = pub
	case "remove":
		if len(args) != 1 {
			return errors.New(help)
		}
		body["label"] = args[0]
	case "list":
		if len(args) != 0 {
			return errors.New(help)
		}
	default:
		return errors.New(help)
	}
	rows, e := c.keys(path, body)
	if e != nil {
		return e
	}
	if len(rows) == 0 {
		fmt.Println("此实例用户没有公钥")
	}
	for _, r := range rows {
		fmt.Println(safe(r.Label), safe(r.Fingerprint))
	}
	return nil
}

// Match public files locally so an agent cannot silently offer credentials
// that belong to another grant. OpenSSH alone opens the private file.
func (c client) identities(path string, v instance) ([]string, error) {
	rows, e := c.keys(path, map[string]string{"action": "list", "user": v.User})
	if e != nil {
		return nil, e
	}
	allowed := map[string]bool{}
	for _, row := range rows {
		allowed[row.Fingerprint] = true
	}
	home, e := os.UserHomeDir()
	if e != nil {
		return nil, e
	}
	var choices []string
	if file := os.Getenv("CANNLAB_IDENTITY_FILE"); file != "" {
		choices = []string{strings.TrimSuffix(file, ".pub")}
	} else {
		for _, host := range []string{fmt.Sprintf("cannlab-%d-%s", v.Port, v.User), domain} {
			config, _ := exec.Command("ssh", "-G", host).Output()
			for _, line := range strings.Split(string(config), "\n") {
				if val, ok := strings.CutPrefix(line, "identityfile "); ok {
					choices = append(choices, strings.TrimSpace(val))
				}
			}
		}
		for _, name := range []string{"id_ed25519", "id_ecdsa", "id_rsa"} {
			choices = append(choices, filepath.Join(home, ".ssh", name))
		}
	}
	var chosen []string
	for _, file := range choices {
		if strings.HasPrefix(file, "~/") {
			file = filepath.Join(home, file[2:])
		}
		k, _, e := publicFile(file + ".pub")
		if e != nil {
			continue
		}
		fp := ssh.FingerprintSHA256(k)
		if allowed[fp] {
			delete(allowed, fp)
			if _, e = os.Stat(file); os.IsNotExist(e) {
				file += ".pub"
			}
			chosen = append(chosen, file)
		}
	}
	if len(chosen) == 0 {
		return nil, errors.New("没有找到与指定用户匹配的 .pub 文件，请设置 CANNLAB_IDENTITY_FILE 或检查 ssh-key list")
	}
	return chosen, nil
}
