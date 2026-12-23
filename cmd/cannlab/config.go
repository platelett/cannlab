package main

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Credentials for each HTTPS origin live in a different directory.
func serverID(endpoint string) string { return fmt.Sprintf("%x", sha256.Sum256([]byte(endpoint)))[:32] }
func endpoints(raw, sshHost string) (string, string, error) {
	u, err := url.Parse(raw)
	invalid := errors.New("设置 CANNLAB_API_URL 为网关的 HTTPS 地址，例如 https://gateway.example.com:8443")
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") || strings.HasSuffix(u.Host, ":") {
		return "", "", invalid
	}
	if p := u.Port(); p != "" {
		n, e := strconv.Atoi(p)
		if e != nil || n <= 0 || n > 65535 {
			return "", "", invalid
		}
	}
	if sshHost == "" {
		sshHost = u.Hostname()
	}
	host := regexp.MustCompile("^[a-zA-Z0-9][a-zA-Z0-9.-]*$")
	if !host.MatchString(sshHost) || !host.MatchString(u.Hostname()) {
		return "", "", errors.New("请使用域名或 IPv4 地址，SSH 主机名不带端口")
	}
	return "https://" + strings.ToLower(u.Host) + "/v1/accounts", sshHost, nil
}
