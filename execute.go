package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os/exec"
	"strings"
)

type limited struct {
	bytes.Buffer
	cut bool
}

func (b *limited) Write(p []byte) (int, error) {
	n := min(len(p), 1048576-b.Len())
	if n < len(p) {
		b.cut = true
	}
	_, _ = b.Buffer.Write(p[:n])
	return len(p), nil
}
func executeHTTP(ctx context.Context, w http.ResponseWriter, r *http.Request, c *client, item instance) {
	var body struct {
		Argv []string `json:"argv"`
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, 65536))
	d.DisallowUnknownFields()
	if d.Decode(&body) != nil || d.Decode(new(any)) != io.EOF || len(body.Argv) == 0 || body.Argv[0] == "" {
		deny(w, 400)
		return
	}
	for _, s := range body.Argv {
		if strings.ContainsRune(s, 0) {
			deny(w, 400)
			return
		}
	}
	var stdout, stderr limited
	e := connectStreams(ctx, c, item, body.Argv, nil, &stdout, &stderr, false)
	code := 0
	if e != nil {
		var exit *exec.ExitError
		if !errors.As(e, &exit) || exit.ExitCode() < 0 {
			deny(w, 502)
			return
		}
		code = exit.ExitCode()
	}
	sendJSON(w, 200, map[string]any{"exit": code, "stdout": stdout.String(), "stderr": stderr.String(), "truncated": stdout.cut || stderr.cut})
}
