package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"
)

func allConfigs(v instance) error {
	if len(v.Users) == 0 {
		return errors.New("该实例没有可用 SSH 用户")
	}
	for _, name := range v.Users {
		v.User = name
		if err := printConfig(v); err != nil {
			return err
		}
	}
	return nil
}
func (c client) manageUsers(path, action string, args []string) error {
	asJSON := len(args) > 0 && args[len(args)-1] == "--json"
	if asJSON {
		args = args[:len(args)-1]
	}
	req := map[string]string{"action": action}
	switch action {
	case "list", "sync":
		if len(args) != 0 {
			return errors.New(help)
		}
	case "add", "disable", "enable", "remove":
		if len(args) != 1 {
			return errors.New(help)
		}
		req["user"] = args[0]
	default:
		return errors.New(help)
	}
	var raw json.RawMessage
	if e := c.call(path+"/users", req, &raw); e != nil {
		return e
	}
	if asJSON {
		return json.NewEncoder(os.Stdout).Encode(raw)
	}
	var rep struct {
		Users []struct {
			Name     string
			UID, GID int
			Enabled  bool
			Keys     int `json:"key_count"`
		}
		Sync struct{ State, Detail string }
	}
	if e := json.Unmarshal(raw, &rep); e != nil {
		return e
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "USER\tUID\tGID\tENABLED\tSSH KEYS")
	for _, u := range rep.Users {
		fmt.Fprintf(w, "%s\t%d\t%d\t%t\t%d\n", safe(u.Name), u.UID, u.GID, u.Enabled, u.Keys)
	}
	if e := w.Flush(); e != nil {
		return e
	}
	fmt.Println("同步", safe(rep.Sync.State), safe(rep.Sync.Detail))
	return nil
}
