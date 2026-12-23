package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

type instance struct {
	Desc     string
	Username string
	Stage    scalar `json:"devstage_id"`
	ID       scalar
	Name     string
	Status   *int
	Pair     json.RawMessage `json:"pair_id"`
	Content  json.RawMessage
}
type pageResult struct {
	Content  []instance
	Total    *scalar
	Next     string `json:"next_marker"`
	Previous string `json:"previous_marker"`
}

var safeID = regexp.MustCompile("^[A-Za-z0-9_-]+$")

func inventory(ctx context.Context, client *client) ([]instance, error) {
	var page pageResult
	err := client.Do(ctx, http.MethodGet, base+"/instances", url.Values{"devenv_type": {"1"}}, nil, &page)
	if err != nil {
		return nil, err
	}
	if page.Content == nil || page.Next != "" || page.Previous != "" || (page.Total != nil && string(*page.Total) != fmt.Sprint(len(page.Content))) {
		return nil, errors.New("列表不完整，已停止操作")
	}
	seen := map[scalar]bool{}
	for _, r := range page.Content {
		if !safeID.MatchString(string(r.ID)) || seen[r.ID] {
			return nil, errors.New("缺失或重复的实例 ID")
		}
		seen[r.ID] = true
	}
	return page.Content, nil
}
func byID(rows []instance, id string) (instance, error) {
	for _, r := range rows {
		if string(r.ID) == id {
			return r, nil
		}
	}
	return instance{}, errors.New("找不到实例，请使用 list 中的完整 ID")
}
func specification(r instance, name string) (map[string]json.RawMessage, error) {
	var encoded string
	if json.Unmarshal(r.Content, &encoded) == nil {
		r.Content = json.RawMessage(encoded)
	}
	var src map[string]json.RawMessage
	if json.Unmarshal(r.Content, &src) != nil || src == nil {
		return nil, errors.New("实例规格不可用")
	}
	target := map[string]json.RawMessage{}
	for _, key := range []string{"type", "username", "conditions", "template_id", "image_id", "workspace_folder"} {
		if b, ok := src[key]; ok {
			target[key] = b
		}
	}
	if len(target["template_id"]) == 0 && len(target["image_id"]) == 0 {
		return nil, errors.New("找不到模板或镜像")
	}
	target["environment_variables"] = json.RawMessage("{}")
	target["name"], _ = json.Marshal(name)
	return target, nil
}
func manage(ctx context.Context, cl *client, in io.Reader, out io.Writer, a []string) error {
	if len(a) == 0 {
		return errors.New("缺少操作")
	}
	path := base + "/instances"
	switch a[0] {
	case "spec":
		if len(a) != 3 {
			return errors.New("用法: spec ID 新名称")
		}
		rows, err := inventory(ctx, cl)
		if err != nil {
			return err
		}
		r, err := byID(rows, a[1])
		if err != nil {
			return err
		}
		obj, err := specification(r, a[2])
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(obj)
	case "create":
		if len(a) != 1 && !(len(a) == 2 && a[1] == "--apply") {
			return errors.New("用法: create [--apply] < stage.json")
		}
		raw, err := io.ReadAll(io.LimitReader(in, 1048577))
		var obj map[string]json.RawMessage
		if err != nil || len(raw) > 1048576 || json.Unmarshal(raw, &obj) != nil || obj == nil || obj["stage_json"] != nil {
			return errors.New("请提供单个 stage JSON 对象，最大 1 MiB")
		}
		var name, kind string
		if json.Unmarshal(obj["name"], &name) != nil || strings.TrimSpace(name) == "" || json.Unmarshal(obj["type"], &kind) != nil || kind != "Container" {
			return errors.New("需要有效 name 和 type=Container")
		}
		if obj["template_id"] == nil && obj["image_id"] == nil && obj["git"] == nil {
			return errors.New("需要模板、镜像或 git 信息")
		}
		rows, err := inventory(ctx, cl)
		if err != nil {
			return err
		}
		for _, r := range rows {
			if strings.EqualFold(r.Name, name) {
				return errors.New("已存在同名环境")
			}
		}
		fmt.Fprintf(out, "创建 %q（可能自动开机并消耗配额）\n", name)
		if len(a) == 1 {
			fmt.Fprintln(out, "预览结束。加 --apply 才会提交。")
			return nil
		}
		stage, err := json.Marshal(obj)
		if err != nil {
			return err
		}
		body := map[string]any{"stage_json": string(stage), "devenv_type": 1, "source": "vscode"}
		if err = cl.Do(ctx, http.MethodPost, path, nil, body, nil); err != nil {
			return fmt.Errorf("请查询列表确认结果，避免重复提交: %w", err)
		}
		fmt.Fprintln(out, "已提交创建，请用 list 查看状态。")
		return nil
	case "delete":
		if len(a) != 2 && !(len(a) == 4 && a[2] == "--confirm") {
			return errors.New("用法: delete ID [--confirm 确认值]")
		}
		rows, err := inventory(ctx, cl)
		if err != nil {
			return err
		}
		r, err := byID(rows, a[1])
		if err != nil {
			return err
		}
		pair, err := r.pair()
		if err != nil {
			return err
		}
		ids := []string{a[1]}
		if pair != "" {
			if !safeID.MatchString(pair) {
				return errors.New("异常配对标识")
			}
			ids = nil
			for _, x := range rows {
				id, e := x.pair()
				if e != nil {
					return e
				}
				if id == pair {
					ids = append(ids, string(x.ID))
				}
			}
			if len(ids) != 2 {
				return errors.New("配对实例不完整，拒绝删除")
			}
			sort.Strings(ids)
		}
		for _, id := range ids {
			if !permitsInstance(cl.allowedInstances, id) {
				return errors.New("删除范围包含未授权的配对实例")
			}
		}
		ready := true
		for _, id := range ids {
			x, _ := byID(rows, id)
			if !safeID.MatchString(id) || x.Status == nil {
				return errors.New("缺少有效 ID 或状态")
			}
			fmt.Fprintf(out, "删除目标 %s %q %s\n", id, x.Name, statusName(*x.Status))
			if *x.Status != 4 && *x.Status != 9 {
				ready = false
			}
		}
		confirm := strings.Join(ids, ",")
		if !ready {
			return errors.New("仍有运行中或过渡状态的实例，需先关机")
		}
		if len(a) == 2 {
			fmt.Fprintf(out, "预览结束。删除不可恢复，确认时加 --confirm %s\n", confirm)
			return nil
		}
		if a[3] != confirm {
			return errors.New("确认值不匹配，拒绝删除")
		}
		if pair != "" {
			err = cl.Do(ctx, http.MethodDelete, base+"/pairs/"+pair, nil, nil, nil)
		} else {
			err = cl.Do(ctx, http.MethodDelete, path, url.Values{"source": {"vscode"}}, map[string]string{"devEnvId": a[1]}, nil)
		}
		if err != nil {
			return fmt.Errorf("请查询列表确认结果: %w", err)
		}
		fmt.Fprintln(out, "已提交删除，请用 list 查看状态。")
		return nil
	}
	return errors.New("未知操作")
}
func (r instance) pair() (string, error) {
	var s string
	if json.Unmarshal(r.Pair, &s) != nil {
		return "", errors.New("无法确定配对状态，拒绝删除")
	}
	return s, nil
}
