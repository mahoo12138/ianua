package main

import (
	"bytes"
	"html/template"
	"os"
	"testing"
)

func mk(id, email, created, state string) adminIdentity {
	return adminIdentity{ID: id, State: state, CreatedAt: created,
		Traits: map[string]any{"email": email}}
}

func TestPickOwner(t *testing.T) {
	// adminEmails 是包级变量，测试改完要还原
	orig := adminEmails
	t.Cleanup(func() { adminEmails = orig })

	// 场景 1：有白名单账号时优先白名单，即使它不是最早创建的
	adminEmails = map[string]bool{"boss@example.com": true}
	got := pickOwner([]adminIdentity{
		mk("1", "early@example.com", "2026-01-01T00:00:00Z", "active"),
		mk("2", "boss@example.com", "2026-05-01T00:00:00Z", "active"),
	})
	if got == nil || got.ID != "2" {
		t.Fatalf("应优先白名单账号，实际 %+v", got)
	}

	// 场景 2：没有白名单时取最早创建
	adminEmails = map[string]bool{}
	got = pickOwner([]adminIdentity{
		mk("1", "late@example.com", "2026-06-01T00:00:00Z", "active"),
		mk("2", "early@example.com", "2026-01-01T00:00:00Z", "active"),
	})
	if got == nil || got.ID != "2" {
		t.Fatalf("应取最早创建，实际 %+v", got)
	}

	// 场景 3：跳过停用账号
	got = pickOwner([]adminIdentity{
		mk("1", "disabled@example.com", "2025-01-01T00:00:00Z", "inactive"),
		mk("2", "ok@example.com", "2026-01-01T00:00:00Z", "active"),
	})
	if got == nil || got.ID != "2" {
		t.Fatalf("应跳过停用账号，实际 %+v", got)
	}

	// 场景 4：空列表
	if got = pickOwner(nil); got != nil {
		t.Fatalf("空列表应返回 nil，实际 %+v", got)
	}
}

func TestRenderOwnerUI(t *testing.T) {
	tplFS = os.DirFS(".")
	templateFuncs = template.FuncMap{
		"initial": func(v any) string { return "?" }, "displayName": nameOf,
		"trait": traitField, "namepart": traitNamePart, "short": shortID,
		"fmtTime": fmtTime, "join": joinStr, "json": jsonPreview, "has": hasStr,
		"shortURL": shortURL, "mailLabel": mailLabel, "mailSubject": mailSubject,
		"addrStatus": addrStatus, "mailStatus": mailStatus, "themeLabel": themeLabel,
		"randomOf": func(items ...string) string { return items[0] }, "assetURL": assetURL,
	}
	if err := loadThemeSets(templateFuncs); err != nil {
		t.Fatal(err)
	}
	renderOne := func(name string, d *PageData) string {
		var b bytes.Buffer
		if err := themeSets["default"].ExecuteTemplate(&b, name, d); err != nil {
			t.Fatalf("%s 渲染失败: %v", name, err)
		}
		return b.String()
	}

	// 后台概览：展示所有者
	d := &PageData{Title: "概览", Nav: "dashboard", Prefix: "",
		OwnerID: "id-1", OwnerEmail: "owner@example.com",
		OwnerClaimMode: "bootstrap", OwnerClaimedAt: "2026-11-20T02:00:00Z",
		IsOwner: true, Counts: map[string]int{}}
	out := renderOne("admin_dashboard.html", d)
	for _, want := range []string{"站点所有者", "owner@example.com", "本站第一个登录的账号", "这是你"} {
		if !bytes.Contains([]byte(out), []byte(want)) {
			t.Errorf("dashboard 缺少 %q", want)
		}
	}

	// 用户详情：非所有者应看到「设为站点所有者」
	d = &PageData{Title: "u", Nav: "identities", OwnerID: "id-1", OwnerEmail: "owner@example.com",
		Ident: &adminIdentity{ID: "id-2", State: "active", Traits: map[string]any{"email": "u@example.com"}}}
	d.IdentIsOwner, d.IdentIsAdmin = false, false
	out = renderOne("admin_identity.html", d)
	if !bytes.Contains([]byte(out), []byte("设为站点所有者")) {
		t.Error("用户详情缺少转移按钮")
	}
	if !bytes.Contains([]byte(out), []byte("普通用户")) {
		t.Error("用户详情缺少角色标记")
	}
	if !bytes.Contains([]byte(out), []byte("删除用户")) {
		t.Error("普通用户应保留删除入口")
	}

	// 所有者自己：不允许删除/停用，只提示先转移
	d.IdentIsOwner, d.IdentIsAdmin = true, true
	d.Ident = &adminIdentity{ID: "id-1", State: "active", Traits: map[string]any{"email": "owner@example.com"}}
	out = renderOne("admin_identity.html", d)
	for _, forbidden := range []string{"删除用户", "停用账号"} {
		if bytes.Contains([]byte(out), []byte(forbidden)) {
			t.Errorf("所有者不应出现 %q 入口", forbidden)
		}
	}
	if !bytes.Contains([]byte(out), []byte("不可停用")) {
		t.Error("所有者缺少不可停用提示")
	}

	// 登录页：未认领时给出提示
	fd := &PageData{Title: "登录", Kind: "login", SiteUninitialized: true}
	out = renderOne("flow.html", fd)
	if !bytes.Contains([]byte(out), []byte("第一个完成注册并登录的账号")) {
		t.Error("登录页缺少未初始化提示")
	}
}
