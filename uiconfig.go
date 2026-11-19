package main

// 主题选择的持久化：极小 JSON 文件，不引入数据库。
// 结构：全局默认主题 + 每应用（OIDC client_id）覆盖。
//
// 文件不可用时降级为「仅内存生效」（重启丢失选择），门户本身不受影响，
// 管理后台操作也照常返回成功前的警告信息。

import (
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"sync"
)

type uiConfig struct {
	Default      string            `json:"default_theme"`
	ClientThemes map[string]string `json:"client_themes"`
}

var (
	uiCfgPath = env("UI_CONFIG_PATH", "/data/ui.json")
	uiCfgMu   sync.RWMutex
	uiCfg     = &uiConfig{ClientThemes: map[string]string{}}
)

func loadUIConfig() {
	b, err := os.ReadFile(uiCfgPath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("ui config %s 读取失败: %v（先用内存默认值）", uiCfgPath, err)
		}
		return
	}
	var c uiConfig
	if err := json.Unmarshal(b, &c); err != nil {
		log.Printf("ui config %s 解析失败: %v（忽略已有配置）", uiCfgPath, err)
		return
	}
	if c.ClientThemes == nil {
		c.ClientThemes = map[string]string{}
	}
	uiCfgMu.Lock()
	uiCfg = &c
	uiCfgMu.Unlock()
}

func uiCfgDefault() string {
	uiCfgMu.RLock()
	defer uiCfgMu.RUnlock()
	return uiCfg.Default
}

func uiCfgClientTheme(clientID string) string {
	uiCfgMu.RLock()
	defer uiCfgMu.RUnlock()
	return uiCfg.ClientThemes[clientID]
}

// uiCfgClientThemes 返回应用 → 主题映射的副本，供模板渲染
func uiCfgClientThemes() map[string]string {
	uiCfgMu.RLock()
	defer uiCfgMu.RUnlock()
	out := make(map[string]string, len(uiCfg.ClientThemes))
	for k, v := range uiCfg.ClientThemes {
		out[k] = v
	}
	return out
}

// setDefaultTheme 切换全局默认：先改内存（立即生效），再尽力落盘
func setDefaultTheme(t string) error {
	uiCfgMu.Lock()
	uiCfg.Default = t
	err := saveUIConfigLocked()
	uiCfgMu.Unlock()
	return err
}

// setClientTheme 绑定/解绑应用主题；t 为空串表示解除绑定（跟随默认）
func setClientTheme(clientID, t string) error {
	uiCfgMu.Lock()
	if t == "" {
		delete(uiCfg.ClientThemes, clientID)
	} else {
		uiCfg.ClientThemes[clientID] = t
	}
	err := saveUIConfigLocked()
	uiCfgMu.Unlock()
	return err
}

// saveUIConfigLocked 临时文件 + rename 原子写盘；调用方必须已持有写锁
func saveUIConfigLocked() error {
	b, err := json.MarshalIndent(uiCfg, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(uiCfgPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".ui-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	if _, err = tmp.Write(b); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		if err = os.Rename(name, uiCfgPath); err != nil {
			os.Remove(name)
		}
	} else {
		os.Remove(name)
	}
	return err
}
