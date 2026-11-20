package main

// owner.go —— 站点所有者：管理员身份从哪来
//
// 以前只有一个 ADMIN_EMAILS 白名单，问题有三：
//  1. 默认值写死了维护者邮箱，开源出去等于把个人地址和"后门"一起发出去；
//  2. 换邮箱要改环境变量、重启容器；
//  3. 新部署的人第一次打开 /admin 只看到「无权访问」，不知道该干什么。
//
// 常见自部署应用（Grafana / Jellyfin / Nextcloud / Vaultwarden）的做法是
// 「首次启动后，第一个注册的账号自动成为管理员」。这里照做，并额外处理两件事：
//
//	认领既有部署  已经跑起来、site.json 还不存在的站点，启动时按
//	              「白名单优先、否则最早创建」选一个所有者，避免升级后失去后台
//	落盘可转移    owner 记在 /data/site.json（与主题配置同一个卷），
//	              后台可把所有权转给别的账号
//
// 判定顺序（任一命中即管理员）：
//  1. owner_id 对应的 Kratos identity
//  2. ADMIN_EMAILS 白名单（应急入口，也用于多管理员）
//
// 注意：owner 存的是 identity ID 而不是邮箱。Kratos 的 ID 永久稳定，
// 用户改邮箱不会丢掉管理员身份。

import (
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	errInvalidOwner  = errors.New("账号不存在或 ID 为空")
	errInactiveOwner = errors.New("该账号已停用，不能作为站点所有者")
)

type siteState struct {
	OwnerID    string `json:"owner_id"`
	OwnerEmail string `json:"owner_email"`
	ClaimedAt  string `json:"claimed_at"`
	// claim_mode 说明这个所有者是怎么来的：
	//   adopt     启动时认领既有账号（老部署升级 / 状态文件丢失）
	//   bootstrap 站点还没有任何账号，第一个登录的人拿到
	//   manual    后台手动转移
	ClaimMode string `json:"claim_mode"`
}

var (
	siteStatePath = env("SITE_STATE_PATH", "/data/site.json")

	siteMu       sync.RWMutex
	siteSt       = &siteState{}
	lastAdoptTry time.Time // 认领既有账号的重试节流，避免每个请求都打 Kratos
)

func loadSiteState() {
	b, err := os.ReadFile(siteStatePath)
	if err != nil {
		if !os.IsNotExist(err) {
			log.Printf("站点状态 %s 读取失败: %v（按未认领处理）", siteStatePath, err)
		}
		return
	}
	var st siteState
	if err := json.Unmarshal(b, &st); err != nil {
		log.Printf("站点状态 %s 解析失败: %v（按未认领处理）", siteStatePath, err)
		return
	}
	siteMu.Lock()
	siteSt = &st
	siteMu.Unlock()
	if st.OwnerID != "" {
		log.Printf("站点所有者: %s（来源 %s）", st.OwnerEmail, st.ClaimMode)
	}
}

// saveSiteStateLocked 原子写盘；调用方必须已持有写锁
func saveSiteStateLocked() error {
	b, err := json.MarshalIndent(siteSt, "", "  ")
	if err != nil {
		return err
	}
	dir := filepath.Dir(siteStatePath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".site-*.json")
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
		if err = os.Rename(name, siteStatePath); err != nil {
			os.Remove(name)
		}
	} else {
		os.Remove(name)
	}
	return err
}

func siteOwnerID() string {
	siteMu.RLock()
	defer siteMu.RUnlock()
	return siteSt.OwnerID
}

// siteOwner 返回所有者 ID 与邮箱（供模板展示）
func siteOwner() (string, string) {
	siteMu.RLock()
	defer siteMu.RUnlock()
	return siteSt.OwnerID, siteSt.OwnerEmail
}

// siteOwnerClaimMode 返回认领来源与时间，用于后台解释"为什么是他"
func siteOwnerClaimMode() (string, string) {
	siteMu.RLock()
	defer siteMu.RUnlock()
	return siteSt.ClaimMode, siteSt.ClaimedAt
}

// siteUninitialized：站点还没有任何所有者，第一个登录者将拿到管理权
func siteUninitialized() bool { return siteOwnerID() == "" }

// isSiteOwner 用 identity ID 比对，跟着账号走，改邮箱也不会失效
func isSiteOwner(id *Identity) bool {
	if id == nil || id.ID == "" {
		return false
	}
	return id.ID == siteOwnerID()
}

// isAdminIdentity 是后台唯一闸门：站点所有者，或在 ADMIN_EMAILS 白名单里
func isAdminIdentity(id *Identity) bool {
	return isSiteOwner(id) || isAdminEmail(identityEmail(id))
}

// claimLocked 写入所有者；调用方必须已持有写锁
func claimLocked(id, email, mode string) {
	siteSt.OwnerID = id
	siteSt.OwnerEmail = email
	siteSt.ClaimedAt = time.Now().UTC().Format(time.RFC3339)
	siteSt.ClaimMode = mode
	if err := saveSiteStateLocked(); err != nil {
		// 落盘失败不阻断：内存里已生效，重启后靠 adopt 重新认领
		log.Printf("站点所有者写入 %s 失败（仅内存生效）: %v", siteStatePath, err)
	}
	log.Printf("站点所有者已确定: %s（%s）", email, mode)
}

// pickOwner 从既有账号里挑所有者：白名单优先，其次创建时间最早的那个。
// 跳过已停用的账号，否则认领完等于没人能进后台。
func pickOwner(ids []adminIdentity) *adminIdentity {
	var earliest, earliestAdmin *adminIdentity
	for i := range ids {
		x := &ids[i]
		if x.State == "inactive" {
			continue
		}
		if earliest == nil || x.CreatedAt < earliest.CreatedAt {
			earliest = x
		}
		if isAdminEmail(traitEmail(x.Traits)) {
			if earliestAdmin == nil || x.CreatedAt < earliestAdmin.CreatedAt {
				earliestAdmin = x
			}
		}
	}
	if earliestAdmin != nil {
		return earliestAdmin
	}
	return earliest
}

// adoptExistingOwner 认领一个已经存在的账号。
// 用于两种场景：老部署升级上来（还没有 site.json），或状态文件丢失/损坏。
// 返回 true 表示现在已经有所有者了。
func adoptExistingOwner() bool {
	siteMu.Lock()
	defer siteMu.Unlock()
	if siteSt.OwnerID != "" {
		return true
	}
	if time.Since(lastAdoptTry) < 20*time.Second {
		return false
	}
	lastAdoptTry = time.Now()

	ids, err := listIdentities("", 250)
	if err != nil {
		// Kratos 还没起来或暂时不可用：保持未认领，下次再试
		return false
	}
	best := pickOwner(ids)
	if best == nil {
		return false
	}
	claimLocked(best.ID, traitEmail(best.Traits), "adopt")
	return true
}

// ownerAlive 确认所有者账号还在。只在启动时用一次。
// 校验的意义：万一有人绕过本后台直接调 Admin API 删了 owner，或者从旧版本
// 升级上来时 owner 已经不在了，站点要能重新认领，而不是永远锁死。
func ownerAlive() bool {
	id := siteOwnerID()
	if id == "" {
		return false
	}
	res, err := adminAPI("GET", "/admin/identities/"+url.PathEscape(id), nil)
	if err != nil {
		// 网络/Kratos 暂不可用：保守认为还在，不要因为一时连不上就把管理权清掉
		return true
	}
	if res.code == http.StatusNotFound {
		return false
	}
	return okCode(res.code)
}

// clearOwnerIfGone 在启动时清理指向已删账号的所有者记录，让站点重新可认领
func clearOwnerIfGone() {
	if siteOwnerID() == "" || ownerAlive() {
		return
	}
	siteMu.Lock()
	siteSt.OwnerID, siteSt.OwnerEmail = "", ""
	siteSt.ClaimMode, siteSt.ClaimedAt = "", ""
	err := saveSiteStateLocked()
	siteMu.Unlock()
	if err != nil {
		log.Printf("清理失效的站点所有者失败: %v", err)
	}
	log.Printf("站点所有者账号已不存在，已清空记录；下一个登录的账号会重新认领")
}

// maybeClaimOwnership 在站点未认领时，把当前登录者设为所有者。
// 先尝试认领既有账号（保证升级用户选中的是原本那个管理员，而不是
// 恰好第一个登录的人），确实没有账号了才让当前登录者拿走。
//
// 正常部署下（已认领）这个函数只读一次内存就返回。
func maybeClaimOwnership(s *Session) {
	if !siteUninitialized() {
		return
	}
	if adoptExistingOwner() {
		return
	}
	siteMu.Lock()
	defer siteMu.Unlock()
	if siteSt.OwnerID != "" {
		return
	}
	if s == nil || s.Identity == nil {
		return
	}
	claimLocked(s.Identity.ID, identityEmail(s.Identity), "bootstrap")
}

// transferOwner 把站点所有权交给另一个账号（后台手动操作）
func transferOwner(ident *adminIdentity) error {
	if ident == nil || ident.ID == "" {
		return errInvalidOwner
	}
	if ident.State == "inactive" {
		return errInactiveOwner
	}
	siteMu.Lock()
	defer siteMu.Unlock()
	email := traitEmail(ident.Traits)
	siteSt.OwnerID = ident.ID
	siteSt.OwnerEmail = email
	siteSt.ClaimedAt = time.Now().UTC().Format(time.RFC3339)
	siteSt.ClaimMode = "manual"
	if err := saveSiteStateLocked(); err != nil {
		log.Printf("转移站点所有者写入 %s 失败（仅内存生效）: %v", siteStatePath, err)
		return err
	}
	log.Printf("站点所有者已转移给: %s", email)
	return nil
}
