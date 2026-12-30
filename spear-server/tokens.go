package main

import (
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"asynclab.top/spear/internal/protocol"
	"github.com/google/uuid"
)

func (a *app) list(w http.ResponseWriter, r *http.Request, u user) {
	items, total, err := a.db.listTokens(r.Context(), u.ID, "", -1, 0)
	if err != nil {
		internalError(w, err)
		return
	}
	protocol.JSON(w, 200, map[string]any{"tokens": items, "total": total, "active": u.Active, "max_tokens": u.Limit, "remaining": max(0, u.Limit-u.Active)})
}

func (a *app) allTokens(w http.ResponseWriter, r *http.Request, _ user) {
	q := r.URL.Query()
	page, _ := strconv.Atoi(q.Get("page"))
	size, _ := strconv.Atoi(q.Get("page_size"))
	if page < 1 || page > 1000000 {
		page = 1
	}
	if size < 1 || size > 100 {
		size = 20
	}
	items, total, err := a.db.listTokens(r.Context(), "", strings.TrimSpace(q.Get("q")), size, (page-1)*size)
	if err != nil {
		internalError(w, err)
		return
	}
	protocol.JSON(w, 200, map[string]any{"tokens": items, "total": total, "page": page, "page_size": size})
}

func (a *app) create(w http.ResponseWriter, r *http.Request, u user) {
	var req struct {
		Name    string `json:"name"`
		Days    int    `json:"expires_in_days"`
		Expires int64  `json:"expires_at"`
		Domain  string `json:"subdomain"`
		Port    int    `json:"local_port"`
	}
	if !decode(w, r, &req) {
		return
	}
	req.Name = strings.TrimSpace(req.Name)
	if req.Name == "" || utf8.RuneCountInString(req.Name) > 80 {
		fail(w, 400, "请输入 1 至 80 个字符的凭证名称")
		return
	}
	now := time.Now().Unix()
	if req.Expires == 0 && req.Days > 0 && req.Days <= 365 {
		req.Expires = now + int64(req.Days)*86400
	} else if req.Days != 0 {
		fail(w, 400, "有效期需为 1 至 365 天")
		return
	}
	if req.Expires <= now || req.Expires > now+365*86400 {
		fail(w, 400, "请选择一年内的到期时间")
		return
	}
	id, err := uuid.NewV7()
	if err != nil {
		internalError(w, err)
		return
	}
	t := token{ID: id.String(), UserID: u.ID, Username: u.Name, Name: req.Name, Status: "active", Created: now, Expires: req.Expires}
	if req.Port == 0 {
		req.Port = 3000
	}
	if req.Port < 1 || req.Port > 65535 {
		fail(w, 400, "本地端口需为 1 至 65535")
		return
	}
	if req.Domain == "" {
		req.Domain = "dev-" + t.ID[28:]
	}
	if !protocol.Subdomain.MatchString(req.Domain) || slices.Contains(a.cfg.Client.Reserved, req.Domain) {
		fail(w, 400, "子域名格式无效或已被系统保留")
		return
	}
	if err := a.db.issue(r.Context(), t); errors.Is(err, errQuota) {
		fail(w, 409, "有效凭证已达配额上限")
		return
	} else if err != nil {
		internalError(w, err)
		return
	}
	raw := protocol.Sign(protocol.Claims{Version: 1, KeyID: a.cfg.KeyID, ID: t.ID, Issued: now, Expires: t.Expires, MaxProxies: a.cfg.Client.Proxies}, a.signer)
	template := a.frpc(t.ID, raw, req.Domain, req.Port)
	cookie, _ := r.Cookie(a.cookieName("session"))
	a.mu.Lock()
	a.configs[t.ID] = freshConfig{Session: cookie.Value, Text: template, Expires: time.Now().Add(5 * time.Minute)}
	a.mu.Unlock()
	protocol.JSON(w, 201, map[string]any{"credential": t, "token": raw, "config": template, "subdomain": req.Domain})
}

func (a *app) frpc(id, raw, domain string, port int) string {
	return fmt.Sprintf(`serverAddr = %q
serverPort = %d
user = %q

transport.tls.enable = true
transport.heartbeatInterval = 30
transport.heartbeatTimeout = 90
metadatas.token = %q

[[proxies]]
name = "local-dev"
type = "http"
localIP = "127.0.0.1"
localPort = %d
subdomain = %q
`, a.cfg.Client.Host, a.cfg.Client.Port, id, raw, port, domain)
}

func (a *app) revoke(w http.ResponseWriter, r *http.Request, u user) {
	id := r.PathValue("id")
	var expires int64
	err := a.db.QueryRowContext(r.Context(), `UPDATE tokens SET status='revoked',revoked_at=coalesce(revoked_at,?)
 WHERE id=? AND (user_id=? OR ?='admin') RETURNING expires_at`, time.Now().Unix(), id, u.ID, u.Role).Scan(&expires)
	if errors.Is(err, sql.ErrNoRows) {
		fail(w, 404, "凭证不存在")
		return
	}
	if err != nil {
		internalError(w, err)
		return
	}
	a.mu.Lock()
	delete(a.configs, id)
	a.mu.Unlock()
	a.pushes.Go(func() { a.broadcast(protocol.TokenRequest{ID: id, Expires: expires}) })
	w.WriteHeader(204)
}

// Plaintext is only held for the short issuance window and never saved to SQLite.
type freshConfig struct {
	Session, Text, Code  string
	Expires, CodeExpires time.Time
}

func (a *app) active(r *http.Request, id string) (bool, error) {
	var active bool
	err := a.db.QueryRowContext(r.Context(), `SELECT EXISTS(SELECT 1 FROM tokens WHERE id=? AND status='active' AND expires_at>?)`, id, time.Now().Unix()).Scan(&active)
	return active, err
}

func (a *app) bootstrap(w http.ResponseWriter, r *http.Request, _ user) {
	id := r.PathValue("id")
	cookie, _ := r.Cookie(a.cookieName("session"))
	active, err := a.active(r, id)
	if err != nil {
		internalError(w, err)
		return
	}
	a.mu.Lock()
	cfg := a.configs[id]
	now := time.Now()
	if !active || cfg.Session != cookie.Value || !cfg.Expires.After(now) {
		a.mu.Unlock()
		fail(w, 410, "配置下发窗口已关闭")
		return
	}
	cfg.Code = protocol.Random()
	cfg.CodeExpires = now.Add(time.Minute)
	a.configs[id] = cfg
	a.mu.Unlock()
	protocol.JSON(w, 201, map[string]any{"code": cfg.Code, "expires_at": cfg.CodeExpires.Unix(), "url": a.cfg.BaseURL + "/api/v1/bootstrap"})
}

func (a *app) redeem(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Code string `json:"code"`
	}
	if !decode(w, r, &req) {
		return
	}
	a.mu.Lock()
	var id, content string
	for tid, cfg := range a.configs {
		if req.Code != "" && cfg.Code == req.Code && cfg.CodeExpires.After(time.Now()) {
			id, content = tid, cfg.Text
			delete(a.configs, tid)
			break
		}
	}
	a.mu.Unlock()
	if id == "" {
		fail(w, 410, "下发码无效或已过期")
		return
	}
	active, err := a.active(r, id)
	if err != nil {
		internalError(w, err)
		return
	}
	if !active {
		fail(w, 410, "凭证已失效")
		return
	}
	w.Header().Set("Content-Type", "application/toml; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="frpc.toml"`)
	_, _ = w.Write([]byte(content))
}
