package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"asynclab.top/spear/internal/protocol"
	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"
)

const sessionTTL = 12 * time.Hour
const loginTTL = 10 * time.Minute

type session struct {
	UserID  string
	Expires time.Time
}

type loginFlow struct {
	Verifier, Nonce string
	Expires         time.Time
}

type credentials struct {
	oauth    oauth2.Config
	verifier *oidc.IDTokenVerifier
}

type identity struct {
	mu     sync.Mutex
	client *credentials
}

// Discovery is lazy so existing tunnels can still be verified when AEGIS is offline.
func (a *app) provider(ctx context.Context) (*credentials, error) {
	a.identity.mu.Lock()
	defer a.identity.mu.Unlock()
	if a.identity.client != nil {
		return a.identity.client, nil
	}
	cfg := a.cfg.OIDC
	p, err := oidc.NewProvider(ctx, cfg.Issuer)
	if err != nil {
		return nil, err
	}
	a.identity.client = &credentials{oauth: oauth2.Config{
		ClientID: cfg.ClientID, ClientSecret: string(cfg.Secret), Endpoint: p.Endpoint(),
		RedirectURL: a.cfg.BaseURL + "/callback", Scopes: []string{oidc.ScopeOpenID, "profile", "email"},
	}, verifier: p.Verifier(&oidc.Config{ClientID: cfg.ClientID})}
	return a.identity.client, nil
}

func (a *app) cookieName(name string) string {
	if strings.HasPrefix(a.cfg.BaseURL, "https://") {
		return "__Host-spear-" + name
	}
	return "spear-" + name
}

func (a *app) setCookie(w http.ResponseWriter, name, value string, age time.Duration) {
	http.SetCookie(w, &http.Cookie{Name: a.cookieName(name), Value: value, Path: "/", HttpOnly: true,
		Secure: strings.HasPrefix(a.cfg.BaseURL, "https://"), SameSite: http.SameSiteLaxMode, MaxAge: int(age / time.Second)})
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	p, err := a.provider(ctx)
	if err != nil {
		slog.Error("OIDC discovery failed", "error", err)
		http.Error(w, "暂时无法连接 AEGIS，请稍后重试。", 502)
		return
	}
	state := protocol.Random()
	flow := loginFlow{Verifier: oauth2.GenerateVerifier(), Nonce: protocol.Random(), Expires: time.Now().Add(loginTTL)}
	a.mu.Lock()
	a.logins[state] = flow
	a.mu.Unlock()
	a.setCookie(w, "state", state, loginTTL)
	http.Redirect(w, r, p.oauth.AuthCodeURL(state, oauth2.S256ChallengeOption(flow.Verifier), oidc.Nonce(flow.Nonce)), http.StatusFound)
}

func (p *credentials) exchange(ctx context.Context, flow loginFlow, code string) (user, error) {
	tok, err := p.oauth.Exchange(ctx, code, oauth2.VerifierOption(flow.Verifier))
	if err != nil {
		return user{}, errors.New("authorization code exchange failed")
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := p.verifier.Verify(ctx, raw)
	if err != nil || id.Subject == "" || id.Nonce != flow.Nonce {
		return user{}, errors.New("invalid ID token or nonce")
	}
	var profile struct {
		Name        string `json:"name"`
		Username    string `json:"preferred_username"`
		DisplayName string `json:"displayName"`
		Email       string `json:"email"`
		Forbidden   bool   `json:"isForbidden"`
	}
	if id.Claims(&profile) != nil || profile.Forbidden {
		return user{}, errors.New("invalid or disabled account")
	}
	u := user{ID: id.Subject, Email: profile.Email, Name: id.Subject}
	for _, v := range []string{profile.DisplayName, profile.Username, profile.Name, profile.Email} {
		if strings.TrimSpace(v) != "" {
			u.Name = v
			break
		}
	}
	return u, nil
}

func (a *app) callback(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	state := q.Get("state")
	cookie, err := r.Cookie(a.cookieName("state"))
	if err != nil || state == "" || subtle.ConstantTimeCompare([]byte(cookie.Value), []byte(state)) != 1 {
		fail(w, 400, "登录状态无效，请重新登录")
		return
	}
	a.mu.Lock()
	flow, ok := a.logins[state]
	delete(a.logins, state)
	a.mu.Unlock()
	a.setCookie(w, "state", "", -time.Second)
	if !ok || !flow.Expires.After(time.Now()) || q.Get("code") == "" || q.Get("error") != "" || q.Get("iss") != "" && q.Get("iss") != a.cfg.OIDC.Issuer {
		http.Redirect(w, r, "/?login=failed", http.StatusSeeOther)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
	defer cancel()
	p, err := a.provider(ctx)
	if err != nil {
		fail(w, 502, "AEGIS 暂时不可用")
		return
	}
	u, err := p.exchange(ctx, flow, q.Get("code"))
	if err != nil {
		slog.Warn("OIDC callback rejected", "reason", err)
		http.Redirect(w, r, "/?login=failed", http.StatusSeeOther)
		return
	}
	if err := a.syncUser(ctx, u); err != nil {
		internalError(w, err)
		return
	}
	sid := protocol.Random()
	a.mu.Lock()
	if old, err := r.Cookie(a.cookieName("session")); err == nil {
		delete(a.sessions, old.Value)
	}
	a.sessions[sid] = session{u.ID, time.Now().Add(sessionTTL)}
	a.mu.Unlock()
	a.setCookie(w, "session", sid, sessionTTL)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

type handler func(http.ResponseWriter, *http.Request, user)

func (a *app) currentUser(r *http.Request) (*user, error) {
	cookie, err := r.Cookie(a.cookieName("session"))
	if err != nil {
		return nil, nil
	}
	a.mu.Lock()
	sess := a.sessions[cookie.Value]
	a.mu.Unlock()
	if !sess.Expires.After(time.Now()) {
		return nil, nil
	}
	u, err := scanUser(a.db.QueryRowContext(r.Context(), usersSQL+" WHERE id=?", time.Now().Unix(), sess.UserID))
	return &u, err
}

func (a *app) sessionInfo(w http.ResponseWriter, r *http.Request) {
	u, err := a.currentUser(r)
	if err != nil {
		internalError(w, err)
		return
	}
	info := map[string]any{"user": u, "domain": a.cfg.Client.Domain}
	if u != nil {
		info["server_addr"] = a.cfg.Client.Host
		info["server_port"] = a.cfg.Client.Port
		info["max_proxies"] = a.cfg.Client.Proxies
	}
	protocol.JSON(w, 200, info)
}

func (a *app) authenticated(admin bool, next handler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := a.currentUser(r)
		if u == nil {
			fail(w, 401, "登录已过期")
			return
		}
		if err != nil {
			internalError(w, err)
			return
		}
		if admin && u.Role != "admin" {
			fail(w, 403, "需要管理员权限")
			return
		}
		next(w, r, *u)
	}
}

func (a *app) logout(w http.ResponseWriter, r *http.Request, _ user) {
	cookie, _ := r.Cookie(a.cookieName("session"))
	a.mu.Lock()
	delete(a.sessions, cookie.Value)
	for id, cfg := range a.configs {
		if cfg.Session == cookie.Value {
			delete(a.configs, id)
		}
	}
	a.mu.Unlock()
	a.setCookie(w, "session", "", -time.Second)
	w.WriteHeader(204)
}
