package main

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"time"

	"asynclab.top/spear/internal/protocol"
	"github.com/fatedier/frp/pkg/config/v1/validation"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
)

var unavailable = errors.New("control plane unavailable")

func (s *state) verify(ctx context.Context, id string, exp int64) error {
	var result protocol.Verdict
	status, err := protocol.Post(ctx, s.cfg.Server.URL, s.cfg.NodeID, string(s.cfg.Secret), protocol.TokenRequest{ID: id}, &result)
	if status == 0 || status >= 500 {
		return unavailable
	}
	if status == 403 || status == 404 {
		s.revoke(id, exp)
		return errors.New("credential inactive")
	}
	if err != nil || status != 200 || !result.Valid || result.Status != "active" || result.Expires != exp {
		return errors.New("verification rejected")
	}
	return nil
}

func (s *state) login(ctx context.Context, in *plugin.LoginContent) error {
	claims, err := protocol.Verify(in.Metas["token"], in.User, s.keys, time.Now())
	if err != nil {
		return err
	}
	s.mu.Lock()
	conn := s.conns[in.ClientAddress]
	err = s.admit(conn, claims, in.RunID, time.Now())
	s.mu.Unlock()
	if err != nil {
		return err
	}
	if err := s.verify(ctx, claims.ID, claims.Expires); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	// A competing login or a revoke may have completed during the network call.
	if err := s.admit(conn, claims, in.RunID, now); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if old := s.runs[in.RunID]; old != nil {
		s.remove(old)
		go old.conn.Close()
	}
	// Login is invoked before frps assigns RunID. Rotate it on reconnect so a late
	// CloseProxy from the old TCP connection cannot change the new lease.
	in.RunID = protocol.Random()
	ip, _, _ := net.SplitHostPort(in.ClientAddress)
	in.Metas = map[string]string{"client_ip": ip}
	in.ClientID = ""
	if claims.MaxProxies == 0 {
		claims.MaxProxies = s.cfg.Policy.Max
	}
	l := &lease{
		tid: claims.ID, runID: in.RunID, conn: conn,
		expires: time.Unix(claims.Expires, 0), limit: claims.MaxProxies,
		verified: now, until: now.Add(s.cfg.Policy.TTL), proxies: make(map[string]string),
	}
	conn.lease = l
	s.runs[l.runID] = l
	if s.tokens[l.tid] == nil {
		s.tokens[l.tid] = make(map[string]*lease)
	}
	s.tokens[l.tid][l.runID] = l
	return nil
}

func (s *state) ping(ctx context.Context, u plugin.UserInfo) error {
	s.mu.Lock()
	now := time.Now()
	l := s.active(u.User, u.RunID, now)
	if l == nil {
		s.mu.Unlock()
		return errors.New("inactive lease")
	}
	due := l.verified.Add(s.cfg.Server.Cache)
	if now.Before(due) {
		l.until = now.Add(s.cfg.Policy.TTL)
		s.mu.Unlock()
		return nil
	}
	s.mu.Unlock()
	err := s.verify(ctx, l.tid, l.expires.Unix())
	s.mu.Lock()
	defer s.mu.Unlock()
	now = time.Now()
	if s.active(u.User, u.RunID, now) != l {
		return errors.New("inactive lease")
	}
	if err == nil {
		l.verified = now
	} else if !errors.Is(err, unavailable) || !now.Before(due.Add(s.cfg.Server.Grace)) {
		s.remove(l)
		if s.cfg.Admin.Kick {
			go l.conn.Close()
		}
		return err
	}
	l.until = now.Add(s.cfg.Policy.TTL)
	return nil
}

func (s *state) newProxy(in plugin.NewProxyContent) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.active(in.User.User, in.User.RunID, time.Now())
	if l == nil {
		return errors.New("inactive lease")
	}
	if in.ProxyType != "http" {
		return errors.New("only HTTP proxies are allowed")
	}
	if len(in.CustomDomains) > 0 || !protocol.Subdomain.MatchString(in.SubDomain) || slices.Contains(s.cfg.Policy.Reserved, in.SubDomain) {
		return errors.New("invalid or reserved subdomain")
	}
	// Group, location and HTTP-user routes can otherwise share the same hostname.
	if in.Group != "" || len(in.Locations) > 0 || in.RouteByHTTPUser != "" {
		return errors.New("shared host routing is disabled")
	}
	prefix := l.tid + "."
	if !strings.HasPrefix(in.ProxyName, prefix) || in.ProxyName == prefix || validation.ValidateAnnotations(in.Annotations) != nil {
		return errors.New("invalid proxy name or annotations")
	}
	if domain, exists := l.proxies[in.ProxyName]; exists {
		if domain == in.SubDomain {
			return nil
		}
		return errors.New("proxy name in use")
	}
	if len(l.proxies) >= l.limit {
		return errors.New("proxy quota exhausted")
	}
	if s.domains[in.SubDomain] != nil {
		return errors.New("subdomain in use")
	}
	l.proxies[in.ProxyName] = in.SubDomain
	s.domains[in.SubDomain] = l
	return nil
}

func (s *state) closeProxy(in plugin.CloseProxyContent) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	l := s.runs[in.User.RunID]
	if l == nil {
		pending := s.closing[in.User.RunID]
		domain := pending.proxies[in.ProxyName]
		delete(pending.proxies, in.ProxyName)
		if len(pending.proxies) == 0 {
			delete(s.closing, in.User.RunID)
		}
		return domain
	}
	if l.tid != in.User.User {
		return ""
	}
	domain := l.proxies[in.ProxyName]
	delete(l.proxies, in.ProxyName)
	if s.domains[domain] == l {
		delete(s.domains, domain)
	}
	return domain
}
