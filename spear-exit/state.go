package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"maps"
	"net"
	"sync"
	"time"

	"asynclab.top/spear/internal/protocol"
)

type lease struct {
	tid, runID               string
	conn                     *trackedConn
	expires, until, verified time.Time
	limit                    int
	proxies                  map[string]string
}

// frp sends asynchronous CloseProxy events after TCP teardown.
type closingRun struct {
	proxies map[string]string
	expires time.Time
}

type state struct {
	cfg     config
	keys    map[string]ed25519.PublicKey
	mu      sync.Mutex
	conns   map[string]*trackedConn
	runs    map[string]*lease
	tokens  map[string]map[string]*lease
	domains map[string]*lease
	revoked map[string]time.Time
	closing map[string]closingRun
}

func newState(cfg config, keys map[string]ed25519.PublicKey) *state {
	return &state{
		cfg: cfg, keys: keys, conns: make(map[string]*trackedConn),
		runs: make(map[string]*lease), tokens: make(map[string]map[string]*lease),
		domains: make(map[string]*lease), revoked: make(map[string]time.Time),
		closing: make(map[string]closingRun),
	}
}

type trackingListener struct {
	net.Listener
	state *state
}

type trackedConn struct {
	net.Conn
	owner *state
	addr  string
	lease *lease
	once  sync.Once
}

func (l *trackingListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return l.state.track(conn), nil
}

func (s *state) track(conn net.Conn) *trackedConn {
	c := &trackedConn{Conn: conn, owner: s, addr: conn.RemoteAddr().String()}
	s.mu.Lock()
	s.conns[c.addr] = c
	s.mu.Unlock()
	return c
}

func (c *trackedConn) Close() error {
	var err error
	c.once.Do(func() {
		err = c.Conn.Close()
		s := c.owner
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.conns[c.addr] == c {
			delete(s.conns, c.addr)
		}
		if c.lease != nil {
			s.remove(c.lease)
		}
	})
	return err
}

// All changes to the run, token and subdomain indexes happen under the same lock.
func (s *state) remove(l *lease) {
	if s.runs[l.runID] != l {
		return
	}
	delete(s.runs, l.runID)
	if len(l.proxies) > 0 {
		s.closing[l.runID] = closingRun{l.proxies, time.Now().Add(time.Duration(s.cfg.FRP.Heartbeat+30) * time.Second)}
	}
	delete(s.tokens[l.tid], l.runID)
	if len(s.tokens[l.tid]) == 0 {
		delete(s.tokens, l.tid)
	}
	for _, domain := range l.proxies {
		if s.domains[domain] == l {
			delete(s.domains, domain)
		}
	}
}

func (s *state) active(tid, run string, now time.Time) *lease {
	l := s.runs[run]
	if l == nil || l.tid != tid {
		return nil
	}
	if !now.Before(l.until) || !now.Before(l.expires) || s.revoked[tid].After(now) {
		s.remove(l)
		if s.cfg.Admin.Kick {
			go l.conn.Close()
		}
		return nil
	}
	return l
}

func (s *state) revoke(id string, expires int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	until := time.Unix(expires, 0)
	for _, l := range s.tokens[id] {
		if l.expires.After(until) {
			until = l.expires
		}
		s.remove(l)
		if s.cfg.Admin.Kick {
			go l.conn.Close()
		}
	}
	if expires == 0 && until.Unix() == 0 {
		until = time.Now().Add(365 * 24 * time.Hour)
	}
	if until.After(s.revoked[id]) {
		s.revoked[id] = until
	}
}

func (s *state) sweep(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-ticker.C:
			s.mu.Lock()
			for _, l := range s.runs {
				s.active(l.tid, l.runID, now)
			}
			maps.DeleteFunc(s.revoked, func(_ string, until time.Time) bool { return !until.After(now) })
			maps.DeleteFunc(s.closing, func(_ string, run closingRun) bool { return !run.expires.After(now) })
			s.mu.Unlock()
		}
	}
}

func (s *state) closeAll() {
	s.mu.Lock()
	conns := maps.Clone(s.conns)
	s.mu.Unlock()
	for _, c := range conns {
		c.Close()
	}
}

func (s *state) admit(c *trackedConn, claims protocol.Claims, previous string, now time.Time) error {
	if c == nil || s.conns[c.addr] != c || c.lease != nil {
		return errors.New("unknown or used connection")
	}
	if claims.Expires <= now.Unix() {
		return errors.New("credential expired")
	}
	if s.revoked[claims.ID].After(now) {
		return errors.New("credential revoked")
	}
	if old := s.runs[previous]; old != nil && old.tid != claims.ID {
		return errors.New("invalid run ID")
	}
	if s.cfg.Policy.Single {
		for run := range s.tokens[claims.ID] {
			if run != previous && s.active(claims.ID, run, now) != nil {
				return errors.New("credential already in use")
			}
		}
	}
	return nil
}
