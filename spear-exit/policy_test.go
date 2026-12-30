package main

import (
	"crypto/ed25519"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"asynclab.top/spear/internal/protocol"
	"github.com/fatedier/frp/pkg/msg"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
	"github.com/google/uuid"
)

type clientConn struct {
	net.Conn
	port int
}

func (c clientConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: c.port}
}

func attach(t *testing.T, s *state, port int) string {
	t.Helper()
	local, peer := net.Pipe()
	t.Cleanup(func() { peer.Close(); local.Close() })
	return s.track(clientConn{local, port}).addr
}

type verifier struct {
	status atomic.Int32
	calls  atomic.Int32
}

func setup(t *testing.T) (*state, plugin.LoginContent, *verifier) {
	t.Helper()
	cfg := defaults()
	cfg.NodeID = "exit"
	cfg.Secret = protocol.Secret(protocol.Random())
	pub, key, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().Unix()
	c := protocol.Claims{Version: 1, ID: uuid.Must(uuid.NewV7()).String(), Issued: now, Expires: now + 600, MaxProxies: 1}
	v := &verifier{}
	v.status.Store(200)
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		v.calls.Add(1)
		if _, err := protocol.Authenticate(r, cfg.NodeID, string(cfg.Secret)); err != nil {
			t.Error(err)
		}
		status := int(v.status.Load())
		protocol.JSON(w, status, protocol.Verdict{Valid: status == 200, Expires: c.Expires, Status: "active"})
	}))
	t.Cleanup(upstream.Close)
	cfg.Server.URL = upstream.URL + protocol.VerifyPath
	s := newState(cfg, map[string]ed25519.PublicKey{"v1": pub})
	t.Cleanup(s.closeAll)
	in := plugin.LoginContent{Login: msg.Login{User: c.ID, Metas: map[string]string{"token": protocol.Sign(c, key)}}, ClientAddress: attach(t, s, 3001)}
	return s, in, v
}

func TestLoginAndProxyPolicy(t *testing.T) {
	s, in, v := setup(t)
	second := in
	second.ClientAddress = attach(t, s, 3002)
	fake := in
	fake.Metas = map[string]string{"token": "spear_invalid"}
	if s.login(t.Context(), &fake) == nil || v.calls.Load() != 0 {
		t.Fatal("invalid token reached control plane")
	}
	if err := s.login(t.Context(), &in); err != nil {
		t.Fatal(err)
	}
	if in.RunID == "" || in.Metas["token"] != "" {
		t.Fatal("missing run ID or retained secret")
	}
	if s.login(t.Context(), &second) == nil || v.calls.Load() != 1 {
		t.Fatal("duplicate connection allowed")
	}
	u := plugin.UserInfo{User: in.User, RunID: in.RunID}
	proxy := plugin.NewProxyContent{User: u, NewProxy: msg.NewProxy{ProxyType: "http", SubDomain: "demo", ProxyName: in.User + ".local"}}
	for _, change := range []func(*msg.NewProxy){
		func(m *msg.NewProxy) { m.ProxyType = "tcp" },
		func(m *msg.NewProxy) { m.SubDomain = "admin" },
		func(m *msg.NewProxy) { m.SubDomain = "foo.bar" },
		func(m *msg.NewProxy) { m.CustomDomains = []string{"other.example"} },
		func(m *msg.NewProxy) { m.Locations = []string{"/api"} },
		func(m *msg.NewProxy) { m.Group = "shared" },
		func(m *msg.NewProxy) { m.ProxyName = "someone.else" },
	} {
		modified := proxy
		change(&modified.NewProxy)
		if err := s.newProxy(modified); err == nil {
			t.Errorf("proxy accepted: %+v", modified.NewProxy)
		}
	}
	if err := s.newProxy(proxy); err != nil {
		t.Fatal(err)
	}
	next := proxy
	next.ProxyName = in.User + ".second"
	next.SubDomain = "second"
	if s.newProxy(next) == nil {
		t.Fatal("quota exceeded")
	}
	closeEvent := plugin.CloseProxyContent{User: u, CloseProxy: msg.CloseProxy{ProxyName: proxy.ProxyName}}
	if s.closeProxy(closeEvent) != "demo" {
		t.Fatal("missing close audit data")
	}
	if err := s.newProxy(next); err != nil {
		t.Fatal(err)
	}
	s.revoke(in.User, 0)
	if s.ping(t.Context(), u) == nil || s.newProxy(next) == nil || s.login(t.Context(), &second) == nil || v.calls.Load() != 1 {
		t.Fatal("revocation not enforced locally")
	}
	closeEvent.ProxyName = next.ProxyName
	if s.closeProxy(closeEvent) != "second" {
		t.Fatal("lost asynchronous close audit")
	}
}

func TestHeartbeatGrace(t *testing.T) {
	s, in, v := setup(t)
	v.status.Store(503)
	if s.login(t.Context(), &in) == nil {
		t.Fatal("login allowed during outage")
	}
	v.status.Store(200)
	if err := s.login(t.Context(), &in); err != nil {
		t.Fatal(err)
	}
	u := plugin.UserInfo{User: in.User, RunID: in.RunID}
	if s.ping(t.Context(), u) != nil || v.calls.Load() != 2 {
		t.Fatal("unexpected cache miss")
	}
	l := s.runs[in.RunID]
	l.verified = time.Now().Add(-65 * time.Second)
	v.status.Store(503)
	if s.ping(t.Context(), u) != nil || v.calls.Load() != 3 {
		t.Fatal("short outage disconnected client")
	}
	l.verified = time.Now().Add(-5 * time.Minute)
	if s.ping(t.Context(), u) == nil || len(s.runs) != 0 {
		t.Fatal("expired grace period ignored")
	}
}

func TestRevokeWhileLoginInFlight(t *testing.T) {
	s, in, _ := setup(t)
	started, release := make(chan struct{}), make(chan struct{})
	claims, err := protocol.Verify(in.Metas["token"], in.User, s.keys, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		protocol.JSON(w, 200, protocol.Verdict{Valid: true, Status: "active", Expires: claims.Expires})
	}))
	defer upstream.Close()
	s.cfg.Server.URL = upstream.URL + protocol.VerifyPath
	result := make(chan error, 1)
	go func() { result <- s.login(t.Context(), &in) }()
	select {
	case <-started:
	case err := <-result:
		t.Fatalf("premature login completion: %v", err)
	}
	s.revoke(claims.ID, claims.Expires)
	close(release)
	if <-result == nil || len(s.runs) != 0 {
		t.Fatal("stale verification restored lease")
	}
}
