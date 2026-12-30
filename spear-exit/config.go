package main

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"slices"
	"time"

	"asynclab.top/spear/internal/protocol"
	v1 "github.com/fatedier/frp/pkg/config/v1"
)

type config struct {
	NodeID     string                     `yaml:"node_id"`
	Secret     protocol.Secret            `yaml:"node_secret"`
	PublicKeys map[string]protocol.Secret `yaml:"ed25519_public_keys"`
	Server     struct {
		URL   string        `yaml:"verify_url"`
		Cache time.Duration `yaml:"verify_cache_ttl"`
		Grace time.Duration `yaml:"fail_open_on_ping_grace"`
	} `yaml:"server"`
	FRP struct {
		Bind      string `yaml:"bind_addr"`
		Port      int    `yaml:"bind_port"`
		VHost     int    `yaml:"vhost_http_port"`
		Domain    string `yaml:"subdomain_host"`
		Force     bool   `yaml:"tls_force"`
		Cert      string `yaml:"tls_cert_file"`
		Key       string `yaml:"tls_key_file"`
		Heartbeat int64  `yaml:"heartbeat_timeout"`
		Pool      int64  `yaml:"max_pool_count"`
	} `yaml:"frp"`
	Policy struct {
		Single   bool          `yaml:"single_conn_per_token"`
		TTL      time.Duration `yaml:"lease_ttl"`
		Max      int           `yaml:"default_max_proxies"`
		Types    []string      `yaml:"allowed_proxy_types"`
		Reserved []string      `yaml:"reserved_subdomains"`
	} `yaml:"policy"`
	Admin struct {
		Addr string `yaml:"listen_addr"`
		Kick bool   `yaml:"enable_instant_kick"`
	} `yaml:"internal_admin"`
}

func defaults() config {
	var c config
	c.Server.URL = "https://spear.asynclab.top" + protocol.VerifyPath
	c.Server.Cache = time.Minute
	c.Server.Grace = 3 * time.Minute
	c.FRP.Bind = "0.0.0.0"
	c.FRP.Port = 7000
	c.FRP.VHost = 8080
	c.FRP.Domain = "spear.asynclab.top"
	c.FRP.Force = true
	c.FRP.Heartbeat = 90
	c.FRP.Pool = 5
	c.Policy.Single = true
	c.Policy.TTL = 90 * time.Second
	c.Policy.Max = 3
	c.Policy.Types = []string{"http"}
	c.Policy.Reserved = protocol.Reserved
	c.Admin.Addr = "127.0.0.1:19001"
	return c
}

func (c config) validate() error {
	if !protocol.NodeID.MatchString(c.NodeID) || len(c.Secret) < 32 || len(c.PublicKeys) == 0 {
		return errors.New("invalid node_id, node_secret or ed25519_public_keys")
	}
	if !protocol.ValidURL(c.Server.URL, protocol.VerifyPath) || c.Server.Cache < 0 || c.Server.Grace < 0 {
		return errors.New("invalid verification endpoint or durations")
	}
	f := c.FRP
	if !f.Force || (f.Cert == "") != (f.Key == "") {
		return errors.New("TLS is required, provide both certificate and key or leave both empty")
	}
	if f.Port < 1 || f.Port > 65535 || f.VHost < 1 || f.VHost > 65535 || f.VHost == f.Port {
		return errors.New("invalid frp bind_port or vhost_http_port")
	}
	if f.Bind == "" || f.Domain == "" || f.Pool < 1 || f.Heartbeat <= 0 {
		return errors.New("invalid frp bind address, domain, pool count or heartbeat timeout")
	}
	if !slices.Equal(c.Policy.Types, []string{"http"}) || c.Policy.Max <= 0 || c.Policy.TTL <= 0 {
		return errors.New("policy requires HTTP only, a positive lease TTL and a positive proxy quota")
	}
	host, _, err := net.SplitHostPort(c.Admin.Addr)
	if err != nil || !net.ParseIP(host).IsLoopback() {
		return errors.New("internal_admin must listen on a loopback IP behind the HTTPS proxy")
	}
	return nil
}

func (c config) keys() (map[string]ed25519.PublicKey, error) {
	keys := make(map[string]ed25519.PublicKey)
	for id, secret := range c.PublicKeys {
		bytes, err := secret.Key()
		if err != nil {
			return nil, fmt.Errorf("public key %q: %w", id, err)
		}
		keys[id] = ed25519.PublicKey(bytes)
	}
	return keys, nil
}

func (c config) engine(pluginAddr, path string) (*v1.ServerConfig, error) {
	f := c.FRP
	cfg := &v1.ServerConfig{BindAddr: "127.0.0.1", ProxyBindAddr: "127.0.0.1", VhostHTTPPort: f.VHost, SubDomainHost: f.Domain,
		HTTPPlugins: []v1.HTTPPluginOptions{{Name: "spear", Addr: pluginAddr, Path: path, TimeoutSeconds: 6, Ops: []string{"Login", "NewProxy", "CloseProxy", "Ping"}}},
	}
	cfg.Transport.TLS.Force = true
	cfg.Transport.TLS.CertFile = f.Cert
	cfg.Transport.TLS.KeyFile = f.Key
	cfg.Transport.HeartbeatTimeout = f.Heartbeat
	cfg.Transport.MaxPoolCount = f.Pool
	if err := cfg.Complete(); err != nil {
		return nil, err
	}
	// NewService always allocates its own listener. Only the tracked listener is public.
	cfg.BindPort = 0
	return cfg, nil
}
