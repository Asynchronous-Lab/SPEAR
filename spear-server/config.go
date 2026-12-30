package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"asynclab.top/spear/internal/protocol"
)

type config struct {
	Listen   string   `yaml:"listen_addr"`
	BaseURL  string   `yaml:"base_url"`
	Database string   `yaml:"database"`
	Admins   []string `yaml:"admin_subjects"`
	OIDC     struct {
		Issuer   string          `yaml:"issuer"`
		ClientID string          `yaml:"client_id"`
		Secret   protocol.Secret `yaml:"client_secret"`
	} `yaml:"oidc"`
	KeyID      string          `yaml:"key_id"`
	Seed       protocol.Secret `yaml:"ed25519_seed"`
	StorageKey protocol.Secret `yaml:"storage_key"`
	Client     struct {
		Host     string   `yaml:"server_addr"`
		Port     int      `yaml:"server_port"`
		Domain   string   `yaml:"subdomain_host"`
		Proxies  int      `yaml:"max_proxies"`
		Reserved []string `yaml:"reserved_subdomains"`
	} `yaml:"client"`
	Initial *node `yaml:"initial_node"`
}

func readConfig(path string) (config, error) {
	var c config
	c.Listen = "127.0.0.1:8080"
	c.KeyID = "v1"
	c.Database = "spear.db"
	c.Client.Host = "exit.spear.asynclab.top"
	c.Client.Port = 7000
	c.Client.Proxies = 3
	c.Client.Domain = "spear.asynclab.top"
	c.Client.Reserved = protocol.Reserved
	if err := protocol.Load(path, &c); err != nil {
		return c, err
	}
	c.BaseURL = strings.TrimRight(c.BaseURL, "/")
	c.OIDC.Issuer = strings.TrimRight(c.OIDC.Issuer, "/")
	if !protocol.ValidURL(c.BaseURL, "") || !protocol.ValidURL(c.OIDC.Issuer, "") || c.OIDC.ClientID == "" || c.OIDC.Secret == "" {
		return c, errors.New("check base_url and OIDC settings")
	}
	if c.Listen == "" || c.Database == "" || c.KeyID == "" {
		return c, errors.New("missing listen_addr, database or key_id")
	}
	if c.Client.Port < 1 || c.Client.Port > 65535 || c.Client.Host == "" || c.Client.Domain == "" || c.Client.Proxies < 1 {
		return c, errors.New("invalid frpc settings")
	}
	if c.Initial != nil && !c.Initial.valid(true) {
		return c, errors.New("invalid initial_node")
	}
	return c, nil
}

func (c config) keys() (ed25519.PrivateKey, cipher.AEAD, error) {
	seed, err := c.Seed.Key()
	if err != nil {
		return nil, nil, fmt.Errorf("ed25519_seed: %w", err)
	}
	key, err := c.StorageKey.Key()
	if err != nil {
		return nil, nil, fmt.Errorf("storage_key: %w", err)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	box, err := cipher.NewGCMWithRandomNonce(block)
	return ed25519.NewKeyFromSeed(seed), box, err
}

func generateKeys() error {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	storage := make([]byte, 32)
	rand.Read(storage)
	encode := base64.StdEncoding.EncodeToString
	fmt.Println("SPEAR_ED25519_SEED=" + encode(priv.Seed()))
	fmt.Println("SPEAR_ED25519_PUBKEY_BASE64=" + encode(pub))
	fmt.Println("SPEAR_STORAGE_KEY=" + encode(storage))
	fmt.Println("SPEAR_NODE_SECRET=" + protocol.Random())
	return nil
}
