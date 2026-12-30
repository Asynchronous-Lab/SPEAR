package protocol

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"

	"go.yaml.in/yaml/v3"
)

func Load(path string, cfg any) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	dec := yaml.NewDecoder(file)
	dec.KnownFields(true)
	return dec.Decode(cfg)
}

type Secret string

func (s *Secret) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		return errors.New("secret must be a string")
	}
	value := node.Value
	if strings.HasPrefix(value, "${") && strings.HasSuffix(value, "}") {
		name := value[2 : len(value)-1]
		value = os.Getenv(name)
		if value == "" {
			return fmt.Errorf("missing environment variable %s", name)
		}
	}
	*s = Secret(value)
	return nil
}

func (s Secret) Key() ([]byte, error) {
	key, err := base64.StdEncoding.DecodeString(string(s))
	if err != nil || len(key) != 32 {
		return nil, errors.New("expected a base64 encoded 32-byte key")
	}
	return key, nil
}

// Plain HTTP is only for same-host development or a local TLS terminator.
func ValidURL(value string, path string) bool {
	u, err := url.Parse(value)
	if err != nil || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.EscapedPath() != path {
		return false
	}
	return u.Scheme == "https" || u.Scheme == "http" && (u.Hostname() == "localhost" || net.ParseIP(u.Hostname()).IsLoopback())
}
