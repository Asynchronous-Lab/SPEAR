package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
)

const Prefix = "spear_"

var (
	Subdomain = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{1,30}[a-z0-9])?$`)
	NodeID    = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	Reserved  = []string{"www", "api", "admin", "aegis", "spear", "mail", "ns1", "ns2", "exit"}
	raw       = base64.RawURLEncoding.Strict()
)

func Random() string {
	b := make([]byte, 32)
	rand.Read(b)
	return raw.EncodeToString(b)
}

func ValidID(s string) bool {
	id, err := uuid.Parse(s)
	return err == nil && id.Version() == 7 && id.Variant() == uuid.RFC4122 && id.String() == s
}

type Claims struct {
	Version    int    `json:"v"`
	KeyID      string `json:"kid,omitempty"`
	ID         string `json:"tid"`
	Issued     int64  `json:"iat"`
	Expires    int64  `json:"exp"`
	MaxProxies int    `json:"max_p,omitempty"`
}

func Sign(c Claims, key ed25519.PrivateKey) string {
	data, _ := json.Marshal(c)
	message := Prefix + raw.EncodeToString(data)
	return message + "." + raw.EncodeToString(ed25519.Sign(key, []byte(message)))
}

func Verify(token, user string, keys map[string]ed25519.PublicKey, now time.Time) (Claims, error) {
	invalid := errors.New("invalid credential")
	var claims Claims
	if len(token) > 2048 || !strings.HasPrefix(token, Prefix) || strings.ContainsAny(token, "\r\n") {
		return claims, invalid
	}
	message, sig, ok := strings.Cut(token, ".")
	signature, err := raw.DecodeString(sig)
	if !ok || err != nil || len(signature) != ed25519.SignatureSize {
		return claims, invalid
	}
	data, err := raw.DecodeString(message[len(Prefix):])
	if err != nil {
		return claims, invalid
	}
	// Only use the untrusted key ID for lookup until the signature is verified.
	var header struct {
		KeyID string `json:"kid"`
	}
	if json.Unmarshal(data, &header) != nil {
		return claims, invalid
	}
	key := keys[header.KeyID]
	if header.KeyID == "" && len(keys) == 1 {
		for _, k := range keys {
			key = k
		}
	}
	if len(key) != ed25519.PublicKeySize || !ed25519.Verify(key, []byte(message), signature) {
		return claims, invalid
	}
	if json.Unmarshal(data, &claims) != nil || claims.Version != 1 || claims.ID != user || !ValidID(user) {
		return Claims{}, invalid
	}
	if claims.MaxProxies < 0 || claims.Issued <= 0 || claims.Issued > now.Unix()+30 || claims.Expires <= claims.Issued {
		return Claims{}, invalid
	}
	if claims.Expires <= now.Unix() {
		return Claims{}, errors.New("credential expired")
	}
	return claims, nil
}
