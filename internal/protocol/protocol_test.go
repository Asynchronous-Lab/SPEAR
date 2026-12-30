package protocol

import (
	"crypto/ed25519"
	"encoding/hex"
	"fmt"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestCredential(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PublicKey{"v1": pub}
	now := time.Now()
	c := Claims{Version: 1, KeyID: "v1", ID: uuid.Must(uuid.NewV7()).String(), Issued: now.Unix(), Expires: now.Unix() + 60, MaxProxies: 3}
	raw := Sign(c, priv)
	if got, err := Verify(raw, c.ID, keys, now); err != nil || got != c {
		t.Fatalf("invalid round trip: %v", err)
	}
	if _, err := Verify(raw, c.ID, keys, now.Add(time.Minute)); err == nil {
		t.Fatal("accepted at expiration boundary")
	}
	if _, err := Verify(raw, uuid.Must(uuid.NewV7()).String(), keys, now); err == nil {
		t.Fatal("accepted wrong owner")
	}
	if _, err := Verify(raw+"x", c.ID, keys, now); err == nil {
		t.Fatal("accepted modified signature")
	}
	c.KeyID = "missing"
	if _, err := Verify(Sign(c, priv), c.ID, keys, now); err == nil {
		t.Fatal("accepted unknown key")
	}
}

func TestNodeAuthentication(t *testing.T) {
	id := uuid.Must(uuid.NewV7()).String()
	body := fmt.Sprintf(`{"token_id":%q}`, id)
	secret := Random()
	for _, tc := range []struct {
		name          string
		seconds       int64
		path, content string
		valid         bool
	}{
		{"valid", 0, VerifyPath, body, true},
		{"late", -60, VerifyPath, body, false},
		{"early", 60, VerifyPath, body, false},
		{"different path", 0, RevokePath, body, false},
		{"different body", 0, VerifyPath, body + " ", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ts := strconv.FormatInt(time.Now().Unix()+tc.seconds, 10)
			req := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.content))
			req.Header.Set(NodeHeader, "sg")
			req.Header.Set(timestampHeader, ts)
			req.Header.Set(signatureHeader, hex.EncodeToString(mac(secret, "POST", VerifyPath, ts, []byte(body))))
			got, err := Authenticate(req, "sg", secret)
			if (err == nil) != tc.valid || tc.valid && got.ID != id {
				t.Fatalf("unexpected result: %v", err)
			}
		})
	}
}
