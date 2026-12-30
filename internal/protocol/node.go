package protocol

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"
)

const (
	VerifyPath      = "/internal/v1/tokens/verify"
	RevokePath      = "/internal/v1/revoke"
	NodeHeader      = "X-Spear-Node-Id"
	timestampHeader = "X-Spear-Timestamp"
	signatureHeader = "X-Spear-Signature"
)

type TokenRequest struct {
	ID      string `json:"token_id"`
	Expires int64  `json:"expires_at,omitempty"`
}

type Verdict struct {
	Valid   bool   `json:"valid"`
	Status  string `json:"status,omitempty"`
	Expires int64  `json:"expires_at,omitempty"`
	Reason  string `json:"reason,omitempty"`
}

func mac(secret, method, path, timestamp string, body []byte) []byte {
	h := hmac.New(sha256.New, []byte(secret))
	fmt.Fprintf(h, "%s\n%s\n%s\n%x", method, path, timestamp, sha256.Sum256(body))
	return h.Sum(nil)
}

var client = &http.Client{Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

func Post(ctx context.Context, endpoint, id, secret string, in TokenRequest, out any) (int, error) {
	body, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	timestamp := strconv.FormatInt(time.Now().Unix(), 10)
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(NodeHeader, id)
	r.Header.Set(timestampHeader, timestamp)
	r.Header.Set(signatureHeader, hex.EncodeToString(mac(secret, r.Method, r.URL.EscapedPath(), timestamp, body)))
	resp, err := client.Do(r)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
	if err == nil {
		err = json.Unmarshal(data, out)
	}
	return resp.StatusCode, err
}

func Authenticate(r *http.Request, id, secret string) (TokenRequest, error) {
	var req TokenRequest
	invalid := errors.New("invalid node request")
	ts := r.Header.Get(timestampHeader)
	stamp, err := strconv.ParseInt(ts, 10, 64)
	now := time.Now().Unix()
	if err != nil || stamp < now-30 || stamp > now+30 || id == "" || r.Header.Get(NodeHeader) != id || len(secret) < 32 {
		return req, invalid
	}
	sig, err := hex.DecodeString(r.Header.Get(signatureHeader))
	if err != nil {
		return req, invalid
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, 4097))
	if err != nil || len(data) > 4096 || !hmac.Equal(sig, mac(secret, r.Method, r.URL.EscapedPath(), ts, data)) {
		return req, invalid
	}
	if json.Unmarshal(data, &req) != nil || !ValidID(req.ID) {
		return req, invalid
	}
	return req, nil
}

func JSON(w http.ResponseWriter, status int, body any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}
