package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"asynclab.top/spear/internal/protocol"
)

func testApp(t *testing.T) *app {
	t.Helper()
	var cfg config
	cfg.BaseURL = "http://localhost:8080"
	cfg.Database = filepath.Join(t.TempDir(), "spear.db")
	cfg.StorageKey = protocol.Secret(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)))
	cfg.Seed = protocol.Secret(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{2}, 32)))
	cfg.KeyID = "v1"
	cfg.Client.Proxies = 3
	cfg.Client.Host = "127.0.0.1"
	cfg.Client.Port = 7000
	cfg.Admins = []string{"admin"}
	cfg.Initial = &node{ID: "exit", Name: "exit", Secret: protocol.Secret(protocol.Random()), Enabled: true}
	a, err := newApp(cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { a.pushes.Wait(); a.db.Close() })
	for _, id := range []string{"admin", "owner", "other"} {
		if err := a.syncUser(t.Context(), user{ID: id, Name: id}); err != nil {
			t.Fatal(err)
		}
		a.sessions[id] = session{UserID: id, Expires: time.Now().Add(time.Hour)}
	}
	return a
}

func call(h http.Handler, method, path, sessionID, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.AddCookie(&http.Cookie{Name: "spear-session", Value: sessionID})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

const tokenPath = "/api/v1/tokens"
const issueBody = `{"name":"lab","expires_in_days":1}`

func TestQuotaAndOneTimeExchange(t *testing.T) {
	a := testApp(t)
	h := a.routes()
	const quota = "/api/v1/admin/users/owner/quota"
	if call(h, "PATCH", quota, "owner", `{"max_tokens":1}`).Code != 403 {
		t.Fatal("member changed quota")
	}
	if call(h, "PATCH", quota, "admin", `{"max_tokens":1}`).Code != 204 {
		t.Fatal("admin quota update failed")
	}
	// Each pair of racing requests must produce one winner, including under -race.
	race := func(path, body string, win, lose int) []byte {
		t.Helper()
		var wg sync.WaitGroup
		var results [8]*httptest.ResponseRecorder
		for i := range results {
			wg.Go(func() { results[i] = call(h, "POST", path, "owner", body) })
		}
		wg.Wait()
		var success []byte
		count := 0
		for _, r := range results {
			switch r.Code {
			case win:
				count++
				success = r.Body.Bytes()
			case lose:
			default:
				t.Fatalf("unexpected response %d", r.Code)
			}
		}
		if count != 1 {
			t.Fatalf("successes: %d", count)
		}
		return success
	}
	var issued struct {
		Credential    token
		Config, Token string
	}
	if err := json.Unmarshal(race(tokenPath, issueBody, 201, 409), &issued); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(issued.Config, issued.Token) || !strings.HasPrefix(issued.Token, protocol.Prefix) {
		t.Fatal("missing configuration")
	}
	if strings.Contains(call(h, "GET", tokenPath, "owner", "").Body.String(), issued.Token) {
		t.Fatal("credential listed in plaintext")
	}
	path := tokenPath + "/" + issued.Credential.ID
	if call(h, "DELETE", path, "other", "").Code != 404 || call(h, "POST", path+"/bootstrap-code", "other", "").Code != 410 {
		t.Fatal("cross-user access")
	}
	var grant struct{ Code string }
	response := call(h, "POST", path+"/bootstrap-code", "owner", "")
	if err := json.Unmarshal(response.Body.Bytes(), &grant); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(grant)
	if string(race("/api/v1/bootstrap", string(raw), 200, 410)) != issued.Config {
		t.Fatal("configuration changed")
	}
	if call(h, "DELETE", path, "admin", "").Code != 204 || call(h, "POST", tokenPath, "owner", issueBody).Code != 201 {
		t.Fatal("revoked token consumed quota")
	}
}

func TestNodeSync(t *testing.T) {
	a := testApp(t)
	h := a.routes()
	n := a.cfg.Initial
	var sealed string
	if err := a.db.QueryRow("SELECT secret_enc FROM exit_nodes").Scan(&sealed); err != nil || strings.Contains(sealed, string(n.Secret)) {
		t.Fatal("node secret storage invalid")
	}
	if strings.Contains(call(h, "GET", "/api/v1/admin/nodes", "admin", "").Body.String(), string(n.Secret)) {
		t.Fatal("node secret leaked")
	}
	var issued struct{ Credential token }
	if err := json.Unmarshal(call(h, "POST", tokenPath, "owner", issueBody).Body.Bytes(), &issued); err != nil {
		t.Fatal(err)
	}
	id := issued.Credential.ID
	pushed := make(chan string, 1)
	exit := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		req, err := protocol.Authenticate(r, n.ID, string(n.Secret))
		if err != nil || r.URL.Path != protocol.RevokePath || req.Expires != issued.Credential.Expires {
			t.Error("invalid revoke event")
		}
		pushed <- req.ID
		protocol.JSON(w, 200, map[string]bool{"ok": true})
	}))
	defer exit.Close()
	if _, err := a.db.Exec("UPDATE exit_nodes SET internal_url=?", exit.URL); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewServer(h)
	defer server.Close()
	verify := func(secret string, want int) {
		t.Helper()
		var v protocol.Verdict
		status, err := protocol.Post(t.Context(), server.URL+protocol.VerifyPath, n.ID, secret, protocol.TokenRequest{ID: id}, &v)
		if err != nil || status != want || v.Valid != (status == 200) {
			t.Fatalf("verify status %d, expected %d: %v", status, want, err)
		}
	}
	verify(protocol.Random(), 401)
	verify(string(n.Secret), 200)
	if call(h, "DELETE", tokenPath+"/"+id, "owner", "").Code != 204 {
		t.Fatal("revoke failed")
	}
	a.pushes.Wait()
	select {
	case got := <-pushed:
		if got != id {
			t.Fatal("wrong token revoked")
		}
	default:
		t.Fatal("no push")
	}
	verify(string(n.Secret), 403)
}

func TestNodeRegistrationAndRotation(t *testing.T) {
	a := testApp(t)
	h := a.routes()
	const path = "/api/v1/admin/nodes"
	n := node{ID: "second", Name: "Second", Secret: protocol.Secret(protocol.Random()), Enabled: true}
	create, _ := json.Marshal(n)
	if call(h, "POST", path, "admin", string(create)).Code != 201 {
		t.Fatal("registration failed")
	}
	if call(h, "POST", path, "admin", string(create)).Code != 409 {
		t.Fatal("duplicate registration accepted")
	}
	key := n.Secret
	n.Secret = ""
	n.Name = "renamed"
	for _, secret := range []protocol.Secret{"", protocol.Secret(protocol.Random())} {
		n.Secret = secret
		if secret != "" {
			key = secret
		}
		update, _ := json.Marshal(n)
		if call(h, "PUT", path+"/second", "admin", string(update)).Code != 204 {
			t.Fatal("edit failed")
		}
		if stored, err := a.db.nodeSecret(t.Context(), n.ID); err != nil || stored != string(key) {
			t.Fatal("wrong node key after edit")
		}
	}
	if call(h, "DELETE", path+"/second", "admin", "").Code != 204 {
		t.Fatal("delete failed")
	}
	if _, err := a.db.nodeSecret(t.Context(), n.ID); err == nil {
		t.Fatal("deleted node authenticated")
	}
}
