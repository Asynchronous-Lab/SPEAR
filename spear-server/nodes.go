package main

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"

	"asynclab.top/spear/internal/protocol"
)

type node struct {
	ID      string          `json:"id" yaml:"id"`
	Name    string          `json:"name" yaml:"name"`
	URL     string          `json:"internal_url" yaml:"internal_url"`
	Secret  protocol.Secret `json:"secret,omitempty" yaml:"secret"`
	Enabled bool            `json:"enabled" yaml:"enabled"`
}

func (n node) valid(requireSecret bool) bool {
	return protocol.NodeID.MatchString(n.ID) && len(strings.TrimSpace(n.Name)) > 0 && len(n.Name) <= 160 &&
		(len(n.Secret) >= 32 && len(n.Secret) <= 512 || !requireSecret && n.Secret == "") &&
		(n.URL == "" || protocol.ValidURL(n.URL, ""))
}

func (s *store) encrypt(id string, secret protocol.Secret) string {
	data := s.box.Seal(nil, nil, []byte(secret), []byte(id))
	return base64.StdEncoding.EncodeToString(data)
}

func (s *store) decrypt(id, encoded string) (string, error) {
	sealed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return "", err
	}
	plain, err := s.box.Open(nil, nil, sealed, []byte(id))
	return string(plain), err
}

func (a *app) saveNode(w http.ResponseWriter, r *http.Request, _ user) {
	var n node
	if !decode(w, r, &n) {
		return
	}
	if id := r.PathValue("id"); id != "" {
		n.ID = id
	}
	n.URL = strings.TrimRight(n.URL, "/")
	if !n.valid(r.Method == http.MethodPost) {
		fail(w, 400, "检查节点 ID、名称、管理地址及密钥（至少 32 字符）")
		return
	}
	if r.Method == http.MethodPut {
		var sealed any
		if n.Secret != "" {
			sealed = a.db.encrypt(n.ID, n.Secret)
		}
		result, err := a.db.ExecContext(r.Context(), `UPDATE exit_nodes SET name=?,internal_url=?,enabled=?,
			secret_enc=coalesce(?,secret_enc) WHERE id=?`, n.Name, n.URL, n.Enabled, sealed, n.ID)
		completeUpdate(w, result, err)
		return
	}
	result, err := a.db.ExecContext(r.Context(), `INSERT INTO exit_nodes(id,name,internal_url,secret_enc,enabled)
		VALUES(?,?,?,?,?) ON CONFLICT(id) DO NOTHING`, n.ID, n.Name, n.URL, a.db.encrypt(n.ID, n.Secret), n.Enabled)
	if err != nil {
		internalError(w, err)
		return
	}
	count, err := result.RowsAffected()
	if err != nil {
		internalError(w, err)
		return
	}
	if count == 0 {
		fail(w, 409, "节点 ID 已存在")
		return
	}
	protocol.JSON(w, 201, map[string]string{"id": n.ID})
}

func (a *app) removeNode(w http.ResponseWriter, r *http.Request, _ user) {
	result, err := a.db.ExecContext(r.Context(), "DELETE FROM exit_nodes WHERE id=?", r.PathValue("id"))
	completeUpdate(w, result, err)
}

func (s *store) nodes(ctx context.Context) ([]node, error) {
	rows, err := s.QueryContext(ctx, "SELECT id,name,coalesce(internal_url,''),enabled FROM exit_nodes ORDER BY id")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	list := []node{}
	for rows.Next() {
		var n node
		if err := rows.Scan(&n.ID, &n.Name, &n.URL, &n.Enabled); err != nil {
			return nil, err
		}
		list = append(list, n)
	}
	return list, rows.Err()
}

func (a *app) nodes(w http.ResponseWriter, r *http.Request, _ user) {
	list, err := a.db.nodes(r.Context())
	if err != nil {
		internalError(w, err)
		return
	}
	protocol.JSON(w, 200, map[string]any{"nodes": list})
}

func (s *store) nodeSecret(ctx context.Context, id string) (string, error) {
	var sealed string
	if err := s.QueryRowContext(ctx, "SELECT secret_enc FROM exit_nodes WHERE id=? AND enabled=1", id).Scan(&sealed); err != nil {
		return "", err
	}
	return s.decrypt(id, sealed)
}

func (a *app) verify(w http.ResponseWriter, r *http.Request) {
	id := r.Header.Get(protocol.NodeHeader)
	secret, err := a.db.nodeSecret(r.Context(), id)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		internalError(w, err)
		return
	}
	req, err := protocol.Authenticate(r, id, secret)
	if err != nil {
		fail(w, 401, "invalid node request")
		return
	}
	result, err := a.db.verify(r.Context(), req.ID)
	if err != nil {
		internalError(w, err)
		return
	}
	status := 200
	if !result.Valid {
		status = 403
	}
	if result.Reason == "not_found" {
		status = 404
	}
	protocol.JSON(w, status, result)
}

func (a *app) broadcast(req protocol.TokenRequest) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list, err := a.db.nodes(ctx)
	if err != nil {
		slog.Error("list nodes", "error", err)
		return
	}
	var sends sync.WaitGroup
	for _, n := range list {
		if !n.Enabled || n.URL == "" {
			continue
		}
		sends.Go(func() {
			secret, err := a.db.nodeSecret(ctx, n.ID)
			if err != nil {
				slog.Warn("node key unavailable", "node", n.ID)
				return
			}
			var resp struct {
				OK bool `json:"ok"`
			}
			status, err := protocol.Post(ctx, n.URL+protocol.RevokePath, n.ID, secret, req, &resp)
			if err != nil || status != 200 || !resp.OK {
				slog.Warn("revocation push failed", "node", n.ID, "tid", req.ID, "status", status)
			}
		})
	}
	sends.Wait()
}
