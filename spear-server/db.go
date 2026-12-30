package main

import (
	"context"
	"crypto/cipher"
	"database/sql"
	_ "embed"
	"errors"
	"fmt"
	"slices"
	"time"

	"asynclab.top/spear/internal/protocol"
	_ "modernc.org/sqlite"
)

//go:embed schema.sql
var schema string

type store struct {
	*sql.DB
	box cipher.AEAD
}

func openStore(cfg config, box cipher.AEAD) (*store, error) {
	db, err := sql.Open("sqlite", cfg.Database+"?_pragma=busy_timeout(5000)&_pragma=foreign_keys(1)&_txlock=immediate")
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &store{db, box}
	if err := s.init(cfg.Initial); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

func (s *store) init(initial *node) error {
	tx, err := s.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var version int
	if err := tx.QueryRow("PRAGMA user_version").Scan(&version); err != nil {
		return err
	}
	if version > 1 {
		return fmt.Errorf("unsupported database version %d", version)
	}
	if version == 0 {
		if _, err := tx.Exec(schema); err != nil {
			return err
		}
		if initial != nil {
			_, err := tx.Exec(`INSERT OR IGNORE INTO exit_nodes(id,name,internal_url,secret_enc,enabled)
				VALUES(?,?,?,?,?)`, initial.ID, initial.Name, initial.URL, s.encrypt(initial.ID, initial.Secret), initial.Enabled)
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec("PRAGMA user_version=1"); err != nil {
			return err
		}
	}
	var id, sealed string
	err = tx.QueryRow("SELECT id,secret_enc FROM exit_nodes LIMIT 1").Scan(&id, &sealed)
	if err == nil {
		if _, err := s.decrypt(id, sealed); err != nil {
			return errors.New("cannot decrypt node secret, check storage_key")
		}
	} else if !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	return tx.Commit()
}

type user struct {
	ID     string `json:"id"`
	Name   string `json:"username"`
	Email  string `json:"email"`
	Role   string `json:"role"`
	Limit  int    `json:"max_tokens"`
	Active int    `json:"active"`
}

func (a *app) syncUser(ctx context.Context, u user) error {
	role := "member"
	if slices.Contains(a.cfg.Admins, u.ID) {
		role = "admin"
	}
	_, err := a.db.ExecContext(ctx, `INSERT INTO users(id,username,email,role,created_at) VALUES(?,?,?,?,?)
 ON CONFLICT(id) DO UPDATE SET username=excluded.username,email=excluded.email,role=excluded.role`, u.ID, u.Name, u.Email, role, time.Now().Unix())
	return err
}

const usersSQL = `SELECT id,username,coalesce(email,''),role,max_tokens,
 (SELECT count(*) FROM tokens WHERE user_id=users.id AND status='active' AND expires_at>?) FROM users`

func scanUser(row interface{ Scan(...any) error }) (user, error) {
	var u user
	err := row.Scan(&u.ID, &u.Name, &u.Email, &u.Role, &u.Limit, &u.Active)
	return u, err
}

type token struct {
	ID       string `json:"id"`
	UserID   string `json:"user_id"`
	Username string `json:"username"`
	Name     string `json:"name"`
	Status   string `json:"status"`
	Created  int64  `json:"created_at"`
	Expires  int64  `json:"expires_at"`
	Revoked  *int64 `json:"revoked_at"`
	Seen     *int64 `json:"last_seen_at"`
}

var errQuota = errors.New("credential quota exhausted")

func (s *store) issue(ctx context.Context, t token) error {
	// BEGIN IMMEDIATE serializes the count and insert even across SQLite connections.
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	u, err := scanUser(tx.QueryRowContext(ctx, usersSQL+" WHERE id=?", time.Now().Unix(), t.UserID))
	if err != nil {
		return err
	}
	if u.Active >= u.Limit {
		return errQuota
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO tokens(id,user_id,name,expires_at,created_at) VALUES(?,?,?,?,?)`, t.ID, t.UserID, t.Name, t.Expires, t.Created)
	if err != nil {
		return err
	}
	return tx.Commit()
}

func (s *store) listTokens(ctx context.Context, owner, search string, limit, offset int) ([]token, int, error) {
	sqlFrom := ` FROM tokens t JOIN users u ON u.id=t.user_id WHERE 1=1`
	args := []any{}
	if owner != "" {
		sqlFrom += " AND t.user_id=?"
		args = append(args, owner)
	}
	if search != "" {
		sqlFrom += ` AND (instr(lower(t.name),lower(?))>0 OR instr(lower(t.id),lower(?))>0 OR instr(lower(u.username),lower(?))>0 OR instr(lower(t.user_id),lower(?))>0)`
		args = append(args, search, search, search, search)
	}
	var total int
	if err := s.QueryRowContext(ctx, "SELECT count(*)"+sqlFrom, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	columns := `SELECT t.id,t.user_id,u.username,t.name,t.status,t.created_at,t.expires_at,t.revoked_at,t.last_seen_at`
	rows, err := s.QueryContext(ctx, columns+sqlFrom+" ORDER BY t.id DESC LIMIT ? OFFSET ?", append(args, limit, offset)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	now := time.Now().Unix()
	list := []token{}
	for rows.Next() {
		var t token
		if err := rows.Scan(&t.ID, &t.UserID, &t.Username, &t.Name, &t.Status, &t.Created, &t.Expires, &t.Revoked, &t.Seen); err != nil {
			return nil, 0, err
		}
		if t.Status == "active" && t.Expires <= now {
			t.Status = "expired"
		}
		list = append(list, t)
	}
	return list, total, rows.Err()
}

func (s *store) verify(ctx context.Context, id string) (protocol.Verdict, error) {
	var result protocol.Verdict
	tx, err := s.BeginTx(ctx, nil)
	if err != nil {
		return result, err
	}
	defer tx.Rollback()
	var state string
	var exp int64
	err = tx.QueryRowContext(ctx, "SELECT status,expires_at FROM tokens WHERE id=?", id).Scan(&state, &exp)
	if errors.Is(err, sql.ErrNoRows) {
		return protocol.Verdict{Reason: "not_found"}, nil
	}
	if err != nil {
		return result, err
	}
	now := time.Now().Unix()
	if state != "active" {
		return protocol.Verdict{Reason: "revoked"}, nil
	}
	if exp <= now {
		return protocol.Verdict{Reason: "expired"}, nil
	}
	if _, err = tx.ExecContext(ctx, "UPDATE tokens SET last_seen_at=? WHERE id=?", now, id); err != nil {
		return result, err
	}
	return protocol.Verdict{Valid: true, Status: "active", Expires: exp}, tx.Commit()
}
