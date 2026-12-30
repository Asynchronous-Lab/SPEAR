package main

import (
	"database/sql"
	"net/http"
	"time"

	"asynclab.top/spear/internal/protocol"
)

func (a *app) users(w http.ResponseWriter, r *http.Request, _ user) {
	rows, err := a.db.QueryContext(r.Context(), usersSQL+" ORDER BY created_at DESC", time.Now().Unix())
	if err != nil {
		internalError(w, err)
		return
	}
	defer rows.Close()
	list := []user{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			internalError(w, err)
			return
		}
		list = append(list, u)
	}
	if err := rows.Err(); err != nil {
		internalError(w, err)
		return
	}
	protocol.JSON(w, 200, map[string]any{"users": list})
}

func (a *app) quota(w http.ResponseWriter, r *http.Request, _ user) {
	var req struct {
		Limit *int `json:"max_tokens"`
	}
	if !decode(w, r, &req) {
		return
	}
	if req.Limit == nil || *req.Limit < 0 {
		fail(w, 400, "配额须为非负整数")
		return
	}
	result, err := a.db.ExecContext(r.Context(), "UPDATE users SET max_tokens=? WHERE id=?", *req.Limit, r.PathValue("id"))
	completeUpdate(w, result, err)
}

func completeUpdate(w http.ResponseWriter, result sql.Result, err error) {
	if err != nil {
		internalError(w, err)
		return
	}
	n, err := result.RowsAffected()
	if err != nil {
		internalError(w, err)
		return
	}
	if n == 0 {
		fail(w, 404, "记录不存在")
		return
	}
	w.WriteHeader(204)
}
