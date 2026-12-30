package main

import (
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"os"
	"time"

	"asynclab.top/spear/internal/protocol"
	plugin "github.com/fatedier/frp/pkg/plugin/server"
)

type event struct {
	Time   time.Time `json:"timestamp"`
	Op     string    `json:"event"`
	TID    string    `json:"tid"`
	Run    string    `json:"run_id"`
	Domain string    `json:"subdomain"`
	IP     string    `json:"client_ip"`
	Result string    `json:"result"`
	Reason string    `json:"reason"`
}

func (s *state) audit(e event, err error) {
	if err == nil && e.Op == "Ping" {
		return
	}
	if !protocol.ValidID(e.TID) {
		e.TID = ""
	}
	e.Time = time.Now().UTC()
	e.Result = "allow"
	if err != nil {
		e.Result = "reject"
		e.Reason = err.Error()
	}
	_ = json.NewEncoder(os.Stdout).Encode(e)
}

func (s *state) plugin(w http.ResponseWriter, r *http.Request) {
	var request struct {
		Op      string          `json:"op"`
		Content json.RawMessage `json:"content"`
	}
	err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&request)
	if err != nil || request.Op != r.URL.Query().Get("op") {
		http.Error(w, "invalid plugin request", 400)
		return
	}
	e := event{Op: request.Op}
	response := plugin.Response{Unchange: true}
	switch request.Op {
	case "Login":
		var in plugin.LoginContent
		if err = json.Unmarshal(request.Content, &in); err == nil {
			err = s.login(r.Context(), &in)
			e.TID = in.User
			e.IP, _, _ = net.SplitHostPort(in.ClientAddress)
			if err == nil {
				e.Run = in.RunID
				response.Content = in
				response.Unchange = false
			}
		}
	case "NewProxy":
		var in plugin.NewProxyContent
		if err = json.Unmarshal(request.Content, &in); err == nil {
			e.TID, e.Run, e.Domain = in.User.User, in.User.RunID, in.SubDomain
			e.IP = in.User.Metas["client_ip"]
			err = s.newProxy(in)
		}
	case "Ping":
		var in plugin.PingContent
		if err = json.Unmarshal(request.Content, &in); err == nil {
			e.TID, e.Run = in.User.User, in.User.RunID
			e.IP = in.User.Metas["client_ip"]
			err = s.ping(r.Context(), in.User)
		}
	case "CloseProxy":
		var in plugin.CloseProxyContent
		if err = json.Unmarshal(request.Content, &in); err == nil {
			e.TID, e.Run = in.User.User, in.User.RunID
			e.IP = in.User.Metas["client_ip"]
			e.Domain = s.closeProxy(in)
		}
	default:
		err = errors.New("unsupported operation")
	}
	s.audit(e, err)
	if err != nil {
		response.Reject = true
		response.RejectReason = err.Error()
	}
	protocol.JSON(w, 200, response)
}

func (s *state) admin(w http.ResponseWriter, r *http.Request) {
	req, err := protocol.Authenticate(r, s.cfg.NodeID, string(s.cfg.Secret))
	if err != nil {
		http.Error(w, "invalid node request", 401)
		return
	}
	s.revoke(req.ID, req.Expires)
	s.audit(event{Op: "Revoke", TID: req.ID}, nil)
	protocol.JSON(w, 200, map[string]bool{"ok": true})
}
