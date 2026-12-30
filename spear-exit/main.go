package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	"asynclab.top/spear/internal/protocol"
	"github.com/fatedier/frp/pkg/util/log"
	"github.com/fatedier/frp/server"
)

func endpoint(pattern string, h http.HandlerFunc) *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+pattern, h)
	return &http.Server{Handler: mux, ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 6 * time.Second, WriteTimeout: 8 * time.Second, IdleTimeout: 60 * time.Second}
}

func serve(ctx context.Context, c config) error {
	if err := c.validate(); err != nil {
		return err
	}
	keys, err := c.keys()
	if err != nil {
		return err
	}
	s := newState(c, keys)
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	defer local.Close()
	admin, err := net.Listen("tcp", c.Admin.Addr)
	if err != nil {
		return err
	}
	defer admin.Close()
	public, err := net.Listen("tcp", net.JoinHostPort(c.FRP.Bind, strconv.Itoa(c.FRP.Port)))
	if err != nil {
		return err
	}
	defer public.Close()
	path := "/plugin/" + protocol.Random()
	cfg, err := c.engine(local.Addr().String(), path)
	if err != nil {
		return err
	}
	engine, err := server.NewService(cfg)
	if err != nil {
		return err
	}
	defer engine.Close()
	plugins := endpoint(path, s.plugin)
	control := endpoint(protocol.RevokePath, s.admin)
	defer plugins.Close()
	defer control.Close()
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	done := make(chan error, 4)
	go func() { done <- plugins.Serve(local) }()
	go func() { done <- control.Serve(admin) }()
	go s.sweep(ctx)
	go func() { engine.Run(ctx); done <- errors.New("embedded frp stopped") }()
	go func() {
		engine.HandleListener(&trackingListener{public, s}, false)
		done <- errors.New("frp listener stopped")
	}()
	slog.Info("spear-exit", "node", c.NodeID, "listen", public.Addr(), "http", c.FRP.VHost, "admin", admin.Addr(), "instant_kick", c.Admin.Kick)
	select {
	case err = <-done:
		if ctx.Err() != nil {
			err = nil
		}
	case <-ctx.Done():
	}
	public.Close()
	s.closeAll()
	cancel()
	return err
}

func run() error {
	path := flag.String("config", "spear-exit.yaml", "exit configuration file")
	flag.Parse()
	c := defaults()
	if err := protocol.Load(*path, &c); err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log.InitLogger("console", "error", 1, true)
	return serve(ctx, c)
}

func main() {
	if err := run(); err != nil {
		slog.Error("spear-exit stopped", "error", err)
		os.Exit(1)
	}
}
