// Command libredev-workspace-ssh serves Coder's agent SSH implementation on
// loopback. The control plane authenticates every tunnel before forwarding
// bytes to this listener, which is the trust boundary for NoClientAuth.
package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"cdr.dev/slog/v3"
	"cdr.dev/slog/v3/sloggers/sloghuman"
	"github.com/coder/coder/v2/agent/agentssh"
	"github.com/coder/coder/v2/agent/agentexec"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/spf13/afero"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	folder := os.Getenv("LIBREDEV_SSH_FOLDER")
	if folder == "" {
		folder = "/home/coder/workspace"
	}
	if err := os.MkdirAll(folder, 0o700); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	logger := slog.Make(sloghuman.Sink(os.Stderr))
	server, err := agentssh.NewServer(ctx, logger, prometheus.NewRegistry(), afero.NewOsFs(), agentexec.DefaultExecer, &agentssh.Config{
		WorkingDirectory: func() string { return folder },
	})
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	var seedBytes [8]byte
	if _, err := rand.Read(seedBytes[:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := server.UpdateHostSigner(int64(binary.BigEndian.Uint64(seedBytes[:]))); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}

	listener, err := net.Listen("tcp", "127.0.0.1:2222")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	go func() {
		<-ctx.Done()
		_ = server.Close()
	}()
	if err := server.Serve(listener); err != nil && ctx.Err() == nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
