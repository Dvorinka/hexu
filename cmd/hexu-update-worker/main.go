// Command hexu-update-worker runs the isolated update worker runtime that leases
// control-plane update runs, executes external Renovate CLI processes inside
// disposable workspaces, and reports plan or PR evidence back to hexu-api.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/dvorinka/hexu/internal/updateworker"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "hexu-update-worker:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := updateworker.LoadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := log.New(os.Stderr, "hexu-update-worker: ", log.LstdFlags|log.LUTC)
	return updateworker.NewRunner(cfg, logger).Serve(ctx)
}
