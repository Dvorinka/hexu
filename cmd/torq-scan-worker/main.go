// torq-scan-worker is the isolated scan worker executable. In this initial
// implementation it provides process-level development isolation only, not a
// production sandbox boundary.
package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/dvorinka/torq/internal/scanworker"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "torq-scan-worker:", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := scanworker.LoadConfig()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	logger := log.New(os.Stderr, "torq-scan-worker: ", log.LstdFlags|log.LUTC)
	return scanworker.NewRunner(cfg, logger).Serve(ctx)
}
