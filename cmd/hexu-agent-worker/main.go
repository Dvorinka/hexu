// hexu-agent-worker is the standalone isolated remediation agent runner.
package main

import (
	"context"
	"errors"
	"log"
	"os"
	"os/signal"
	"syscall"

	"github.com/dvorinka/hexu/internal/agentworker"
)

func main() {
	logger := log.New(os.Stderr, "hexu-agent-worker: ", log.LstdFlags|log.LUTC)
	cfg, err := agentworker.LoadConfig()
	if err != nil {
		logger.Fatalf("configuration error: %v", err)
	}
	runner, err := agentworker.NewRunner(cfg, logger)
	if err != nil {
		logger.Fatalf("initialization error: %v", err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := runner.Serve(ctx); err != nil && !errors.Is(err, context.Canceled) {
		logger.Fatalf("worker exited: %v", err)
	}
}
