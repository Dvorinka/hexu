// hexu-api runs the HEXU control plane and internal job worker.
package main

import (
	"context"
	"errors"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"go.uber.org/zap"

	"github.com/dvorinka/hexu/internal/api"
	"github.com/dvorinka/hexu/internal/artifacts"
	"github.com/dvorinka/hexu/internal/auth"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/jobs"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
)

func main() {
	if err := run(); err != nil {
		_, _ = os.Stderr.WriteString("hexu-api: " + err.Error() + "\n")
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	log, err := zap.NewProduction()
	if err != nil {
		return err
	}
	defer func() { _ = log.Sync() }()
	ctx := context.Background()
	st, err := store.Open(ctx, cfg.DatabaseURL)
	if err != nil {
		return err
	}
	defer st.Close()
	if err := st.Migrate(ctx, cfg.DatabaseURL); err != nil {
		return err
	}
	passwordHash, err := auth.HashPassword(cfg.BootstrapPass)
	if err != nil {
		return err
	}
	if _, err := st.Bootstrap(ctx, cfg.BootstrapOrg, "HEXU", cfg.BootstrapEmail, "Administrator", passwordHash); err != nil {
		return err
	}
	cipher, err := secrets.New(cfg.SecretKey)
	if err != nil {
		return err
	}
	artifactStore, err := artifacts.Open(cfg.ArtifactDir)
	if err != nil {
		return err
	}
	defer func() { _ = artifactStore.Close() }()
	srv := api.New(cfg, st, cipher, log, artifactStore)
	if err := srv.EncryptLegacyNotificationURLs(context.Background()); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	worker := jobs.New(st, log, srv.ExecuteJob, cfg.JobPollInterval)
	worker.SetBeforeTick(srv.ProcessDueScanSchedules)
	go worker.Run(ctx)

	httpServer := &http.Server{Addr: cfg.HTTPAddr, Handler: srv.Engine, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	log.Info("hexu api listening", zap.String("addr", cfg.HTTPAddr))
	if err := httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}
