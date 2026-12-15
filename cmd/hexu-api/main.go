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
	"github.com/dvorinka/hexu/internal/buildinfo"
	"github.com/dvorinka/hexu/internal/config"
	"github.com/dvorinka/hexu/internal/jobs"
	"github.com/dvorinka/hexu/internal/osvmirror"
	"github.com/dvorinka/hexu/internal/secrets"
	"github.com/dvorinka/hexu/internal/store"
	"github.com/dvorinka/hexu/internal/telemetry"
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
	st, err := store.OpenWithConfig(ctx, cfg.DatabaseURL, cfg.DBMaxConns)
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
	artifactCfg := artifacts.Config{
		DefaultStorage: cfg.ArtifactStorage,
		LocalDir:       cfg.ArtifactDir,
	}
	if cfg.ArtifactStorage == artifacts.StorageObjectStore || cfg.ArtifactS3Bucket != "" || cfg.ArtifactS3Endpoint != "" {
		artifactCfg.S3 = &artifacts.S3Config{
			Endpoint:          cfg.ArtifactS3Endpoint,
			Bucket:            cfg.ArtifactS3Bucket,
			Region:            cfg.ArtifactS3Region,
			AccessKeyID:       cfg.ArtifactS3AccessKeyID,
			SecretAccessKey:   cfg.ArtifactS3SecretAccessKey,
			SessionToken:      cfg.ArtifactS3SessionToken,
			KeyPrefix:         cfg.ArtifactS3KeyPrefix,
			PathStyle:         cfg.ArtifactS3PathStyle,
			AllowInsecureHTTP: cfg.Env == "development" || cfg.ArtifactS3AllowInsecureHTTP,
			RequestTimeout:    cfg.ArtifactS3Timeout,
		}
	}
	artifactStore, err := artifacts.OpenWithConfig(artifactCfg)
	if err != nil {
		return err
	}
	defer func() { _ = artifactStore.Close() }()
	artifactStatus := artifactStore.Status()
	log.Info("artifact storage configured",
		zap.String("default_backend", artifactStatus.DefaultBackend),
		zap.Bool("control_plane_enabled", artifactStatus.ControlPlaneEnabled),
		zap.Bool("object_store_enabled", artifactStatus.ObjectStoreEnabled),
		zap.String("object_store_endpoint", artifactStatus.ObjectStoreEndpoint),
		zap.String("object_store_bucket", artifactStatus.ObjectStoreBucket),
	)
	tracer, err := telemetry.New(telemetry.Config{
		ServiceName:        cfg.OTELServiceName,
		ServiceVersion:     buildinfo.Current().Version,
		Environment:        cfg.Env,
		OTLPEndpoint:       cfg.OTELEndpoint,
		OTLPTracesEndpoint: cfg.OTELTracesEndpoint,
		OTLPProtocol:       cfg.OTELProtocol,
		OTLPHeaders:        cfg.OTELHeaders,
		SampleRatio:        cfg.OTELSampleRatio,
		FlushInterval:      cfg.OTELFlushInterval,
	}, log)
	if err != nil {
		return err
	}
	srv := api.New(cfg, st, cipher, log, artifactStore)
	if sc := srv.SentryClient(); sc != nil && sc.Enabled() {
		defer sc.Flush(3 * time.Second)
	}
	srv.SetTracer(tracer)
	if err := srv.EncryptLegacyNotificationURLs(context.Background()); err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	worker := jobs.NewWithOptions(st, log, srv.ExecuteJob, cfg.JobPollInterval, jobs.HAOptions{
		InstanceID:         cfg.InstanceID,
		Region:             cfg.Region,
		Concurrency:        cfg.JobConcurrency,
		JobLeaseTTL:        cfg.JobLeaseTTL,
		SchedulerLeaseTTL:  cfg.SchedulerLeaseTTL,
		WorkerStaleAfter:   cfg.WorkerStaleAfter,
		OnLeadershipChange: srv.Metrics.SetSchedulerLeader,
	})
	worker.SetBeforeTick(srv.ProcessDueSchedules)
	worker.SetObserver(tracer, srv.Metrics)
	workerDone := make(chan struct{})
	go func() {
		defer close(workerDone)
		worker.Run(ctx)
	}()

	mirrorDone := make(chan struct{})
	if len(cfg.OSVMirrorEcosystems) > 0 {
		mirror, err := osvmirror.New(osvmirror.Config{
			BaseURL:     cfg.OSVMirrorURL,
			Ecosystems:  cfg.OSVMirrorEcosystems,
			Interval:    cfg.OSVMirrorInterval,
			FullRefresh: cfg.OSVMirrorFullRefresh,
		}, st, log.Named("osv-mirror"))
		if err != nil {
			return err
		}
		log.Info("local OSV mirror enabled",
			zap.Strings("ecosystems", cfg.OSVMirrorEcosystems),
			zap.String("source", osvmirror.Describe(cfg.OSVMirrorURL)),
			zap.Duration("interval", cfg.OSVMirrorInterval))
		go func() {
			defer close(mirrorDone)
			mirror.Run(ctx)
		}()
	} else {
		close(mirrorDone)
	}

	httpServer := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           srv.Engine,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    1 << 20,
	}
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		_ = httpServer.Shutdown(shutdownCtx)
	}()
	log.Info("hexu api listening",
		zap.String("addr", cfg.HTTPAddr),
		zap.String("instance_id", cfg.InstanceID),
		zap.String("region", cfg.Region),
		zap.Int("job_concurrency", cfg.JobConcurrency),
	)
	serveErr := httpServer.ListenAndServe()
	// Stop the job runner and wait for it (and its in-flight jobs) before the
	// deferred store close can abort DB writes underneath running work.
	stop()
	// The mirror must finish before the deferred store close, like the
	// job runner: an in-flight sync writing after Close would fail.
	select {
	case <-workerDone:
	case <-time.After(25 * time.Second):
		log.Warn("timed out waiting for job runner shutdown")
	}
	select {
	case <-mirrorDone:
	case <-time.After(25 * time.Second):
		log.Warn("timed out waiting for OSV mirror shutdown")
	}
	tracerCtx, tracerCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer tracerCancel()
	_ = tracer.Shutdown(tracerCtx)
	if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
		return serveErr
	}
	return nil
}
