package main

import (
	"context"
	"log"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	amqp "github.com/rabbitmq/amqp091-go"

	httpAdapter "security-service/internal/adapters/inbound/http"
	"security-service/internal/adapters/inbound/observer"
	"security-service/internal/adapters/outbound/rabbitmq"
	"security-service/internal/adapters/outbound/repository"
	"security-service/internal/config"
	"security-service/internal/core/services"
	"security-service/internal/k8s"
	"syscall"
)

func main() {
	// Setup logger
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		Level: slog.LevelInfo,
	}))
	slog.SetDefault(logger)

	slog.Info("Starting security-service")

	// Load configuration
	cfg, err := config.LoadConfig()
	if err != nil {
		log.Fatal("Failed to load config:", err)
	}

	slog.Info("Configuration loaded",
		"batch_flush_interval", cfg.Batcher.FlushInterval,
		"batch_max_size", cfg.Batcher.MaxBatchSize,
	)

	// Setup context with graceful shutdown
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Connect to PostgreSQL
	pool, err := pgxpool.New(ctx, cfg.Database.URL)
	if err != nil {
		log.Fatal("Failed to connect to database:", err)
	}
	defer pool.Close()

	if err := pool.Ping(ctx); err != nil {
		log.Fatal("Failed to ping database:", err)
	}
	slog.Info("Connected to PostgreSQL")

	// Initialize repository
	vulnRepo := repository.NewPostgresRepository(pool)

	// Connect to RabbitMQ
	rabbitConn, err := amqp.Dial(cfg.RabbitMQ.URL)
	if err != nil {
		log.Fatal("Failed to connect to RabbitMQ:", err)
	}
	defer rabbitConn.Close()
	slog.Info("Connected to RabbitMQ")

	// Initialize RabbitMQ client
	rabbitClient, err := rabbitmq.NewClient(rabbitConn)
	if err != nil {
		log.Fatal("Failed to create RabbitMQ client:", err)
	}
	defer rabbitClient.Close()

	// Initialize notification publisher
	publisher := rabbitmq.NewNotificationPublisher(
		rabbitClient,
		cfg.RabbitMQ.Exchange,
		cfg.RabbitMQ.RoutingKey,
	)
	slog.Info("RabbitMQ publisher initialized")

	// Initialize batcher
	batcher := services.NewVulnerabilityBatcher(
		vulnRepo,
		publisher,
		cfg.Batcher.FlushInterval,
		cfg.Batcher.MaxBatchSize,
	)

	// Start batcher
	batcher.Start(ctx)
	defer batcher.Stop()

	// Setup Kubernetes client
	k8sClient, err := k8s.NewClient()
	if err != nil {
		log.Fatal("Failed to create Kubernetes client:", err)
	}
	slog.Info("Kubernetes client initialized")

	// Initialize Trivy observer
	trivyObserver := observer.NewTrivyObserver(k8sClient.GetDynamicClient(), batcher)

	slog.Info("Starting Trivy observer")
	go func() {
		if err := trivyObserver.Start(ctx); err != nil {
			slog.Error("Trivy observer error", "error", err)
		}
	}()

	// Initialize read API
	reportReader := repository.NewReportReader(pool)
	vulnReader := repository.NewVulnerabilityReader(pool)
	reportService := services.NewReportService(reportReader, vulnReader)
	reportHandler := httpAdapter.NewReportHandler(reportService)
	router := httpAdapter.NewRouter(reportHandler)

	srv := &http.Server{
		Addr:    cfg.HTTPAddr,
		Handler: router,
	}

	go func() {
		slog.Info("Starting HTTP server", "addr", cfg.HTTPAddr)
		if err := srv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			slog.Error("HTTP server error", "error", err)
		}
	}()

	<-ctx.Done()
	slog.Info("Shutdown signal received, gracefully stopping...")

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		slog.Error("Failed to shutdown HTTP server", "error", err)
	}

	if err := batcher.Flush(context.Background()); err != nil {
		slog.Error("Failed to flush final batch", "error", err)
	}

	trivyObserver.Stop()

	slog.Info("Security service stopped")
}
