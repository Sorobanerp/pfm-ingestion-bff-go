package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	httpin "github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/in/http"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/aws"
	grpcout "github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/grpc"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/kafka"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/pdf"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/adapter/out/sefaz"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/application/service"
	"github.com/dantas-pfm/pfm-ingestion-bff-go/internal/observability"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
)

func configureRuntimeMemory() {
	if strings.TrimSpace(os.Getenv("GOMEMLIMIT")) == "" {
		debug.SetMemoryLimit(140 * 1024 * 1024)
	}
	if strings.TrimSpace(os.Getenv("GOGC")) == "" {
		debug.SetGCPercent(60)
	}
}

func main() {
	configureRuntimeMemory()
	loadDotEnvLocal(".env.local")
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if err := run(ctx, os.Getenv); err != nil {
		slog.ErrorContext(ctx, "server error", "err", err)
		os.Exit(1)
	}
}

func loadDotEnvLocal(path string) {
	f, err := os.Open(path) // #nosec G304
	if err != nil {
		return
	}
	defer func() { _ = f.Close() }()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.Trim(strings.TrimSpace(v), `"'`)
		if key != "" && os.Getenv(key) == "" {
			_ = os.Setenv(key, val)
		}
	}
}

func run(ctx context.Context, getenv func(string) string) error {
	_ = observability.InitOtlpConfig(getenv, "pfm-ingestion-bff-go")
	logger := observability.InitDefaultLogger(getenv, "pfm-ingestion-bff-go")
	shutdownTracer, tracerErr := observability.InitOtlpTracer(ctx, getenv, "pfm-ingestion-bff-go")
	if tracerErr != nil {
		logger.WarnContext(ctx, "failed to initialize OTLP tracer provider", "err", tracerErr)
	} else {
		defer func() {
			shutCtx, shutCancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
			defer shutCancel()
			_ = shutdownTracer(shutCtx)
		}()
	}
	envLower := strings.ToLower(strings.TrimSpace(getenv("APP_ENV")))
	isLocal := envLower == "local" || envLower == "development"

	defaultPort := "18100"
	defaultLocalstack := aws.DefaultLocalStackEndpoint
	defaultKafka := "localhost:19092"
	defaultCoreGrpc := "localhost:18210"
	defaultCoreHttp := "localhost:18200"
	defaultForecastGrpc := "localhost:18110"
	defaultEastWestScheme := "https"

	if isLocal {
		defaultPort = "8080"
		defaultLocalstack = "http://localhost:4566"
		defaultKafka = "localhost:9092"
		defaultCoreGrpc = "localhost:9090"
		defaultCoreHttp = "localhost:8082"
		defaultForecastGrpc = "localhost:9091"
		defaultEastWestScheme = "http"
	}

	port := envOrDefault(getenv, "SERVER_PORT", envOrDefault(getenv, "PORT", defaultPort))
	localstackURL := envOrDefault(getenv, "AWS_ENDPOINT_URL", envOrDefault(getenv, "LOCALSTACK_ENDPOINT", defaultLocalstack))
	kafkaBrokerRaw := envOrDefault(getenv, "KAFKA_BROKER", envOrDefault(getenv, "KAFKA_BROKERS", defaultKafka))
	kafkaBrokers := strings.Split(kafkaBrokerRaw, ",")
	coreLedgerGrpcTarget := envOrDefault(getenv, "CORE_LEDGER_GRPC_ADDR", defaultCoreGrpc)
	eastWestScheme := strings.ToLower(envOrDefault(getenv, "EAST_WEST_SCHEME", defaultEastWestScheme))
	if !isLocal && eastWestScheme != "https" {
		return errors.New("EAST_WEST_SCHEME must be https outside explicit local/development mode")
	}
	coreLedgerHttpURL := envOrDefault(getenv, "CORE_LEDGER_HTTP_URL", eastWestScheme+"://"+defaultCoreHttp)
	forecastHttpURL := envOrDefault(getenv, "FORECAST_ENGINE_HTTP_URL", eastWestScheme+"://"+envOrDefault(getenv, "FORECAST_GRPC_ADDR", defaultForecastGrpc))
	if isLocal && getenv("CORE_LEDGER_HTTP_URL") == "" {
		coreLedgerHttpURL = ""
	}
	if isLocal && getenv("FORECAST_ENGINE_HTTP_URL") == "" {
		forecastHttpURL = ""
	}
	if !isLocal {
		if err := grpcout.ValidateEastWestURL(coreLedgerHttpURL); err != nil {
			return err
		}
		if err := grpcout.ValidateEastWestURL(forecastHttpURL); err != nil {
			return err
		}
	}

	// Establish East-West gRPC client connection readiness (ADR-003): TLS 1.2+ mandatory outside local/development
	grpcCredsOpt := grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12}))
	if isLocal && eastWestScheme == "http" {
		grpcCredsOpt = grpc.WithTransportCredentials(insecure.NewCredentials())
	}
	grpcConn, err := grpc.NewClient(
		coreLedgerGrpcTarget,
		grpcCredsOpt,
	)
	if err != nil {
		logger.WarnContext(ctx, "failed to initialize gRPC client channel", "target", coreLedgerGrpcTarget, "err", err)
	} else {
		defer grpcConn.Close()
	}

	pdfParser := pdf.NewZeroPersistencePDFParser()
	awsAdapter := aws.NewResilientLocalStackAdapter(localstackURL, aws.DefaultResiliencePolicy())
	kafkaProducer, err := kafka.NewStatementEventProducerFromEnv(kafkaBrokers)
	if err != nil {
		logger.WarnContext(ctx, "fallback to plain Kafka producer", "err", err)
		kafkaProducer = kafka.NewStatementEventProducer(kafkaBrokers)
	}
	defer kafkaProducer.Close()

	eastWestClient := grpcout.NewEastWestGrpcBridgeClient(coreLedgerHttpURL, forecastHttpURL)
	ingestService := service.NewStatementIngestionService(
		pdfParser,
		awsAdapter,
		awsAdapter,
		kafkaProducer,
	).WithQuotaGuard(eastWestClient)

	ledgerForwarder := sefaz.NewHttpGrpcBridgeForwarder(coreLedgerHttpURL)
	nfceScraper := sefaz.NewSefazNfceScraper(ledgerForwarder)

	httpServer := httpin.NewServer(ingestService).
		WithEastWestClient(eastWestClient).
		WithNfceScraper(nfceScraper)

	srv := &http.Server{
		Addr:              ":" + port,
		Handler:           httpServer.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
	}

	errCh := make(chan error, 1)
	go func() {
		logger.InfoContext(ctx, "pfm-ingestion-bff-go listening (HTTP/2 & Swagger UI enabled)", "port", port)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
		}
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
	}

	shutdownCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	return srv.Shutdown(shutdownCtx)
}

func envOrDefault(getenv func(string) string, key, fallback string) string {
	if val := strings.TrimSpace(getenv(key)); val != "" {
		return val
	}
	return fallback
}
