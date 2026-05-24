package config

import (
	"fmt"
	"os"
	"strconv"
	"time"
)

type Config struct {
	HTTPAddr string
	Database DatabaseConfig
	RabbitMQ RabbitMQConfig
	Batcher  BatcherConfig
}

type DatabaseConfig struct {
	URL string
}

type RabbitMQConfig struct {
	URL        string
	Exchange   string
	RoutingKey string
}

type BatcherConfig struct {
	FlushInterval time.Duration
	MaxBatchSize  int
}

func LoadConfig() (*Config, error) {
	cfg := &Config{
		HTTPAddr: getEnv("HTTP_ADDR", ":8082"),
		Database: DatabaseConfig{
			URL: getEnv("DATABASE_URL", "postgres://app:app@localhost:5432/security?sslmode=disable"),
		},
		RabbitMQ: RabbitMQConfig{
			URL:        getEnv("RABBIT_URL", "amqp://guest:guest@localhost:5672/"),
			Exchange:   getEnv("RABBIT_EXCHANGE", ""),
			RoutingKey: getEnv("RABBIT_ROUTING_KEY", "notifications"),
		},
		Batcher: BatcherConfig{
			FlushInterval: getEnvDuration("BATCH_FLUSH_INTERVAL", 5*time.Second),
			MaxBatchSize:  getEnvInt("BATCH_MAX_SIZE", 100),
		},
	}

	if cfg.Database.URL == "" {
		return nil, fmt.Errorf("DATABASE_URL is required")
	}

	if cfg.RabbitMQ.URL == "" {
		return nil, fmt.Errorf("RABBIT_URL is required")
	}

	return cfg, nil
}

func getEnv(key, defaultValue string) string {
	if value := os.Getenv(key); value != "" {
		return value
	}
	return defaultValue
}

func getEnvInt(key string, defaultValue int) int {
	if value := os.Getenv(key); value != "" {
		if intValue, err := strconv.Atoi(value); err == nil {
			return intValue
		}
	}
	return defaultValue
}

func getEnvDuration(key string, defaultValue time.Duration) time.Duration {
	if value := os.Getenv(key); value != "" {
		if duration, err := time.ParseDuration(value); err == nil {
			return duration
		}
	}
	return defaultValue
}
