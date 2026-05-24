.PHONY: help build run test clean migrate-up migrate-down sqlc docker-build docker-up docker-down

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-20s\033[0m %s\n", $$1, $$2}'

build: ## Build the application
	go build -o bin/security-service cmd/main.go

run: ## Run the application
	go run cmd/main.go

test: ## Run tests
	go test -v ./...

clean: ## Clean build artifacts
	rm -rf bin/

sqlc: ## Generate sqlc code
	sqlc generate

migrate-up: ## Run database migrations up
	migrate -path database/migrations -database "$(DATABASE_URL)" up

migrate-down: ## Run database migrations down
	migrate -path database/migrations -database "$(DATABASE_URL)" down

migrate-create: ## Create new migration (usage: make migrate-create name=create_users)
	migrate create -ext sql -dir database/migrations -seq $(name)

docker-build: ## Build Docker image
	docker build -t security-service:latest .

docker-up: ## Start all services with docker-compose
	docker-compose up -d

docker-down: ## Stop all services
	docker-compose down

docker-logs: ## Show logs from docker-compose
	docker-compose logs -f

deps: ## Download dependencies
	go mod download
	go mod tidy

lint: ## Run linter
	golangci-lint run

fmt: ## Format code
	go fmt ./...

.DEFAULT_GOAL := help
