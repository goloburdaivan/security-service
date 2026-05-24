package rabbitmq

import (
	"context"
	"encoding/json"
	"fmt"
	"security-service/internal/core/domain"
	"security-service/internal/core/ports"
	"time"

	"github.com/google/uuid"
)

type notificationPublisher struct {
	client     *Client
	exchange   string
	routingKey string
}

var _ ports.NotificationPublisher = (*notificationPublisher)(nil)

func NewNotificationPublisher(client *Client, exchange, routingKey string) ports.NotificationPublisher {
	return &notificationPublisher{
		client:     client,
		exchange:   exchange,
		routingKey: routingKey,
	}
}

func (p *notificationPublisher) PublishSecurityEvent(ctx context.Context, event domain.TrivyEvent) error {
	payloadBytes, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("failed to marshal event payload: %w", err)
	}

	envelope := domain.NotificationEnvelope{
		EventID:   uuid.New().String(),
		Source:    "security-service",
		EventType: domain.EventTypeSecurity,
		Severity:  "",
		Timestamp: time.Now().UTC(),
		Payload:   payloadBytes,
	}

	envelopeBytes, err := json.Marshal(envelope)
	if err != nil {
		return fmt.Errorf("failed to marshal envelope: %w", err)
	}

	return p.client.Publish(ctx, p.exchange, p.routingKey, envelopeBytes)
}
