package handler

import (
	"net/http"
	"strings"

	"go.uber.org/zap"
)

const (
	copilotAccountIDHeader    = "X-Copilot-Account-Id"
	copilotPoolStrategyHeader = "X-Copilot-Pool-Strategy"
	copilotTraceIDHeader      = "X-Trace-Id"
)

func appendOpenAIRoutingLogFields(fields []zap.Field, headers http.Header) []zap.Field {
	if headers == nil {
		return fields
	}
	if upstreamRequestID := headerValueCI(headers, "X-Request-Id"); upstreamRequestID != "" {
		fields = append(fields, zap.String("upstream_request_id", upstreamRequestID))
	}
	if traceID := headerValueCI(headers, copilotTraceIDHeader); traceID != "" {
		fields = append(fields, zap.String("copilot_trace_id", traceID))
	}
	if accountID := headerValueCI(headers, copilotAccountIDHeader); accountID != "" {
		fields = append(fields, zap.String("copilot_account_id", accountID))
	}
	if poolStrategy := headerValueCI(headers, copilotPoolStrategyHeader); poolStrategy != "" {
		fields = append(fields, zap.String("copilot_pool_strategy", poolStrategy))
	}
	return fields
}

func headerValueCI(headers http.Header, key string) string {
	if headers == nil {
		return ""
	}
	for headerKey, values := range headers {
		if !strings.EqualFold(headerKey, key) || len(values) == 0 {
			continue
		}
		if value := strings.TrimSpace(values[0]); value != "" {
			return value
		}
	}
	return ""
}
