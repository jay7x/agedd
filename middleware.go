package main

import (
	"context"
	"log/slog"
	"math/rand"
	"net/http"
)

type contextKey string

const (
	connectionIDKey contextKey = "connection_id"
	loggerKey       contextKey = "logger"

	connectionIDLength = 8
	base36Charset      = "abcdefghijklmnopqrstuvwxyz0123456789"
)

// Middleware to inject connection ID and augmented logger into context
func connectionIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		connID := generateConnectionID()
		ctx := context.WithValue(r.Context(), connectionIDKey, connID)
		lg := logger.With(string(connectionIDKey), connID)
		ctx = context.WithValue(ctx, loggerKey, lg)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func generateConnectionID() string {
	l := len(base36Charset)
	b := make([]byte, connectionIDLength)
	for i := range b {
		b[i] = base36Charset[rand.Intn(l)]
	}
	return string(b)
}

func getLogger(r *http.Request) *slog.Logger {
	logger, ok := r.Context().Value(loggerKey).(*slog.Logger)
	if !ok {
		return slog.With(string(connectionIDKey), "")
	}
	return logger
}
