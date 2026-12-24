package web

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

func TestHTTPServerErrorLoggerDemotesTLSHandshakeToDebug(t *testing.T) {
	var infoBuf bytes.Buffer
	infoLogger := slog.New(slog.NewTextHandler(&infoBuf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	errLog := newHTTPServerErrorLogger(infoLogger)

	errLog.Println("http: TLS handshake error from [::1]:54321: tls: first record does not look like a TLS handshake")
	if infoBuf.Len() != 0 {
		t.Fatalf("expected TLS handshake error suppressed at INFO level, got %q", infoBuf.String())
	}

	errLog.Println("http: Accept error: too many open files")
	if !strings.Contains(infoBuf.String(), "level=WARN") || !strings.Contains(infoBuf.String(), "too many open files") {
		t.Fatalf("expected non-TLS error logged at WARN, got %q", infoBuf.String())
	}

	var debugBuf bytes.Buffer
	debugLogger := slog.New(slog.NewTextHandler(&debugBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))
	debugErrLog := newHTTPServerErrorLogger(debugLogger)
	debugErrLog.Println("http: TLS handshake error from 127.0.0.1:44444: EOF")
	if !strings.Contains(debugBuf.String(), "level=DEBUG") || !strings.Contains(debugBuf.String(), "TLS handshake error") {
		t.Fatalf("expected TLS handshake error logged at DEBUG, got %q", debugBuf.String())
	}
}
