package logger

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/takehaya/vinbero/pkg/config"
	"go.uber.org/zap/zapcore"
)

// logError logs one error through a named logger built from cfg and returns
// the output.
func logError(t *testing.T, cfg config.LoggerConfig) string {
	t.Helper()
	var buf bytes.Buffer
	lg, _, err := newLogger(cfg, zapcore.AddSync(&buf))
	if err != nil {
		t.Fatal(err)
	}
	lg.Named("fdb").Named("watcher").Error("boom")
	return buf.String()
}

// A JSON entry carries the level, the logger name and, for an error, the
// stack trace, so that a log collector can select by them.
func TestJSONEntriesCarryLevelNameAndStacktrace(t *testing.T) {
	out := logError(t, config.LoggerConfig{Format: "json"})
	var e map[string]any
	if err := json.Unmarshal([]byte(strings.TrimSpace(out)), &e); err != nil {
		t.Fatalf("not one JSON entry: %v: %q", err, out)
	}
	if e["level"] != "error" || e["logger"] != "fdb.watcher" || e["msg"] != "boom" {
		t.Errorf("entry %v, want level error, logger fdb.watcher, msg boom", e)
	}
	if st, _ := e["stacktrace"].(string); !strings.Contains(st, "logError") {
		t.Errorf("stacktrace %q does not name the caller", e["stacktrace"])
	}
}

// The text format names the logger too, and keeps an error on one line: no
// stack trace.
func TestTextEntriesCarryNameOnOneLine(t *testing.T) {
	out := logError(t, config.LoggerConfig{Format: "text", NoColor: true})
	for _, want := range []string{"ERROR", "fdb.watcher", "boom"} {
		if !strings.Contains(out, want) {
			t.Errorf("text output %q lacks %q", out, want)
		}
	}
	if n := strings.Count(out, "\n"); n != 1 {
		t.Errorf("text output has %d lines, want 1: %q", n, out)
	}
}

// An unknown format falls back to text, as before, and says so, also when
// the level would drop a warning.
func TestUnknownFormatWarnsAndUsesText(t *testing.T) {
	var buf bytes.Buffer
	if _, _, err := newLogger(config.LoggerConfig{Format: "jsn", Level: "error", NoColor: true}, zapcore.AddSync(&buf)); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "WARN") || !strings.Contains(out, "unknown internal.logger.format") || !strings.Contains(out, "jsn") {
		t.Errorf("output %q, want a text-format warning naming the format", out)
	}
	for _, f := range []string{"", "text", "TEXT", "json", "JSON"} {
		buf.Reset()
		if _, _, err := newLogger(config.LoggerConfig{Format: f}, zapcore.AddSync(&buf)); err != nil {
			t.Fatal(err)
		}
		if buf.Len() != 0 {
			t.Errorf("format %q logged %q at start, want nothing", f, buf.String())
		}
	}
}
