package logger

import (
	"testing"

	"go.uber.org/zap/zapcore"
)

func TestCreateLogger(t *testing.T) {
	t.Run("info mode", func(t *testing.T) {
		l := CreateLogger(false)
		if l == nil {
			t.Fatal("expected non-nil logger")
		}
		if !l.Core().Enabled(zapcore.InfoLevel) {
			t.Error("expected InfoLevel to be enabled")
		}
		if l.Core().Enabled(zapcore.DebugLevel) {
			t.Error("expected DebugLevel to be disabled when debug=false")
		}
	})

	t.Run("debug mode", func(t *testing.T) {
		l := CreateLogger(true)
		if l == nil {
			t.Fatal("expected non-nil logger")
		}
		if !l.Core().Enabled(zapcore.DebugLevel) {
			t.Error("expected DebugLevel to be enabled when debug=true")
		}
	})
}
