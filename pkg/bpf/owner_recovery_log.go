package bpf

import (
	"go.uber.org/zap"
)

// Bound each kind separately so a large sweep cannot hide a headend
// that needs the operator's attention.
const recoveryLogLimit = 32

type recoveryLog struct {
	logger *zap.Logger
	counts map[string]int
}

func newRecoveryLog(logger *zap.Logger) *recoveryLog {
	if logger == nil {
		logger = zap.NewNop()
	}
	return &recoveryLog{logger: logger, counts: make(map[string]int)}
}

func (l *recoveryLog) warn(message string, fields ...zap.Field) {
	l.counts[message]++
	if l.counts[message] <= recoveryLogLimit {
		l.logger.Warn(message, fields...)
	}
}

func (l *recoveryLog) finish() {
	for message, n := range l.counts {
		if n > recoveryLogLimit {
			l.logger.Warn("additional recovery entries omitted", zap.String("event", message),
				zap.Int("omitted", n-recoveryLogLimit), zap.Int("total", n))
		}
	}
}
