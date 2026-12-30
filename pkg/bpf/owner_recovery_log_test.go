package bpf

import (
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestOwnerRecoveryLogLimit(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	log := newRecoveryLog(zap.New(core))
	for i := range recoveryLogLimit + 5 {
		log.warn("removed", zap.Int("key", i))
	}
	log.warn("kept")
	log.finish()
	if logs.FilterMessage("removed").Len() != recoveryLogLimit || logs.FilterMessage("kept").Len() != 1 ||
		logs.FilterField(zap.Int("omitted", 5)).FilterField(zap.Int("total", recoveryLogLimit+5)).Len() != 1 {
		t.Fatalf("unexpected recovery log: %v", logs.All())
	}
}
