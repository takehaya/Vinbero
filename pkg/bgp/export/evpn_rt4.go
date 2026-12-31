package export

import (
	"context"

	"go.uber.org/zap"

	"github.com/takehaya/vinbero/pkg/bgp"
	"github.com/takehaya/vinbero/pkg/bpf"
)

// withdrawRT4Locked keeps the session key until the withdrawal succeeds or
// a new advertisement takes its place. Only transitions are logged.
func (e *EVPNExporter) withdrawRT4Locked(esi [bpf.ESILen]byte, rd string) {
	key := bgp.EVPNESKey{RD: rd, ESI: esi}
	err := e.evpn.WithdrawEVPNEthernetSegment(context.Background(), key)
	if err == nil {
		e.finishRT4WithdrawalLocked(esi, rd, "pending RT4 withdrawal succeeded")
		e.legacyRT4ChangedLocked(esi, rd)
		return
	}
	_, pending := e.rt4Retry[esi][rd]
	if e.rt4Retry[esi] == nil {
		e.rt4Retry[esi] = make(map[string]error)
	}
	e.rt4Retry[esi][rd] = err
	if pending {
		return
	}
	e.logger.Warn("RT4 withdrawal pending, will retry",
		zap.String("esi", bpf.FormatESI(esi)), zap.String("rd", rd), zap.Error(err))
}

func (e *EVPNExporter) finishRT4WithdrawalLocked(esi [bpf.ESILen]byte, rd, message string) {
	rds := e.rt4Retry[esi]
	if _, pending := rds[rd]; !pending {
		return
	}
	delete(rds, rd)
	if len(rds) == 0 {
		delete(e.rt4Retry, esi)
	}
	e.logger.Info(message, zap.String("esi", bpf.FormatESI(esi)), zap.String("rd", rd))
}

func (e *EVPNExporter) retryESWithdrawalsLocked(esi [bpf.ESILen]byte) {
	for rd := range e.rt4Retry[esi] {
		if !e.earlyPendingLocked(esi, rd) {
			e.withdrawRT4Locked(esi, rd)
		}
	}
}

func (e *EVPNExporter) retryRT4WithdrawalsLocked() {
	for esi := range e.rt4Retry {
		e.retryESWithdrawalsLocked(esi)
	}
}

// PendingRT4Withdrawals counts outstanding RT4 withdrawals, including old
// RDs of segments that have since been reconfigured or deleted.
func (e *EVPNExporter) PendingRT4Withdrawals() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, rds := range e.rt4Retry {
		n += len(rds)
	}
	return n
}
