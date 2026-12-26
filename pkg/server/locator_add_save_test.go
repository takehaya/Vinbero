package server

import (
	"errors"
	"net/netip"
	"testing"

	"go.uber.org/zap"

	v1 "github.com/takehaya/vinbero/api/vinbero/v1"
	"github.com/takehaya/vinbero/pkg/bpf"
	"github.com/takehaya/vinbero/pkg/locator"
)

// probeLocatorStore is the locator state file of a test: it records what it
// was asked to write and fails when told to.
type probeLocatorStore struct {
	saves   int
	forgets int
	err     error
}

func (p *probeLocatorStore) SaveLocator(locator.Locator) error {
	p.saves++
	return p.err
}

func (p *probeLocatorStore) ForgetLocator(string) error {
	p.forgets++
	return nil
}

func sidRuleUsidLocator() locator.Locator {
	return locator.Locator{
		Name:              "loc1",
		Prefix:            netip.MustParsePrefix("fd00:aaaa:b002::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		Behavior:          locator.BehaviorUSID,
		FunctionAutoStart: 1,
		FunctionAutoEnd:   0xffff,
	}
}

// A locator is created only when its state file holds it: a failed save
// leaves nothing registered and drops no other writer's binding, because no
// allocation could have come from the locator before it was written.
func TestSidRules_LocatorAddSavesBeforeItBecomesUsable(t *testing.T) {
	mgr := locator.NewManager()
	s := NewSidFunctionServer(sidRuleMapOps(t), nil, mgr, zap.NewNop())

	keep := locator.Locator{
		Name:              "keep",
		Prefix:            netip.MustParsePrefix("fd00:1:1::/48"),
		BlockLen:          32,
		NodeLen:           16,
		FunctionLen:       16,
		ArgumentLen:       64,
		Behavior:          locator.BehaviorClassic,
		FunctionAutoStart: 0x10,
		FunctionAutoEnd:   0xfffe,
	}
	if err := mgr.Add(&keep); err != nil {
		t.Fatalf("add the locator another writer uses: %v", err)
	}
	bound, _, err := mgr.AllocateSID(keep.Name, nil)
	if err != nil {
		t.Fatalf("allocate from it: %v", err)
	}
	t.Cleanup(func() { mgr.ReleaseSID(bound) })

	store := &probeLocatorStore{err: errors.New("state file is full")}
	s.SetLocatorStore(store)
	loc := sidRuleUsidLocator()
	if err := s.AddLocatorAndClaim(&loc); !errors.Is(err, store.err) {
		t.Fatalf("create with a state file that refuses the write: err = %v", err)
	}
	if store.saves != 1 {
		t.Errorf("the state file was written %d times, want once", store.saves)
	}
	if _, ok := mgr.Get(loc.Name); ok {
		t.Error("the locator is registered although the state file does not hold it")
	}
	if _, ok := mgr.BindingOf(bound); !ok {
		t.Errorf("the failed create dropped the binding of %s, which another locator holds", bound)
	}
}

// The claims are decided before the state file is written: when the SID map
// cannot be read, the create fails without writing it and registers nothing.
func TestSidRules_LocatorAddDecidesClaimsBeforeItSaves(t *testing.T) {
	objs, err := bpf.ReadCollection(nil, nil)
	if err != nil {
		t.Skipf("BPF collection load failed (needs sudo): %v", err)
	}
	t.Cleanup(func() { _ = objs.Close() })
	ops := bpf.NewMapOperations(objs)
	if err := ops.OpenSidIdentities("", zap.NewNop()); err != nil {
		t.Fatalf("open the SID identity rows: %v", err)
	}
	t.Cleanup(func() { _ = ops.CloseSidIdentities() })

	mgr := locator.NewManager()
	s := NewSidFunctionServer(ops, nil, mgr, zap.NewNop())
	loc := sidRuleUsidLocator()
	installed := &v1.SidFunction{Action: v1.Srv6LocalAction_SRV6_LOCAL_ACTION_END, TriggerPrefix: "fd00:aaaa:b002:c001::/128"}
	if err := s.createOneSidFunction(installed); err != nil {
		t.Fatalf("create the installed SID: %v", err)
	}
	// The SID map can no longer be read, so the functions it holds cannot be
	// decided.
	if err := objs.Close(); err != nil {
		t.Fatalf("close the maps: %v", err)
	}
	store := &probeLocatorStore{}
	s.SetLocatorStore(store)
	if err := s.AddLocatorAndClaim(&loc); err == nil {
		t.Fatal("the locator was created although the SID map could not be read")
	}
	if store.saves != 0 {
		t.Errorf("the state file was written %d times for a locator that was not created", store.saves)
	}
	if _, ok := mgr.Get(loc.Name); ok {
		t.Error("the locator is registered although its SIDs' functions could not be decided")
	}
}
