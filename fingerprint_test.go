package main

import (
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type mockFprintBus struct {
	mu           sync.Mutex
	owner        string
	devPath      dbus.ObjectPath
	fingers      []string
	signals      chan *dbus.Signal
	preSignals   []*dbus.Signal
	postSignals  []*dbus.Signal
	claimed      bool
	released     bool
	verifyCalled bool
	stopCalled   bool
	unsubscribed bool
}

func (m *mockFprintBus) getNameOwner(name string) (string, error) {
	return m.owner, nil
}
func (m *mockFprintBus) defaultDevice(owner string) (dbus.ObjectPath, error) {
	if owner != m.owner {
		return "", errors.New("wrong owner")
	}
	return m.devPath, nil
}
func (m *mockFprintBus) listEnrolledFingers(owner string, devPath dbus.ObjectPath, username string) ([]string, error) {
	return m.fingers, nil
}
func (m *mockFprintBus) claim(owner string, devPath dbus.ObjectPath, username string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.claimed = true
	return nil
}
func (m *mockFprintBus) release(owner string, devPath dbus.ObjectPath) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.released = true
	return nil
}
func (m *mockFprintBus) subscribe(owner string, devPath dbus.ObjectPath) (<-chan *dbus.Signal, func(), error) {
	m.signals = make(chan *dbus.Signal, 32)
	for _, s := range m.preSignals {
		m.signals <- s
	}
	return m.signals, func() {
		m.mu.Lock()
		m.unsubscribed = true
		m.mu.Unlock()
	}, nil
}
func (m *mockFprintBus) verifyStart(owner string, devPath dbus.ObjectPath, finger string) error {
	m.mu.Lock()
	m.verifyCalled = true
	post := append([]*dbus.Signal(nil), m.postSignals...)
	m.mu.Unlock()
	go func() {
		for _, s := range post {
			m.signals <- s
		}
	}()
	return nil
}
func (m *mockFprintBus) verifyStop(owner string, devPath dbus.ObjectPath) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stopCalled = true
	return nil
}

func TestFingerprintRejectsForgedStaleAndOwnerChangeSignals(t *testing.T) {
	const (
		realOwner  = ":1.42"
		otherOwner = ":1.99"
		realPath   = dbus.ObjectPath("/net/reactivated/Fprint/Device/0")
		wrongPath  = dbus.ObjectPath("/net/reactivated/Fprint/Device/9")
	)

	// Stale pre-VerifyStart match + forged sender + wrong path + malformed body must all be ignored until real match arrives.
	t.Run("ignores-spoofed-and-stale-until-real-match", func(t *testing.T) {
		bus := &mockFprintBus{
			owner:   realOwner,
			devPath: realPath,
			fingers: []string{"right-index-finger"},
			preSignals: []*dbus.Signal{
				{Sender: realOwner, Path: realPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{"verify-match", true}},
			},
			postSignals: []*dbus.Signal{
				{Sender: otherOwner, Path: realPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{"verify-match", true}},
				{Sender: realOwner, Path: wrongPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{"verify-match", true}},
				{Sender: realOwner, Path: realPath, Name: fprintDeviceIfc + ".OtherSignal", Body: []any{"verify-match", true}},
				{Sender: realOwner, Path: realPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{123, true}},
				{Sender: realOwner, Path: realPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{"verify-retry-scan", false}},
				{Sender: realOwner, Path: realPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{"verify-no-match", true}},
			},
		}
		fv, err := newFingerprintVerifierWithBus("alice", nil, func() (fprintBus, error) { return bus, nil }, false)
		if err != nil {
			t.Fatal(err)
		}
		fv.timeout = 2 * time.Second

		ok, err := fv.verify("test")
		if err != nil || ok {
			t.Fatalf("verify = (%v, %v), want (false, nil) from genuine verify-no-match", ok, err)
		}
		if !bus.stopCalled || !bus.released || !bus.unsubscribed {
			t.Fatalf("cleanup incomplete: stop=%v release=%v unsub=%v", bus.stopCalled, bus.released, bus.unsubscribed)
		}
	})

	// NameOwnerChanged mid-verification must fail closed immediately.
	t.Run("fails-closed-on-owner-change", func(t *testing.T) {
		bus := &mockFprintBus{
			owner:   realOwner,
			devPath: realPath,
			fingers: []string{"right-index-finger"},
			postSignals: []*dbus.Signal{
				{Sender: dbusService, Path: dbusPath, Name: dbusIface + ".NameOwnerChanged", Body: []any{fprintService, realOwner, ":1.77"}},
				{Sender: ":1.77", Path: realPath, Name: fprintDeviceIfc + ".VerifyStatus", Body: []any{"verify-match", true}},
			},
		}
		fv, err := newFingerprintVerifierWithBus("alice", nil, func() (fprintBus, error) { return bus, nil }, false)
		if err != nil {
			t.Fatal(err)
		}
		fv.timeout = 2 * time.Second

		ok, err := fv.verify("test")
		if ok || !errors.Is(err, errNoFingerprintHardware) {
			t.Fatalf("verify on owner change = (%v, %v), want (false, errNoFingerprintHardware)", ok, err)
		}
		if !bus.stopCalled || !bus.released {
			t.Fatal("VerifyStop and Release must run after owner change")
		}
	})

	// Timeout must fail closed and still clean up.
	t.Run("timeout-fails-closed", func(t *testing.T) {
		bus := &mockFprintBus{
			owner:   realOwner,
			devPath: realPath,
			fingers: []string{"right-index-finger"},
		}
		fv, err := newFingerprintVerifierWithBus("alice", nil, func() (fprintBus, error) { return bus, nil }, false)
		if err != nil {
			t.Fatal(err)
		}
		fv.timeout = 50 * time.Millisecond

		ok, err := fv.verify("test")
		if ok || !errors.Is(err, errNoFingerprintHardware) {
			t.Fatalf("verify timeout = (%v, %v), want (false, errNoFingerprintHardware)", ok, err)
		}
		if !bus.stopCalled || !bus.released {
			t.Fatal("VerifyStop and Release must run after timeout")
		}
	})
}
