package ui

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/godbus/dbus/v5"
)

type fakeNotifyBus struct {
	mu      sync.Mutex
	caps    []string
	nextID  uint32
	events  chan notifyEvent
	posted  []postedNotification
	closed  []uint32
	notifyW chan uint32
}

type postedNotification struct {
	id      uint32
	summary string
	body    string
	actions []string
}

func newFakeNotifyBus(caps ...string) *fakeNotifyBus {
	return &fakeNotifyBus{
		caps:    caps,
		nextID:  1,
		events:  make(chan notifyEvent, 16),
		notifyW: make(chan uint32, 8),
	}
}

func (f *fakeNotifyBus) capabilities() ([]string, error) {
	return append([]string(nil), f.caps...), nil
}

func (f *fakeNotifyBus) subscribe() (<-chan notifyEvent, func(), error) {
	return f.events, func() {}, nil
}

func (f *fakeNotifyBus) notify(summary, body string, actions []string, _ map[string]dbus.Variant, _ int32) (uint32, error) {
	f.mu.Lock()
	id := f.nextID
	f.nextID++
	f.posted = append(f.posted, postedNotification{
		id:      id,
		summary: summary,
		body:    body,
		actions: append([]string(nil), actions...),
	})
	f.mu.Unlock()
	f.notifyW <- id
	return id, nil
}

func (f *fakeNotifyBus) closeNotification(id uint32) error {
	f.mu.Lock()
	f.closed = append(f.closed, id)
	f.mu.Unlock()
	return nil
}

func TestNotificationApproverRequiresActionsCapability(t *testing.T) {
	bus := newFakeNotifyBus("body", "persistence")
	if _, err := newNotificationApproverWithBus(bus); err == nil {
		t.Fatal("expected error when 'actions' capability is missing")
	}
}

func TestNotificationApproverSelectsAction(t *testing.T) {
	bus := newFakeNotifyBus("body", "actions")
	ap, err := newNotificationApproverWithBus(bus)
	if err != nil {
		t.Fatal(err)
	}

	type res struct {
		choice string
		err    error
	}
	done := make(chan res, 1)
	go func() {
		choice, err := ap.ConfirmContext(context.Background(), "Use Besa for this site?", []string{"Use Besa", "Cancel"})
		done <- res{choice, err}
	}()

	id := <-bus.notifyW
	bus.events <- notifyEvent{id: id, actionKey: "default"}

	r := <-done
	if r.err != nil || r.choice != "Use Besa" {
		t.Fatalf("ConfirmContext = (%q, %v), want (Use Besa, nil)", r.choice, r.err)
	}
	bus.mu.Lock()
	defer bus.mu.Unlock()
	if len(bus.closed) != 1 || bus.closed[0] != id {
		t.Fatalf("closed = %v, want [%d]", bus.closed, id)
	}
}

func TestNotificationApproverCancelDismissesAndDiscardsLateClick(t *testing.T) {
	bus := newFakeNotifyBus("body", "actions")
	ap, err := newNotificationApproverWithBus(bus)
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	type res struct {
		choice string
		err    error
	}
	done := make(chan res, 1)
	go func() {
		choice, err := ap.ConfirmContext(ctx, "Use Besa for this site?", []string{"Use Besa", "Cancel"})
		done <- res{choice, err}
	}()

	id := <-bus.notifyW
	cancel()

	r := <-done
	if !errors.Is(r.err, context.Canceled) || r.choice != "" {
		t.Fatalf("ConfirmContext after cancel = (%q, %v), want ('', context.Canceled)", r.choice, r.err)
	}

	// Late click after cancellation must have no effect and notification must be closed.
	bus.events <- notifyEvent{id: id, actionKey: "default"}
	bus.mu.Lock()
	defer bus.mu.Unlock()
	if len(bus.closed) == 0 || bus.closed[0] != id {
		t.Fatalf("expected CloseNotification(%d) on cancel, got %v", id, bus.closed)
	}
}

func TestNotificationApproverDismissedNotificationReturnsEmpty(t *testing.T) {
	bus := newFakeNotifyBus("body", "actions")
	ap, err := newNotificationApproverWithBus(bus)
	if err != nil {
		t.Fatal(err)
	}

	type res struct {
		choice string
		err    error
	}
	done := make(chan res, 1)
	go func() {
		choice, err := ap.ConfirmContext(context.Background(), "Use Besa?", []string{"Use Besa", "Cancel"})
		done <- res{choice, err}
	}()

	id := <-bus.notifyW
	bus.events <- notifyEvent{id: id, closed: true}

	r := <-done
	if r.err != nil || r.choice != "" {
		t.Fatalf("ConfirmContext after close = (%q, %v), want ('', nil)", r.choice, r.err)
	}
}

func TestNotificationApproverPickerRowFormatting(t *testing.T) {
	bus := newFakeNotifyBus("body", "actions")
	ap, err := newNotificationApproverWithBus(bus)
	if err != nil {
		t.Fatal(err)
	}
	ap.timeout = 2 * time.Second

	row1 := "\talice\t61626364"
	row2 := "\tbob\t65666768"
	type res struct {
		choice string
		err    error
	}
	done := make(chan res, 1)
	go func() {
		choice, err := ap.ConfirmContext(context.Background(), "Sign in as:", []string{row1, row2})
		done <- res{choice, err}
	}()

	id := <-bus.notifyW
	bus.mu.Lock()
	actions := bus.posted[0].actions
	bus.mu.Unlock()
	if len(actions) != 4 || actions[1] != "alice (61626364)" || actions[3] != "bob (65666768)" {
		t.Fatalf("unexpected formatted actions: %#v", actions)
	}

	bus.events <- notifyEvent{id: id, actionKey: "choice-1"}
	r := <-done
	if r.err != nil || r.choice != row2 {
		t.Fatalf("picker selection = (%q, %v), want (%q, nil)", r.choice, r.err, row2)
	}
}
