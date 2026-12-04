package main

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

type fakePolkitBus struct {
	owner        string
	ownerErr     error
	sessionID    string
	sessionErr   error
	result       polkitAuthResult
	checkErr     error
	blockUntil   <-chan struct{}
	gotOwner     string
	gotSubject   polkitSubject
	gotAction    string
	gotDetails   map[string]string
	gotFlags     uint32
	gotCancelID  string
	canceledWith string
}

func (b *fakePolkitBus) getNameOwner(name string) (string, error) {
	if b.ownerErr != nil {
		return "", b.ownerErr
	}
	return b.owner, nil
}

func (b *fakePolkitBus) checkAuthorization(ctx context.Context, owner string, subject polkitSubject, actionID string, details map[string]string, flags uint32, cancelID string) (polkitAuthResult, error) {
	b.gotOwner = owner
	b.gotSubject = subject
	b.gotAction = actionID
	b.gotDetails = details
	b.gotFlags = flags
	b.gotCancelID = cancelID
	if b.blockUntil != nil {
		select {
		case <-ctx.Done():
			return polkitAuthResult{}, ctx.Err()
		case <-b.blockUntil:
		}
	}
	if b.checkErr != nil {
		return polkitAuthResult{}, b.checkErr
	}
	return b.result, nil
}

func (b *fakePolkitBus) cancelCheckAuthorization(owner string, cancelID string) error {
	b.canceledWith = cancelID
	return nil
}

func (b *fakePolkitBus) activeSessionForUID(uid uint32) (string, error) {
	if b.sessionErr != nil {
		return "", b.sessionErr
	}
	return b.sessionID, nil
}

func TestParseProcStatStartTime(t *testing.T) {
	// Handles spaces and nested parentheses inside process comm field.
	line := "4242 (my (weird) proc) S 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 987654321 20 21"
	got, err := parseProcStatStartTime(line)
	if err != nil {
		t.Fatalf("parseProcStatStartTime: %v", err)
	}
	if got != 987654321 {
		t.Fatalf("starttime = %d, want 987654321", got)
	}

	// Real /proc/self/stat parses cleanly.
	if st, err := procStartTime(uint32(os.Getpid())); err != nil || st == 0 {
		t.Fatalf("procStartTime(self) = (%d, %v)", st, err)
	}

	if _, err := parseProcStatStartTime("bad-line"); err == nil {
		t.Fatal("expected error for malformed stat line")
	}
	if _, err := parseProcStatStartTime("1 (x) S 1 2 3"); err == nil {
		t.Fatal("expected error for truncated stat line")
	}
}

func TestPolkitVerifierProcessAndSessionSubjects(t *testing.T) {
	bus := &fakePolkitBus{
		owner:  ":1.42",
		result: polkitAuthResult{IsAuthorized: true},
	}
	pv := newPolkitVerifierForProcess(uint32(os.Getpid()), uint32(os.Geteuid()), nil)
	pv.sendDetails = true
	pv.openBus = func() (polkitBus, error) { return bus, nil }

	ok, err := pv.verify("Retrieve password \"bank\"")
	if err != nil || !ok {
		t.Fatalf("verify process subject = (%v, %v), want (true, nil)", ok, err)
	}
	if bus.gotOwner != ":1.42" || bus.gotAction != polkitActionID || bus.gotFlags != polkitAllowUI {
		t.Fatalf("unexpected bus call: owner=%q action=%q flags=%d", bus.gotOwner, bus.gotAction, bus.gotFlags)
	}
	if bus.gotSubject.Kind != "unix-process" {
		t.Fatalf("subject kind = %q, want unix-process", bus.gotSubject.Kind)
	}
	if bus.gotDetails["polkit.message"] != "Retrieve password \"bank\"" {
		t.Fatalf("polkit.message = %q", bus.gotDetails["polkit.message"])
	}

	// Non-root callers omit details so polkitd accepts unprivileged CheckAuthorization.
	pvUnpriv := newPolkitVerifierForProcess(uint32(os.Getpid()), uint32(os.Geteuid()), nil)
	pvUnpriv.sendDetails = false
	pvUnpriv.openBus = func() (polkitBus, error) { return bus, nil }
	if ok, err := pvUnpriv.verify("Retrieve password"); err != nil || !ok {
		t.Fatalf("verify unprivileged = (%v, %v)", ok, err)
	}
	if len(bus.gotDetails) != 0 {
		t.Fatalf("unprivileged call sent details: %v", bus.gotDetails)
	}

	// User session mode uses unix-session subject.
	bus2 := &fakePolkitBus{
		owner:     ":1.99",
		sessionID: "c2",
		result:    polkitAuthResult{IsAuthorized: false},
	}
	pv2 := newPolkitVerifierForUser(1000, nil)
	pv2.openBus = func() (polkitBus, error) { return bus2, nil }
	ok, err = pv2.verify("Sign in")
	if err != nil || ok {
		t.Fatalf("verify denied session = (%v, %v), want (false, nil)", ok, err)
	}
	if bus2.gotSubject.Kind != "unix-session" {
		t.Fatalf("subject kind = %q, want unix-session", bus2.gotSubject.Kind)
	}
}

func TestPolkitVerifierErrorsAndTimeoutCancellation(t *testing.T) {
	busErr := &fakePolkitBus{
		owner:    ":1.42",
		checkErr: errors.New("dbus disconnected"),
	}
	pv := newPolkitVerifierForProcess(uint32(os.Getpid()), uint32(os.Geteuid()), nil)
	pv.openBus = func() (polkitBus, error) { return busErr, nil }
	if ok, err := pv.verify("test"); ok || !errors.Is(err, errPolkitUnavailable) {
		t.Fatalf("bus error = (%v, %v), want errPolkitUnavailable", ok, err)
	}

	// Timeout triggers CancelCheckAuthorization with the exact cancelID.
	never := make(chan struct{})
	defer close(never)
	busTimeout := &fakePolkitBus{
		owner:      ":1.42",
		blockUntil: never,
	}
	pvTimeout := newPolkitVerifierForProcess(uint32(os.Getpid()), uint32(os.Geteuid()), nil)
	pvTimeout.openBus = func() (polkitBus, error) { return busTimeout, nil }
	pvTimeout.timeout = 25 * time.Millisecond

	ok, err := pvTimeout.verify("timeout test")
	if ok || !errors.Is(err, errPolkitUnavailable) {
		t.Fatalf("timeout = (%v, %v), want errPolkitUnavailable", ok, err)
	}
	if busTimeout.canceledWith == "" || busTimeout.canceledWith != busTimeout.gotCancelID {
		t.Fatalf("expected CancelCheckAuthorization(%q), got %q", busTimeout.gotCancelID, busTimeout.canceledWith)
	}
}
