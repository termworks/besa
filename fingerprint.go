package main

// User verification via fprintd over the system D-Bus.

import (
	"errors"
	"fmt"
	"os/user"
	"time"

	"github.com/godbus/dbus/v5"
)

const (
	dbusService     = "org.freedesktop.DBus"
	dbusPath        = "/org/freedesktop/DBus"
	dbusIface       = "org.freedesktop.DBus"
	fprintService   = "net.reactivated.Fprint"
	fprintManager   = "/net/reactivated/Fprint/Manager"
	fprintDeviceIfc = "net.reactivated.Fprint.Device"
	fprintMgrIfc    = "net.reactivated.Fprint.Manager"

	fingerprintTimeout = 35 * time.Second
)

var errNoFingerprintHardware = errors.New("fingerprint sensor unavailable")

type biometricVerifier interface {
	verify(reason string) (bool, error)
}

type fprintBus interface {
	getNameOwner(name string) (string, error)
	defaultDevice(owner string) (dbus.ObjectPath, error)
	listEnrolledFingers(owner string, devPath dbus.ObjectPath, username string) ([]string, error)
	claim(owner string, devPath dbus.ObjectPath, username string) error
	release(owner string, devPath dbus.ObjectPath) error
	verifyStart(owner string, devPath dbus.ObjectPath, finger string) error
	verifyStop(owner string, devPath dbus.ObjectPath) error
	subscribe(owner string, devPath dbus.ObjectPath) (<-chan *dbus.Signal, func(), error)
}

type systemFprintBus struct {
	conn *dbus.Conn
}

func openSystemFprintBus() (fprintBus, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("connecting to the system bus: %w", err)
	}
	return &systemFprintBus{conn: conn}, nil
}

func (b *systemFprintBus) getNameOwner(name string) (string, error) {
	var owner string
	obj := b.conn.Object(dbusService, dbusPath)
	if err := obj.Call(dbusIface+".GetNameOwner", 0, name).Store(&owner); err != nil {
		// fprintd is D-Bus activated and exits when idle; wake it before pinning its unique owner.
		var started uint32
		if startErr := obj.Call(dbusIface+".StartServiceByName", 0, name, uint32(0)).Store(&started); startErr != nil {
			return "", fmt.Errorf("%w: activating %s: %v", errNoFingerprintHardware, name, startErr)
		}
		if err := obj.Call(dbusIface+".GetNameOwner", 0, name).Store(&owner); err != nil {
			return "", fmt.Errorf("%w: resolving %s owner: %v", errNoFingerprintHardware, name, err)
		}
	}
	if owner == "" {
		return "", fmt.Errorf("%w: empty owner for %s", errNoFingerprintHardware, name)
	}
	return owner, nil
}

func (b *systemFprintBus) defaultDevice(owner string) (dbus.ObjectPath, error) {
	var devPath dbus.ObjectPath
	mgr := b.conn.Object(owner, fprintManager)
	if err := mgr.Call(fprintMgrIfc+".GetDefaultDevice", 0).Store(&devPath); err != nil {
		return "", fmt.Errorf("%w: %v", errNoFingerprintHardware, err)
	}
	return devPath, nil
}

func (b *systemFprintBus) listEnrolledFingers(owner string, devPath dbus.ObjectPath, username string) ([]string, error) {
	var fingers []string
	dev := b.conn.Object(owner, devPath)
	if err := dev.Call(fprintDeviceIfc+".ListEnrolledFingers", 0, username).Store(&fingers); err != nil {
		return nil, fmt.Errorf("listing enrolled fingers: %w", err)
	}
	return fingers, nil
}

func (b *systemFprintBus) claim(owner string, devPath dbus.ObjectPath, username string) error {
	return b.conn.Object(owner, devPath).Call(fprintDeviceIfc+".Claim", 0, username).Err
}

func (b *systemFprintBus) release(owner string, devPath dbus.ObjectPath) error {
	return b.conn.Object(owner, devPath).Call(fprintDeviceIfc+".Release", 0).Err
}

func (b *systemFprintBus) verifyStart(owner string, devPath dbus.ObjectPath, finger string) error {
	return b.conn.Object(owner, devPath).Call(fprintDeviceIfc+".VerifyStart", 0, finger).Err
}

func (b *systemFprintBus) verifyStop(owner string, devPath dbus.ObjectPath) error {
	return b.conn.Object(owner, devPath).Call(fprintDeviceIfc+".VerifyStop", 0).Err
}

func (b *systemFprintBus) subscribe(owner string, devPath dbus.ObjectPath) (<-chan *dbus.Signal, func(), error) {
	verifyOpts := []dbus.MatchOption{
		dbus.WithMatchSender(owner),
		dbus.WithMatchObjectPath(devPath),
		dbus.WithMatchInterface(fprintDeviceIfc),
		dbus.WithMatchMember("VerifyStatus"),
	}
	ownerOpts := []dbus.MatchOption{
		dbus.WithMatchSender(dbusService),
		dbus.WithMatchObjectPath(dbusPath),
		dbus.WithMatchInterface(dbusIface),
		dbus.WithMatchMember("NameOwnerChanged"),
		dbus.WithMatchArg(0, fprintService),
	}

	if err := b.conn.AddMatchSignal(verifyOpts...); err != nil {
		return nil, nil, fmt.Errorf("%w: subscribing to VerifyStatus: %v", errNoFingerprintHardware, err)
	}
	if err := b.conn.AddMatchSignal(ownerOpts...); err != nil {
		_ = b.conn.RemoveMatchSignal(verifyOpts...)
		return nil, nil, fmt.Errorf("%w: subscribing to NameOwnerChanged: %v", errNoFingerprintHardware, err)
	}

	signals := make(chan *dbus.Signal, 32)
	b.conn.Signal(signals)
	cleanup := func() {
		b.conn.RemoveSignal(signals)
		_ = b.conn.RemoveMatchSignal(ownerOpts...)
		_ = b.conn.RemoveMatchSignal(verifyOpts...)
	}
	return signals, cleanup, nil
}

type fingerprintVerifier struct {
	username string
	logf     func(string, ...any)
	openBus  func() (fprintBus, error)
	timeout  time.Duration
	notify   bool
}

func newFingerprintVerifier(logf func(string, ...any)) (*fingerprintVerifier, error) {
	u, err := user.Current()
	if err != nil {
		return nil, err
	}
	return newFingerprintVerifierForUser(u.Username, logf)
}

func newFingerprintVerifierForUser(username string, logf func(string, ...any)) (*fingerprintVerifier, error) {
	if username == "" {
		return nil, errors.New("fingerprint username must not be empty")
	}
	return newFingerprintVerifierWithBus(username, logf, openSystemFprintBus, true)
}

func newFingerprintVerifierWithBus(username string, logf func(string, ...any), openBus func() (fprintBus, error), sendNotify bool) (*fingerprintVerifier, error) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	fv := &fingerprintVerifier{
		username: username,
		logf:     logf,
		openBus:  openBus,
		timeout:  fingerprintTimeout,
		notify:   sendNotify,
	}

	bus, err := fv.openBus()
	if err != nil {
		return nil, err
	}
	owner, err := bus.getNameOwner(fprintService)
	if err != nil {
		return nil, err
	}
	devPath, err := bus.defaultDevice(owner)
	if err != nil {
		return nil, err
	}
	fingers, err := bus.listEnrolledFingers(owner, devPath, fv.username)
	if err != nil {
		return nil, err
	}
	if len(fingers) == 0 {
		return nil, fmt.Errorf("no fingerprints enrolled for %s (run fprintd-enroll)", fv.username)
	}
	logf("fingerprint verification enabled (%d finger(s) enrolled)", len(fingers))
	return fv, nil
}

// verify performs one authenticated fprintd scan with pinned D-Bus sender checks.
func (fv *fingerprintVerifier) verify(reason string) (bool, error) {
	openFn := fv.openBus
	if openFn == nil {
		openFn = openSystemFprintBus
	}
	bus, err := openFn()
	if err != nil {
		return false, fmt.Errorf("%w: %v", errNoFingerprintHardware, err)
	}

	owner, err := bus.getNameOwner(fprintService)
	if err != nil {
		return false, err
	}
	devPath, err := bus.defaultDevice(owner)
	if err != nil {
		return false, err
	}

	if err := bus.claim(owner, devPath, fv.username); err != nil {
		return false, fmt.Errorf("%w: claiming the sensor: %v", errNoFingerprintHardware, err)
	}
	defer func() { _ = bus.release(owner, devPath) }()

	signals, cleanup, err := bus.subscribe(owner, devPath)
	if err != nil {
		return false, err
	}
	defer cleanup()

	// Drain any queued signals received before VerifyStart begins.
	drainSignals(signals)

	if err := bus.verifyStart(owner, devPath, "any"); err != nil {
		return false, fmt.Errorf("%w: starting verification: %v", errNoFingerprintHardware, err)
	}
	defer func() { _ = bus.verifyStop(owner, devPath) }()

	if fv.notify {
		notifyPrompt("Touch the fingerprint sensor", reason)
		defer dismissPrompt()
	}
	if fv.logf != nil {
		fv.logf("waiting for fingerprint: %s", reason)
	}

	timeout := fv.timeout
	if timeout <= 0 {
		timeout = fingerprintTimeout
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		select {
		case <-timer.C:
			return false, fmt.Errorf("%w: no response from the sensor in %s", errNoFingerprintHardware, timeout)

		case sig, ok := <-signals:
			if !ok {
				return false, fmt.Errorf("%w: signal stream closed", errNoFingerprintHardware)
			}
			if sig == nil {
				continue
			}

			if isOwnerChangedSignal(sig, fprintService, owner) {
				return false, fmt.Errorf("%w: fprintd owner changed mid-verification", errNoFingerprintHardware)
			}

			result, done, valid := parseVerifyStatusSignal(sig, owner, devPath)
			if !valid {
				continue
			}
			if !done {
				if fv.logf != nil {
					fv.logf("fingerprint retry: %s", result)
				}
				continue
			}
			switch result {
			case "verify-match":
				return true, nil
			case "verify-no-match":
				return false, nil
			case "verify-disconnected":
				return false, fmt.Errorf("%w: sensor disconnected mid-scan", errNoFingerprintHardware)
			default:
				return false, fmt.Errorf("%w: %s", errNoFingerprintHardware, result)
			}
		}
	}
}

func drainSignals(ch <-chan *dbus.Signal) {
	for {
		select {
		case <-ch:
		default:
			return
		}
	}
}

func isOwnerChangedSignal(sig *dbus.Signal, serviceName, expectedOwner string) bool {
	if sig.Sender != dbusService || sig.Path != dbusPath || sig.Name != dbusIface+".NameOwnerChanged" {
		return false
	}
	if len(sig.Body) != 3 {
		return false
	}
	name, ok1 := sig.Body[0].(string)
	oldOwner, ok2 := sig.Body[1].(string)
	newOwner, ok3 := sig.Body[2].(string)
	if !ok1 || !ok2 || !ok3 || name != serviceName {
		return false
	}
	return oldOwner == expectedOwner && newOwner != expectedOwner
}

func parseVerifyStatusSignal(sig *dbus.Signal, expectedOwner string, expectedPath dbus.ObjectPath) (string, bool, bool) {
	if sig.Sender != expectedOwner || sig.Path != expectedPath || sig.Name != fprintDeviceIfc+".VerifyStatus" {
		return "", false, false
	}
	if len(sig.Body) != 2 {
		return "", false, false
	}
	result, ok1 := sig.Body[0].(string)
	done, ok2 := sig.Body[1].(bool)
	if !ok1 || !ok2 || result == "" {
		return "", false, false
	}
	return result, done, true
}
