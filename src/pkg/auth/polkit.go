package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
	"golang.org/x/term"
)

const (
	polkitService = "org.freedesktop.PolicyKit1"
	polkitPath    = "/org/freedesktop/PolicyKit1/Authority"
	polkitIface   = "org.freedesktop.PolicyKit1.Authority"
	polkitAllowUI = uint32(1)
	polkitTimeout = 60 * time.Second

	login1Service = "org.freedesktop.login1"
	login1Path    = "/org/freedesktop/login1"
	login1Iface   = "org.freedesktop.login1.Manager"
)

type polkitSubject struct {
	Kind    string
	Details map[string]dbus.Variant
}

type polkitAuthResult struct {
	IsAuthorized bool
	IsChallenge  bool
	Details      map[string]string
}

type polkitBus interface {
	getNameOwner(name string) (string, error)
	checkAuthorization(ctx context.Context, owner string, subject polkitSubject, actionID string, details map[string]string, flags uint32, cancelID string) (polkitAuthResult, error)
	cancelCheckAuthorization(owner string, cancelID string) error
	activeSessionForUID(uid uint32) (string, error)
}

type systemPolkitBus struct {
	conn *dbus.Conn
}

func openSystemPolkitBus() (polkitBus, error) {
	conn, err := dbus.SystemBus()
	if err != nil {
		return nil, fmt.Errorf("%w: connecting to system bus: %v", ErrPolkitUnavailable, err)
	}
	return &systemPolkitBus{conn: conn}, nil
}

func (b *systemPolkitBus) getNameOwner(name string) (string, error) {
	var owner string
	obj := b.conn.Object(dbusService, dbusPath)
	if err := obj.Call(dbusIface+".GetNameOwner", 0, name).Store(&owner); err != nil {
		var started uint32
		if startErr := obj.Call(dbusIface+".StartServiceByName", 0, name, uint32(0)).Store(&started); startErr != nil {
			return "", fmt.Errorf("%w: activating %s: %v", ErrPolkitUnavailable, name, startErr)
		}
		if err := obj.Call(dbusIface+".GetNameOwner", 0, name).Store(&owner); err != nil {
			return "", fmt.Errorf("%w: resolving %s owner: %v", ErrPolkitUnavailable, name, err)
		}
	}
	if owner == "" {
		return "", fmt.Errorf("%w: empty owner for %s", ErrPolkitUnavailable, name)
	}
	return owner, nil
}

func (b *systemPolkitBus) checkAuthorization(ctx context.Context, owner string, subject polkitSubject, actionID string, details map[string]string, flags uint32, cancelID string) (polkitAuthResult, error) {
	var res polkitAuthResult
	call := b.conn.Object(owner, polkitPath).CallWithContext(
		ctx, polkitIface+".CheckAuthorization", 0,
		subject, actionID, details, flags, cancelID,
	)
	if call.Err != nil {
		return polkitAuthResult{}, call.Err
	}
	if err := call.Store(&res); err != nil {
		return polkitAuthResult{}, err
	}
	return res, nil
}

func (b *systemPolkitBus) cancelCheckAuthorization(owner string, cancelID string) error {
	if cancelID == "" {
		return nil
	}
	return b.conn.Object(owner, polkitPath).Call(polkitIface+".CancelCheckAuthorization", 0, cancelID).Err
}

type loginSession struct {
	ID   string
	UID  uint32
	User string
	Seat string
	Path dbus.ObjectPath
}

func (b *systemPolkitBus) activeSessionForUID(uid uint32) (string, error) {
	var sessions []loginSession
	if err := b.conn.Object(login1Service, login1Path).Call(login1Iface+".ListSessions", 0).Store(&sessions); err != nil {
		return "", fmt.Errorf("listing logind sessions: %w", err)
	}
	fallback := ""
	for _, s := range sessions {
		if s.UID != uid {
			continue
		}
		if s.Seat != "" {
			return s.ID, nil
		}
		if fallback == "" {
			fallback = s.ID
		}
	}
	if fallback != "" {
		return fallback, nil
	}
	return "", fmt.Errorf("no active logind session for uid %d", uid)
}

// PolkitVerifier delegates PAM authentication to polkitd over the system D-Bus.
type PolkitVerifier struct {
	actionID    string
	targetUID   uint32
	peerPID     uint32
	usePeer     bool
	sendDetails bool
	logf        func(string, ...any)
	openBus     func() (polkitBus, error)
	timeout     time.Duration
}

// NewPolkitVerifierForProcess targets a specific caller PID and UID.
func NewPolkitVerifierForProcess(pid, uid uint32, logf func(string, ...any)) *PolkitVerifier {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &PolkitVerifier{
		actionID:    PolkitActionID,
		targetUID:   uid,
		peerPID:     pid,
		usePeer:     true,
		sendDetails: os.Geteuid() == 0,
		logf:        logf,
		openBus:     openSystemPolkitBus,
		timeout:     polkitTimeout,
	}
}

// NewPolkitVerifierForUser targets the active logind session for uid.
func NewPolkitVerifierForUser(uid uint32, logf func(string, ...any)) *PolkitVerifier {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	return &PolkitVerifier{
		actionID:    PolkitActionID,
		targetUID:   uid,
		usePeer:     false,
		sendDetails: os.Geteuid() == 0,
		logf:        logf,
		openBus:     openSystemPolkitBus,
		timeout:     polkitTimeout,
	}
}

// Verify runs a fresh Polkit/PAM authorization check.
func (pv *PolkitVerifier) Verify(reason string) (bool, error) {
	return pv.VerifyContext(context.Background(), reason)
}

// VerifyContext runs a Polkit/PAM authorization check and cancels it if parentCtx is cancelled.
func (pv *PolkitVerifier) VerifyContext(parentCtx context.Context, reason string) (bool, error) {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	if err := parentCtx.Err(); err != nil {
		return false, err
	}
	openFn := pv.openBus
	if openFn == nil {
		openFn = openSystemPolkitBus
	}
	bus, err := openFn()
	if err != nil {
		return false, err
	}
	owner, err := bus.getNameOwner(polkitService)
	if err != nil {
		return false, err
	}

	subject, err := pv.buildSubject(bus)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrPolkitUnavailable, err)
	}

	actionID := pv.actionID
	if actionID == "" {
		actionID = PolkitActionID
	}
	details := map[string]string{}
	if reason != "" && pv.sendDetails {
		details["polkit.message"] = reason
	}

	cancelID := randomCancelID()
	timeout := pv.timeout
	if timeout <= 0 {
		timeout = polkitTimeout
	}
	ctx, cancel := context.WithTimeout(parentCtx, timeout)
	defer cancel()

	if pv.logf != nil {
		pv.logf("requesting polkit/PAM authentication: %s", reason)
	}
	res, err := bus.checkAuthorization(ctx, owner, subject, actionID, details, polkitAllowUI, cancelID)
	if err != nil {
		if parentCtx.Err() != nil {
			_ = bus.cancelCheckAuthorization(owner, cancelID)
			return false, parentCtx.Err()
		}
		if ctx.Err() != nil {
			_ = bus.cancelCheckAuthorization(owner, cancelID)
			return false, fmt.Errorf("%w: timed out after %s", ErrPolkitUnavailable, timeout)
		}
		return false, fmt.Errorf("%w: %v", ErrPolkitUnavailable, err)
	}
	if parentCtx.Err() != nil {
		return false, parentCtx.Err()
	}
	return res.IsAuthorized, nil
}

func (pv *PolkitVerifier) buildSubject(bus polkitBus) (polkitSubject, error) {
	if pv.usePeer && pv.peerPID > 0 {
		startTime, err := procStartTime(pv.peerPID)
		if err != nil {
			return polkitSubject{}, err
		}
		return polkitSubject{
			Kind: "unix-process",
			Details: map[string]dbus.Variant{
				"pid":        dbus.MakeVariant(pv.peerPID),
				"start-time": dbus.MakeVariant(startTime),
				"uid":        dbus.MakeVariant(int32(pv.targetUID)),
			},
		}, nil
	}
	sid, err := bus.activeSessionForUID(pv.targetUID)
	if err != nil {
		return polkitSubject{}, err
	}
	return polkitSubject{
		Kind: "unix-session",
		Details: map[string]dbus.Variant{
			"session-id": dbus.MakeVariant(sid),
		},
	}, nil
}

func procStartTime(pid uint32) (uint64, error) {
	data, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return 0, fmt.Errorf("reading /proc/%d/stat: %w", pid, err)
	}
	return parseProcStatStartTime(string(data))
}

func parseProcStatStartTime(statLine string) (uint64, error) {
	closeParen := strings.LastIndexByte(statLine, ')')
	if closeParen < 0 || closeParen+2 >= len(statLine) {
		return 0, errors.New("malformed /proc/pid/stat")
	}
	fields := strings.Fields(statLine[closeParen+2:])
	if len(fields) <= 19 {
		return 0, errors.New("truncated /proc/pid/stat")
	}
	v, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("parsing process start time: %w", err)
	}
	return v, nil
}

func randomCancelID() string {
	var b [12]byte
	_, _ = rand.Read(b[:])
	return "besa-" + hex.EncodeToString(b[:])
}

// StartTTYPolkitAgent starts pkttyagent --fallback for the current TTY process.
func StartTTYPolkitAgent() func() {
	if !term.IsTerminal(int(os.Stdin.Fd())) {
		return func() {}
	}
	bin, err := exec.LookPath("pkttyagent")
	if err != nil {
		return func() {}
	}
	pid := uint32(os.Getpid())
	startTime, err := procStartTime(pid)
	if err != nil {
		return func() {}
	}
	r, w, err := os.Pipe()
	if err != nil {
		return func() {}
	}

	cmd := exec.Command(bin,
		"--fallback",
		"--process", fmt.Sprintf("%d,%d", pid, startTime),
		"--notify-fd", "3",
	)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stderr
	cmd.Stderr = os.Stderr
	cmd.ExtraFiles = []*os.File{w}

	if err := cmd.Start(); err != nil {
		_ = r.Close()
		_ = w.Close()
		return func() {}
	}
	_ = w.Close()

	done := make(chan struct{})
	go func() {
		var buf [1]byte
		_, _ = r.Read(buf[:])
		_ = r.Close()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
	}

	return func() {
		if cmd.Process != nil {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
	}
}
