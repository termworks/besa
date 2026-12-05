package ui

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/godbus/dbus/v5"
)

const approvalTimeout = 45 * time.Second

// Approver presents an interactive confirmation or selection prompt.
type Approver interface {
	Confirm(title string, choices []string) (string, error)
}

// ContextApprover supports cancelling an active prompt via ctx.
type ContextApprover interface {
	Approver
	ConfirmContext(ctx context.Context, title string, choices []string) (string, error)
}

// ConfirmWithContext runs ConfirmContext when supported and enforces ctx cancellation.
func ConfirmWithContext(ctx context.Context, a Approver, title string, choices []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if a == nil {
		return "", errors.New("no approver configured")
	}
	if ca, ok := a.(ContextApprover); ok {
		return ca.ConfirmContext(ctx, title, choices)
	}
	type result struct {
		choice string
		err    error
	}
	ch := make(chan result, 1)
	go func() {
		choice, err := a.Confirm(title, choices)
		ch <- result{choice: choice, err: err}
	}()
	select {
	case <-ctx.Done():
		return "", ctx.Err()
	case r := <-ch:
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return r.choice, r.err
	}
}

type notifyEvent struct {
	id        uint32
	actionKey string
	closed    bool
}

type notifyBus interface {
	capabilities() ([]string, error)
	subscribe() (<-chan notifyEvent, func(), error)
	notify(summary, body string, actions []string, hints map[string]dbus.Variant, expire int32) (uint32, error)
	closeNotification(id uint32) error
}

type sessionNotifyBus struct {
	conn *dbus.Conn
}

func openSessionNotifyBus() (notifyBus, error) {
	conn, err := dbus.SessionBus()
	if err != nil {
		return nil, fmt.Errorf("connecting to session D-Bus: %w", err)
	}
	return &sessionNotifyBus{conn: conn}, nil
}

func (b *sessionNotifyBus) capabilities() ([]string, error) {
	var caps []string
	call := b.conn.Object(notifyService, notifyPath).Call(notifyIface+".GetCapabilities", 0)
	if call.Err != nil {
		return nil, fmt.Errorf("querying %s capabilities: %w", notifyService, call.Err)
	}
	if err := call.Store(&caps); err != nil {
		return nil, fmt.Errorf("decoding %s capabilities: %w", notifyService, err)
	}
	return caps, nil
}

func (b *sessionNotifyBus) subscribe() (<-chan notifyEvent, func(), error) {
	matchOpts := []dbus.MatchOption{
		dbus.WithMatchInterface(notifyIface),
		dbus.WithMatchObjectPath(dbus.ObjectPath(notifyPath)),
	}
	if err := b.conn.AddMatchSignal(matchOpts...); err != nil {
		return nil, nil, fmt.Errorf("subscribing to %s signals: %w", notifyService, err)
	}
	raw := make(chan *dbus.Signal, 16)
	b.conn.Signal(raw)

	events := make(chan notifyEvent, 16)
	stop := make(chan struct{})
	go func() {
		defer close(events)
		for {
			select {
			case <-stop:
				return
			case sig, ok := <-raw:
				if !ok {
					return
				}
				switch sig.Name {
				case notifyIface + ".ActionInvoked":
					if len(sig.Body) >= 2 {
						id, ok1 := sig.Body[0].(uint32)
						key, ok2 := sig.Body[1].(string)
						if ok1 && ok2 {
							select {
							case events <- notifyEvent{id: id, actionKey: key}:
							case <-stop:
								return
							}
						}
					}
				case notifyIface + ".NotificationClosed":
					if len(sig.Body) >= 1 {
						if id, ok1 := sig.Body[0].(uint32); ok1 {
							select {
							case events <- notifyEvent{id: id, closed: true}:
							case <-stop:
								return
							}
						}
					}
				}
			}
		}
	}()

	cleanup := func() {
		close(stop)
		b.conn.RemoveSignal(raw)
		_ = b.conn.RemoveMatchSignal(matchOpts...)
	}
	return events, cleanup, nil
}

func (b *sessionNotifyBus) notify(summary, body string, actions []string, hints map[string]dbus.Variant, expire int32) (uint32, error) {
	var id uint32
	call := b.conn.Object(notifyService, notifyPath).Call(
		notifyIface+".Notify", 0,
		"Besa", uint32(0), "dialog-password", summary, body, actions, hints, expire,
	)
	if call.Err != nil {
		return 0, call.Err
	}
	if err := call.Store(&id); err != nil {
		return 0, err
	}
	return id, nil
}

func (b *sessionNotifyBus) closeNotification(id uint32) error {
	if id == 0 {
		return nil
	}
	return b.conn.Object(notifyService, notifyPath).Call(notifyIface+".CloseNotification", 0, id).Err
}

// NotificationApprover presents interactive desktop prompts via org.freedesktop.Notifications.
type NotificationApprover struct {
	bus     notifyBus
	timeout time.Duration
}

// NewNotificationApprover verifies org.freedesktop.Notifications supports interactive actions.
func NewNotificationApprover() (*NotificationApprover, error) {
	bus, err := openSessionNotifyBus()
	if err != nil {
		return nil, err
	}
	return newNotificationApproverWithBus(bus)
}

func newNotificationApproverWithBus(bus notifyBus) (*NotificationApprover, error) {
	caps, err := bus.capabilities()
	if err != nil {
		return nil, err
	}
	if !slices.Contains(caps, "actions") {
		return nil, errors.New("desktop notification server does not advertise the 'actions' capability")
	}
	return &NotificationApprover{
		bus:     bus,
		timeout: approvalTimeout,
	}, nil
}

// Confirm displays a notification with action buttons and waits up to the default timeout.
func (n *NotificationApprover) Confirm(title string, choices []string) (string, error) {
	return n.ConfirmContext(context.Background(), title, choices)
}

// ConfirmContext displays a notification with action buttons and dismisses it immediately on ctx cancellation.
func (n *NotificationApprover) ConfirmContext(ctx context.Context, title string, choices []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(choices) == 0 {
		return "", errors.New("approval prompt requires at least one choice")
	}

	timeout := n.timeout
	if timeout <= 0 {
		timeout = approvalTimeout
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	events, cleanup, err := n.bus.subscribe()
	if err != nil {
		return "", err
	}
	defer cleanup()

	actions := make([]string, 0, len(choices)*2)
	keyToChoice := make(map[string]string, len(choices))
	for i, ch := range choices {
		key := fmt.Sprintf("choice-%d", i)
		if i == 0 {
			key = "default"
		}
		actions = append(actions, key, formatActionLabel(ch))
		keyToChoice[key] = ch
	}

	hints := map[string]dbus.Variant{
		"urgency":   dbus.MakeVariant(urgencyCritical),
		"transient": dbus.MakeVariant(true),
		"category":  dbus.MakeVariant("device"),
	}

	id, err := n.bus.notify("Besa", title, actions, hints, expireNever)
	if err != nil {
		return "", fmt.Errorf("posting approval notification: %w", err)
	}
	if err := waitCtx.Err(); err != nil {
		_ = n.bus.closeNotification(id)
		return "", err
	}

	for {
		select {
		case <-waitCtx.Done():
			_ = n.bus.closeNotification(id)
			if errors.Is(waitCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
				return "", errors.New("timed out waiting for approval")
			}
			return "", waitCtx.Err()
		case ev, ok := <-events:
			if !ok {
				return "", errors.New("notification event stream closed")
			}
			if ev.id != id {
				continue
			}
			if err := waitCtx.Err(); err != nil {
				_ = n.bus.closeNotification(id)
				return "", err
			}
			if ev.closed {
				return "", nil
			}
			_ = n.bus.closeNotification(id)
			if choice, found := keyToChoice[ev.actionKey]; found {
				return choice, nil
			}
			return "", nil
		}
	}
}

func formatActionLabel(choice string) string {
	trimmed := strings.TrimSpace(choice)
	if !strings.Contains(choice, "\t") {
		return trimmed
	}
	parts := strings.Split(strings.TrimPrefix(choice, "\t"), "\t")
	label := strings.TrimSpace(parts[0])
	if len(parts) > 1 {
		if sub := strings.TrimSpace(parts[1]); sub != "" {
			return fmt.Sprintf("%s (%s)", label, sub)
		}
	}
	return label
}

// MenuSelection trims surrounding whitespace while preserving embedded tab subtext.
func MenuSelection(out []byte) string {
	return strings.TrimSpace(string(out))
}

// AutoApprover selects the first choice without prompting.
type AutoApprover struct{}

func (AutoApprover) Confirm(title string, choices []string) (string, error) {
	if len(choices) == 0 {
		return "", nil
	}
	return choices[0], nil
}

func (a AutoApprover) ConfirmContext(ctx context.Context, title string, choices []string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	return a.Confirm(title, choices)
}

// HeadlessApprover refuses interactive prompts when running without a desktop session.
type HeadlessApprover struct{}

func (HeadlessApprover) Confirm(title string, choices []string) (string, error) {
	return "", errors.New("no interactive desktop notification server available in headless mode")
}

func (h HeadlessApprover) ConfirmContext(ctx context.Context, title string, choices []string) (string, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return "", err
		}
	}
	return h.Confirm(title, choices)
}

// SanitizeTerminalText escapes control and bidi formatting runes for terminal output.
func SanitizeTerminalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case r < 0x20 || r == 0x7f:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Truncate shortens s to at most n runes, appending an ellipsis when truncated.
func Truncate(s string, n int) string {
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	if n == 1 {
		return string(r[:1])
	}
	return string(r[:n-1]) + "\u2026"
}
