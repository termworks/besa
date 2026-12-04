package ui

import (
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	notifyService = "org.freedesktop.Notifications"
	notifyPath    = "/org/freedesktop/Notifications"
	notifyIface   = "org.freedesktop.Notifications"

	urgencyNormal   = byte(1)
	urgencyCritical = byte(2)

	expireDefault = int32(5000)
	expireNever   = int32(0)
)

var (
	notifyMu sync.Mutex
	promptID uint32
)

func post(summary, body string, urgency byte, expire int32, replaces uint32) uint32 {
	conn, err := dbus.SessionBus()
	if err != nil {
		return 0
	}
	hints := map[string]dbus.Variant{
		"urgency":           dbus.MakeVariant(urgency),
		"x-dunst-stack-tag": dbus.MakeVariant("secy"),
	}
	var id uint32
	call := conn.Object(notifyService, notifyPath).Call(
		notifyIface+".Notify", 0,
		"Secy", replaces, "", summary, body, []string{}, hints, expire,
	)
	if call.Err != nil {
		return 0
	}
	if err := call.Store(&id); err != nil {
		return 0
	}
	return id
}

// Notify posts a transient desktop notification.
func Notify(summary, body string) {
	post(summary, body, urgencyNormal, expireDefault, 0)
}

// NotifyPrompt posts or replaces a sticky verification prompt notification.
func NotifyPrompt(summary, body string) {
	notifyMu.Lock()
	defer notifyMu.Unlock()
	promptID = post(summary, body, urgencyCritical, expireNever, promptID)
}

// DismissPrompt closes the active verification prompt notification.
func DismissPrompt() {
	notifyMu.Lock()
	id := promptID
	promptID = 0
	notifyMu.Unlock()
	if id == 0 {
		return
	}
	conn, err := dbus.SessionBus()
	if err != nil {
		return
	}
	conn.Object(notifyService, notifyPath).Call(notifyIface+".CloseNotification", 0, id)
}
