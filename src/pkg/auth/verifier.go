package auth

import "errors"

const (
	dbusService = "org.freedesktop.DBus"
	dbusPath    = "/org/freedesktop/DBus"
	dbusIface   = "org.freedesktop.DBus"

	PolkitActionID = "com.termworks.secy.authenticate"
)

var (
	ErrPolkitUnavailable     = errors.New("polkit authentication unavailable")
	ErrNoFingerprintHardware = errors.New("fingerprint sensor unavailable")
)

// Verifier performs an interactive user verification check.
type Verifier interface {
	Verify(reason string) (bool, error)
}
