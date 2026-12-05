package auth

import (
	"context"
	"errors"
)

const (
	dbusService = "org.freedesktop.DBus"
	dbusPath    = "/org/freedesktop/DBus"
	dbusIface   = "org.freedesktop.DBus"

	PolkitActionID = "com.termworks.besa.authenticate"
)

var (
	ErrPolkitUnavailable     = errors.New("polkit authentication unavailable")
	ErrNoFingerprintHardware = errors.New("fingerprint sensor unavailable")
)

// Verifier performs an interactive user verification check.
type Verifier interface {
	Verify(reason string) (bool, error)
}

// ContextVerifier supports cancelling an in-flight verification via ctx.
type ContextVerifier interface {
	Verifier
	VerifyContext(ctx context.Context, reason string) (bool, error)
}

// VerifyWithContext runs VerifyContext when supported and honors ctx cancellation.
func VerifyWithContext(ctx context.Context, v Verifier, reason string) (bool, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if v == nil {
		return true, nil
	}
	if cv, ok := v.(ContextVerifier); ok {
		return cv.VerifyContext(ctx, reason)
	}
	type result struct {
		ok  bool
		err error
	}
	ch := make(chan result, 1)
	go func() {
		ok, err := v.Verify(reason)
		ch <- result{ok: ok, err: err}
	}()
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case r := <-ch:
		if err := ctx.Err(); err != nil {
			return false, err
		}
		return r.ok, r.err
	}
}
