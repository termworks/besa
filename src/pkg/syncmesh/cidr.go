package syncmesh

import (
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
)

// IsTrustedIP checks whether ip matches any IP or CIDR entry in trusted.
// An empty trusted list allows any IP.
func IsTrustedIP(ip netip.Addr, trusted []string) (bool, error) {
	if len(trusted) == 0 {
		return true, nil
	}
	ip = ip.Unmap()
	for _, raw := range trusted {
		entry := strings.TrimSpace(raw)
		if entry == "" {
			continue
		}
		if strings.Contains(entry, "/") {
			pfx, err := netip.ParsePrefix(entry)
			if err != nil {
				return false, fmt.Errorf("invalid CIDR in besa.sync.trusted %q: %w", entry, err)
			}
			if pfx.Contains(ip) {
				return true, nil
			}
		} else {
			want, err := netip.ParseAddr(entry)
			if err != nil {
				return false, fmt.Errorf("invalid IP in besa.sync.trusted %q: %w", entry, err)
			}
			if want.Unmap() == ip {
				return true, nil
			}
		}
	}
	return false, nil
}

// VerifyHostTrusted resolves host and checks that at least one IP is inside trusted.
func VerifyHostTrusted(host string, trusted []string) error {
	if len(trusted) == 0 {
		return nil
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		ok, err := IsTrustedIP(addr, trusted)
		if err != nil {
			return err
		}
		if !ok {
			return fmt.Errorf("peer %s is not in besa.sync.trusted", host)
		}
		return nil
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("cannot resolve peer %s: %w", host, err)
	}
	var seen []string
	for _, raw := range ips {
		if addr, ok := netip.AddrFromSlice(raw); ok {
			allowed, err := IsTrustedIP(addr, trusted)
			if err != nil {
				return err
			}
			if allowed {
				return nil
			}
			seen = append(seen, addr.Unmap().String())
		}
	}
	return fmt.Errorf("peer %s resolved to [%s] outside besa.sync.trusted", host, strings.Join(seen, ", "))
}

// VerifySSHClientTrusted enforces trusted against $SSH_CONNECTION / $SSH_CLIENT on a --stdio responder.
func VerifySSHClientTrusted(trusted []string) error {
	if len(trusted) == 0 {
		return nil
	}
	raw := strings.TrimSpace(os.Getenv("SSH_CONNECTION"))
	if raw == "" {
		raw = strings.TrimSpace(os.Getenv("SSH_CLIENT"))
	}
	if raw == "" {
		return nil
	}
	fields := strings.Fields(raw)
	if len(fields) == 0 {
		return nil
	}
	addr, err := netip.ParseAddr(fields[0])
	if err != nil {
		return fmt.Errorf("cannot parse SSH client IP %q: %w", fields[0], err)
	}
	ok, err := IsTrustedIP(addr, trusted)
	if err != nil {
		return err
	}
	if !ok {
		return fmt.Errorf("SSH client %s is not in besa.sync.trusted", addr.Unmap())
	}
	return nil
}
