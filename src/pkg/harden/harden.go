package harden

import (
	"fmt"
	"strings"

	"golang.org/x/sys/unix"
)

// Process disables core dumps and ptrace attachment, and optionally locks memory.
func Process(lockMemory bool, logf func(string, ...any)) {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	applied := noCoreDumps(logf)
	if lockMemory {
		if s := lockAllMemory(logf); s != "" {
			applied = append(applied, s)
		}
	}
	if len(applied) > 0 {
		logf("hardening: %s", strings.Join(applied, ", "))
	}
}

// Zero overwrites every byte in b with zero.
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

func noCoreDumps(logf func(string, ...any)) []string {
	var applied []string

	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		logf("WARNING: could not disable core dumps (%v); a crash may write every private key to disk", err)
	} else {
		applied = append(applied, "core dumps off")
	}

	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		logf("WARNING: could not clear the dumpable flag (%v); other processes running as you may be able to read this one's memory", err)
	} else if dumpable() != 0 {
		logf("WARNING: the dumpable flag did not stick; other processes running as you may be able to read this one's memory")
	} else {
		applied = append(applied, "not dumpable, no same-user ptrace")
	}

	return applied
}

func lockAllMemory(logf func(string, ...any)) string {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err == nil && lim.Cur < lim.Max {
		raised := unix.Rlimit{Cur: lim.Max, Max: lim.Max}
		if unix.Setrlimit(unix.RLIMIT_MEMLOCK, &raised) == nil {
			lim = raised
		}
	}

	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		logf("WARNING: could not lock memory (%v)", err)
		logf("         keys may be written to swap. RLIMIT_MEMLOCK is %s;", describeLimit(lim.Cur))
		logf("         raise it with LimitMEMLOCK=64M in the systemd unit, or")
		logf("         pass -mlock=false to stop trying and silence this")
		logf("         (harmless if your swap is on an encrypted volume)")
		return ""
	}
	return fmt.Sprintf("memory locked (limit %s)", describeLimit(lim.Cur))
}

func dumpable() int {
	v, _, errno := unix.Syscall(unix.SYS_PRCTL, unix.PR_GET_DUMPABLE, 0, 0)
	if errno != 0 {
		return -1
	}
	return int(v)
}

func describeLimit(v uint64) string {
	if v == ^uint64(0) {
		return "unlimited"
	}
	return fmt.Sprintf("%d MiB", v/(1024*1024))
}
