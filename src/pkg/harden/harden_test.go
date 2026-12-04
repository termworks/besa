package harden

import (
	"testing"

	"golang.org/x/sys/unix"
)

func TestHardeningDisablesCoreDumps(t *testing.T) {
	var before unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &before); err != nil {
		t.Fatalf("reading RLIMIT_CORE: %v", err)
	}
	t.Logf("RLIMIT_CORE before: cur=%d max=%d", before.Cur, before.Max)

	Process(false, func(format string, args ...any) { t.Logf(format, args...) })

	var after unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &after); err != nil {
		t.Fatalf("reading RLIMIT_CORE: %v", err)
	}
	if after.Cur != 0 || after.Max != 0 {
		t.Errorf("RLIMIT_CORE is cur=%d max=%d, want 0/0", after.Cur, after.Max)
	}

	raise := unix.Rlimit{Cur: 1024, Max: 1024}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &raise); err == nil {
		t.Error("RLIMIT_CORE was raised again after hardening")
	}

	if d := dumpable(); d != 0 {
		t.Errorf("PR_GET_DUMPABLE is %d, want 0", d)
	}
}

func TestDumpableReadbackWorks(t *testing.T) {
	if d := dumpable(); d < 0 {
		t.Skip("PR_GET_DUMPABLE unavailable on this kernel")
	} else if d != 0 && d != 1 && d != 2 {
		t.Errorf("PR_GET_DUMPABLE returned %d", d)
	}
}
