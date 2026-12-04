package main

// Vault path canonicalization, in-process + advisory OS locking, and durable file I/O.

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

var (
	vaultMutexesMu sync.Mutex
	vaultMutexes   = map[string]*sync.Mutex{}
)

func vaultMutexFor(canonicalPath string) *sync.Mutex {
	vaultMutexesMu.Lock()
	defer vaultMutexesMu.Unlock()
	m, ok := vaultMutexes[canonicalPath]
	if !ok {
		m = &sync.Mutex{}
		vaultMutexes[canonicalPath] = m
	}
	return m
}

// canonicalVaultPath resolves parent directory symlinks and rejects symlinks at the final component.
func canonicalVaultPath(path string) (string, error) {
	if strings.TrimSpace(path) == "" {
		return "", errors.New("vault path must not be empty")
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return "", fmt.Errorf("resolving vault path: %w", err)
	}
	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing symlink vault path %q", path)
		}
		if fi.IsDir() {
			return "", fmt.Errorf("vault path %q is a directory", path)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat vault path: %w", err)
	}

	dir, base := filepath.Dir(abs), filepath.Base(abs)
	resolvedDir, err := resolveExistingAncestors(dir)
	if err != nil {
		return "", err
	}
	return filepath.Join(resolvedDir, base), nil
}

// resolveExistingAncestors resolves symlinks along the deepest existing prefix of dir.
func resolveExistingAncestors(dir string) (string, error) {
	dir = filepath.Clean(dir)
	var tail []string
	cur := dir
	for {
		if resolved, err := filepath.EvalSymlinks(cur); err == nil {
			for i := len(tail) - 1; i >= 0; i-- {
				resolved = filepath.Join(resolved, tail[i])
			}
			return resolved, nil
		} else if !errors.Is(err, os.ErrNotExist) {
			return "", fmt.Errorf("resolving directory %q: %w", cur, err)
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return dir, nil
		}
		tail = append(tail, filepath.Base(cur))
		cur = parent
	}
}

func vaultLockPath(canonicalVault string) string  { return canonicalVault + ".lock" }
func vaultTxPath(canonicalVault string) string    { return canonicalVault + ".tx" }
func vaultStagePath(canonicalVault string) string { return canonicalVault + ".stage" }
func vaultPrevPath(canonicalVault string) string  { return canonicalVault + ".prev" }
func tpmStagePath(canonicalVault string) string   { return tpmBlobPath(canonicalVault) + ".stage" }
func tpmPrevPath(canonicalVault string) string    { return tpmBlobPath(canonicalVault) + ".prev" }

func protectedVaultPaths(canonicalVault string) []string {
	return []string{
		canonicalVault,
		tpmBlobPath(canonicalVault),
		vaultLockPath(canonicalVault),
		vaultTxPath(canonicalVault),
		vaultStagePath(canonicalVault),
		vaultPrevPath(canonicalVault),
		tpmStagePath(canonicalVault),
		tpmPrevPath(canonicalVault),
	}
}

// validateOutputPath rejects symlinks, directories, existing files (unless overwrite), and protected vault files.
func validateOutputPath(outPath string, protectedVaults ...string) (string, error) {
	if strings.TrimSpace(outPath) == "" {
		return "", errors.New("output path must not be empty")
	}
	abs, err := filepath.Abs(outPath)
	if err != nil {
		return "", fmt.Errorf("resolving output path: %w", err)
	}
	if fi, err := os.Lstat(abs); err == nil {
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to write through symlink %q", outPath)
		}
		if fi.IsDir() {
			return "", fmt.Errorf("output path %q is a directory", outPath)
		}
		return "", fmt.Errorf("output file %q already exists (refusing to overwrite)", outPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("checking output path: %w", err)
	}

	resolvedDir, err := resolveExistingAncestors(filepath.Dir(abs))
	if err != nil {
		return "", err
	}
	canonicalOut := filepath.Join(resolvedDir, filepath.Base(abs))
	for _, vp := range protectedVaults {
		if vp == "" {
			continue
		}
		cv, err := canonicalVaultPath(vp)
		if err != nil {
			continue
		}
		for _, p := range protectedVaultPaths(cv) {
			if canonicalOut == p {
				return "", fmt.Errorf("refusing to write to protected vault component %q", outPath)
			}
		}
	}
	return canonicalOut, nil
}

type vaultLock struct {
	mu *sync.Mutex
	f  *os.File
}

// acquireVaultLock serializes both goroutines and OS processes targeting the same vault.
func acquireVaultLock(canonicalVault string) (*vaultLock, error) {
	dir := filepath.Dir(canonicalVault)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("creating vault directory: %w", err)
	}

	mu := vaultMutexFor(canonicalVault)
	mu.Lock()

	lockPath := vaultLockPath(canonicalVault)
	fd, err := unix.Open(lockPath, unix.O_CREAT|unix.O_RDWR|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		mu.Unlock()
		return nil, fmt.Errorf("opening vault lock %q: %w", lockPath, err)
	}
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		_ = unix.Close(fd)
		mu.Unlock()
		return nil, fmt.Errorf("acquiring vault lock %q: %w", lockPath, err)
	}
	return &vaultLock{mu: mu, f: os.NewFile(uintptr(fd), lockPath)}, nil
}

func (l *vaultLock) release() {
	if l == nil {
		return
	}
	if l.f != nil {
		_ = unix.Flock(int(l.f.Fd()), unix.LOCK_UN)
		_ = l.f.Close()
		l.f = nil
	}
	if l.mu != nil {
		l.mu.Unlock()
		l.mu = nil
	}
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// writeFileAtomic replaces path with data using temp-file write, fsync, rename, and dir fsync.
func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing atomic write over symlink %q", path)
	}
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	cleanup = false
	return syncDir(dir)
}

// writePrivateNewFile creates a new mode-0600 file exclusively without following symlinks.
func writePrivateNewFile(path string, data []byte, protectedVaults ...string) error {
	canonicalOut, err := validateOutputPath(path, protectedVaults...)
	if err != nil {
		return err
	}
	dir := filepath.Dir(canonicalOut)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	fd, err := unix.Open(canonicalOut, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if err != nil {
		return fmt.Errorf("creating output file %q: %w", path, err)
	}
	f := os.NewFile(uintptr(fd), canonicalOut)
	removeOnErr := true
	defer func() {
		if removeOnErr {
			_ = os.Remove(canonicalOut)
		}
	}()
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	removeOnErr = false
	return syncDir(dir)
}

// readRegularFileLimited reads a non-directory file with a strict byte cap and rejects symlinks if requested.
func readRegularFileLimited(path string, maxBytes int64, rejectSymlink bool) ([]byte, error) {
	if rejectSymlink {
		if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("refusing symlink file %q", path)
		}
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.IsDir() {
		return nil, fmt.Errorf("%q is a directory", path)
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", path, maxBytes)
	}
	buf := make([]byte, maxBytes+1)
	n, err := readFullUpTo(f, buf)
	if err != nil {
		return nil, err
	}
	if int64(n) > maxBytes {
		return nil, fmt.Errorf("file %q exceeds maximum size of %d bytes", path, maxBytes)
	}
	return buf[:n], nil
}

func readFullUpTo(f *os.File, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := f.Read(buf[total:])
		total += n
		if err != nil {
			if errors.Is(err, os.ErrClosed) {
				return total, err
			}
			if err.Error() == "EOF" {
				return total, nil
			}
			return total, err
		}
		if n == 0 {
			return total, nil
		}
	}
	return total, nil
}
