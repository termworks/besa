package ui

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
	"unicode"
)

const approvalTimeout = 45 * time.Second

// Approver presents an interactive confirmation or selection prompt.
type Approver interface {
	Confirm(title string, choices []string) (string, error)
}

// MenuApprover invokes omarchy-menu-select on the active graphical session.
type MenuApprover struct {
	binary string
}

// NewMenuApprover locates omarchy-menu-select and verifies a graphical display is present.
func NewMenuApprover() (*MenuApprover, error) {
	path, err := exec.LookPath("omarchy-menu-select")
	if err != nil {
		return nil, errors.New("omarchy-menu-select not found on PATH")
	}
	if os.Getenv("WAYLAND_DISPLAY") == "" && os.Getenv("DISPLAY") == "" {
		return nil, errors.New("no WAYLAND_DISPLAY or DISPLAY in the environment, so no prompt could be shown")
	}
	return &MenuApprover{binary: path}, nil
}

// Confirm displays title and choices and returns the selected row.
func (m *MenuApprover) Confirm(title string, choices []string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), approvalTimeout)
	defer cancel()

	args := append([]string{title}, choices...)
	cmd := exec.CommandContext(ctx, m.binary, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return "", errors.New("timed out waiting for approval")
	}
	if err != nil {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			if msg := strings.TrimSpace(stderr.String()); msg != "" {
				return "", fmt.Errorf("approval prompt failed to run: %s", msg)
			}
			return "", nil
		}
		return "", err
	}
	return MenuSelection(out), nil
}

// MenuSelection trims surrounding whitespace while preserving embedded tab subtext.
func MenuSelection(out []byte) string {
	return strings.TrimSpace(string(out))
}

// AutoApprover selects the first choice without prompting.
type AutoApprover struct{}

func (AutoApprover) Confirm(title string, choices []string) (string, error) {
	return choices[0], nil
}

// HeadlessApprover refuses menu-only prompts when running as a headless service.
type HeadlessApprover struct{}

func (HeadlessApprover) Confirm(title string, choices []string) (string, error) {
	return "", errors.New("no interactive desktop menu in headless service mode")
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
