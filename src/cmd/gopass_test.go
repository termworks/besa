package cmd

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/termworks/besa/src/pkg/vault"
)

func TestGopassPasswordWorkflow(t *testing.T) {
	dir := t.TempDir()
	pwVault := filepath.Join(dir, "vault.pkv.password")

	h := newTestHarness(true)
	var clipped []byte
	h.svc.clipboardFn = func(b []byte) error {
		clipped = append([]byte(nil), b...)
		return nil
	}

	h.fds[3] = "master-pass-123\n"
	if code, _, stderr := h.run("pw", "init", "--vault", pwVault, "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("pw init: %s", stderr)
	}

	// Insert multi-line gopass document with leading slash path
	doc := "s3cr3t-aws-pw\nusername: ops-admin\nurl: https://aws.example.com\nnotes: prod account\n"
	h.svc.stdin = bytes.NewBufferString(doc)
	if code, _, stderr := h.run("pw", "insert", "--vault", pwVault, "--passphrase-fd", "3", "-m", "/work/aws/prod"); code != 0 {
		t.Fatalf("pw insert -m: %s", stderr)
	}

	// Insert another entry under work/ and one under api/
	h.fds[4] = "gh-token-999\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--passphrase-fd", "3", "--password-fd", "4", "--level", "1", "work/github"); code != 0 {
		t.Fatalf("pw add work/github: %s", stderr)
	}
	h.fds[4] = "sk-openai-123\n"
	if code, _, stderr := h.run("pw", "add", "--vault", pwVault, "--passphrase-fd", "3", "--password-fd", "4", "api/openai"); code != 0 {
		t.Fatalf("pw add api/openai: %s", stderr)
	}

	// Tree listing (default)
	code, treeOut, stderr := h.run("pw", "ls", "--vault", pwVault, "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("pw ls: %s", stderr)
	}
	for _, want := range []string{"api/", "openai", "work/", "aws/", "prod", "github [L1]"} {
		if !strings.Contains(treeOut, want) {
			t.Fatalf("tree output missing %q:\n%s", want, treeOut)
		}
	}

	// Prefix-filtered tree
	code, subTree, stderr := h.run("pw", "ls", "--vault", pwVault, "--passphrase-fd", "3", "/work/")
	if code != 0 {
		t.Fatalf("pw ls /work/: %s", stderr)
	}
	if strings.Contains(subTree, "openai") || !strings.Contains(subTree, "prod") {
		t.Fatalf("unexpected prefix-filtered tree:\n%s", subTree)
	}

	// Table listing
	code, tableOut, stderr := h.run("pw", "list", "--vault", pwVault, "--passphrase-fd", "3", "--table")
	if code != 0 || !strings.Contains(tableOut, "NAME") || !strings.Contains(tableOut, "ops-admin") {
		t.Fatalf("pw list --table: code=%d out=%q err=%q", code, tableOut, stderr)
	}

	// get returns line 1 only (exact bytes, no newline)
	code, pwLine, stderr := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "/work/aws/prod")
	if code != 0 || pwLine != "s3cr3t-aws-pw" {
		t.Fatalf("pw get: code=%d out=%q err=%q", code, pwLine, stderr)
	}

	// get --field extracts lines 2+ metadata
	code, userField, stderr := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "-f", "username", "work/aws/prod")
	if code != 0 || userField != "ops-admin" {
		t.Fatalf("pw get -f username: code=%d out=%q err=%q", code, userField, stderr)
	}

	// get --full prints complete document
	code, fullOut, stderr := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "--full", "work/aws/prod")
	if code != 0 || !strings.Contains(fullOut, "notes: prod account") {
		t.Fatalf("pw get --full: code=%d out=%q err=%q", code, fullOut, stderr)
	}

	// show prints full document, show -o prints line 1, show -c copies line 1
	code, showOut, stderr := h.run("pw", "show", "--vault", pwVault, "--passphrase-fd", "3", "work/aws/prod")
	if code != 0 || !strings.Contains(showOut, "s3cr3t-aws-pw\nusername: ops-admin") {
		t.Fatalf("pw show: code=%d out=%q err=%q", code, showOut, stderr)
	}
	code, onlyOut, stderr := h.run("pw", "show", "--vault", pwVault, "--passphrase-fd", "3", "-o", "work/aws/prod")
	if code != 0 || onlyOut != "s3cr3t-aws-pw" {
		t.Fatalf("pw show -o: code=%d out=%q err=%q", code, onlyOut, stderr)
	}
	code, clipStdout, stderr := h.run("pw", "show", "--vault", pwVault, "--passphrase-fd", "3", "-c", "work/aws/prod")
	if code != 0 || clipStdout != "" || string(clipped) != "s3cr3t-aws-pw" {
		t.Fatalf("pw show -c: code=%d stdout=%q clipped=%q err=%q", code, clipStdout, string(clipped), stderr)
	}

	// edit updates content and syncs username/url
	h.svc.editorFn = func(initial []byte) ([]byte, bool, error) {
		if !strings.Contains(string(initial), "s3cr3t-aws-pw") {
			t.Errorf("editor did not receive existing secret: %q", string(initial))
		}
		return []byte("edited-pw-456\nusername: new-ops\nurl: https://new.aws.example.com\n"), true, nil
	}
	if code, _, stderr := h.run("pw", "edit", "--vault", pwVault, "--passphrase-fd", "3", "work/aws/prod"); code != 0 {
		t.Fatalf("pw edit: %s", stderr)
	}
	code, editedLine, _ := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "work/aws/prod")
	if code != 0 || editedLine != "edited-pw-456" {
		t.Fatalf("after edit get = %q", editedLine)
	}
	code, editedUser, _ := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "--field", "username", "work/aws/prod")
	if code != 0 || editedUser != "new-ops" {
		t.Fatalf("after edit username = %q", editedUser)
	}

	// generate new + replace preserving lines 2+
	code, genOut, stderr := h.run("pw", "gen", "--vault", pwVault, "--passphrase-fd", "3", "--no-symbols", "api/token", "20")
	if code != 0 || len(genOut) != 20 {
		t.Fatalf("pw gen: code=%d len=%d err=%q", code, len(genOut), stderr)
	}
	code, genRepl, stderr := h.run("pw", "generate", "--vault", pwVault, "--passphrase-fd", "3", "--replace", "work/aws/prod", "28")
	if code != 0 || len(genRepl) != 28 {
		t.Fatalf("pw generate --replace: code=%d len=%d err=%q", code, len(genRepl), stderr)
	}
	code, preservedUser, _ := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "--field", "username", "work/aws/prod")
	if code != 0 || preservedUser != "new-ops" {
		t.Fatalf("generate --replace did not preserve lines 2+: username=%q", preservedUser)
	}

	// find
	code, found, stderr := h.run("pw", "find", "--vault", pwVault, "--passphrase-fd", "3", "new-ops")
	if code != 0 || strings.TrimSpace(found) != "work/aws/prod" {
		t.Fatalf("pw find: code=%d out=%q err=%q", code, found, stderr)
	}

	// level transitions: 0 -> 2 -> 0 and level-2 mv/cp AAD rebinding
	h.fds[5] = "entry-secret-pass\n"
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "api/openai", "2"); code != 0 {
		t.Fatalf("pw level 0->2: %s", stderr)
	}
	if code, _, stderr := h.run("pw", "cp", "--vault", pwVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "api/openai", "backup/"); code != 0 {
		t.Fatalf("pw cp level-2: %s", stderr)
	}
	code, cpVal, stderr := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "backup/openai")
	if code != 0 || cpVal != "sk-openai-123" {
		t.Fatalf("get copied level-2 entry: code=%d val=%q err=%q", code, cpVal, stderr)
	}
	if code, _, stderr := h.run("pw", "mv", "--vault", pwVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "backup/openai", "archive/openai"); code != 0 {
		t.Fatalf("pw mv level-2: %s", stderr)
	}
	code, mvVal, stderr := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "archive/openai")
	if code != 0 || mvVal != "sk-openai-123" {
		t.Fatalf("get moved level-2 entry: code=%d val=%q err=%q", code, mvVal, stderr)
	}
	if code, _, stderr := h.run("pw", "level", "--vault", pwVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "archive/openai", "0"); code != 0 {
		t.Fatalf("pw level 2->0: %s", stderr)
	}
	code, downgraded, stderr := h.run("pw", "get", "--vault", pwVault, "--passphrase-fd", "3", "archive/openai")
	if code != 0 || downgraded != "sk-openai-123" {
		t.Fatalf("get downgraded level-0 entry: code=%d val=%q err=%q", code, downgraded, stderr)
	}

	// Folder move and folder delete
	if code, _, stderr := h.run("pw", "mv", "--vault", pwVault, "--passphrase-fd", "3", "work", "corp/work"); code != 0 {
		t.Fatalf("pw mv folder: %s", stderr)
	}
	if code, _, _ := h.run("pw", "rm", "--vault", pwVault, "--passphrase-fd", "3", "--yes", "corp/work"); code == 0 {
		t.Fatal("expected folder delete without --all to fail")
	}
	if code, _, stderr := h.run("pw", "rm", "--vault", pwVault, "--passphrase-fd", "3", "--all", "--yes", "corp/work"); code != 0 {
		t.Fatalf("pw rm folder --all: %s", stderr)
	}
}

func TestPasskeyHierarchyAndLevelOps(t *testing.T) {
	dir := t.TempDir()
	pkVault := filepath.Join(dir, "vault.pkv.passkey")
	v, err := vault.CreateTyped(pkVault, vault.KindPasskey, vault.ModePassphrase, []byte("pk-pass-123"))
	if err != nil {
		t.Fatal(err)
	}
	c1 := testCred(t, "cred-alpha-001", "github.com", "alice", time.Now().UTC())
	c2 := testCred(t, "cred-beta-002", "webauthn.io", "bob", time.Now().UTC())
	if err := v.SetCredentials([]vault.StoredCredential{c1, c2}); err != nil {
		t.Fatal(err)
	}
	v.Close()

	h := newTestHarness(true)
	h.fds[3] = "pk-pass-123\n"

	// Move c1 into group work/eng
	if code, _, stderr := h.run("pk", "mv", "--vault", pkVault, "--passphrase-fd", "3", "github.com/alice", "/work/eng/"); code != 0 {
		t.Fatalf("pk mv: %s", stderr)
	}

	// Tree listing shows grouped passkey
	code, tree, stderr := h.run("pk", "ls", "--vault", pkVault, "--passphrase-fd", "3")
	if code != 0 {
		t.Fatalf("pk ls: %s", stderr)
	}
	for _, want := range []string{"work/", "eng/", "github.com/", "alice", "webauthn.io/", "bob"} {
		if !strings.Contains(tree, want) {
			t.Fatalf("pk tree missing %q:\n%s", want, tree)
		}
	}

	// Prefix filter by group
	code, filtered, stderr := h.run("pk", "ls", "--vault", pkVault, "--passphrase-fd", "3", "work")
	if code != 0 || strings.Contains(filtered, "webauthn.io") || !strings.Contains(filtered, "alice") {
		t.Fatalf("pk ls work: code=%d out=%q err=%q", code, filtered, stderr)
	}

	// find
	code, found, stderr := h.run("pk", "find", "--vault", pkVault, "--passphrase-fd", "3", "eng")
	if code != 0 || strings.TrimSpace(found) != "work/eng/github.com/alice" {
		t.Fatalf("pk find: code=%d out=%q err=%q", code, found, stderr)
	}

	// Change level 0 -> 2 -> 1
	h.fds[5] = "pk-entry-secret\n"
	if code, _, stderr := h.run("pk", "level", "--vault", pkVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "work/eng/github.com/alice", "2"); code != 0 {
		t.Fatalf("pk level 0->2: %s", stderr)
	}
	code, expOut, stderr := h.run("pk", "export", "--vault", pkVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "work/eng/github.com/alice")
	if code != 0 || !strings.Contains(expOut, `"group": "work/eng"`) {
		t.Fatalf("pk export level-2: code=%d out=%q err=%q", code, expOut, stderr)
	}
	if code, _, stderr := h.run("pk", "level", "--vault", pkVault, "--passphrase-fd", "3", "--entry-passphrase-fd", "5", "work/eng/github.com/alice", "1"); code != 0 {
		t.Fatalf("pk level 2->1: %s", stderr)
	}

	// Clear group with "-"
	if code, _, stderr := h.run("pk", "mv", "--vault", pkVault, "--passphrase-fd", "3", "work/eng/github.com/alice", "-"); code != 0 {
		t.Fatalf("pk mv clear group: %s", stderr)
	}
	code, jsonOut, stderr := h.run("pk", "ls", "--vault", pkVault, "--passphrase-fd", "3", "--json")
	if code != 0 {
		t.Fatalf("pk ls --json: %s", stderr)
	}
	var meta []vault.PasskeyMetadata
	if err := json.Unmarshal([]byte(jsonOut), &meta); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	for _, m := range meta {
		if m.RPID == "github.com" && (m.Group != "" || m.Level != 1) {
			t.Fatalf("expected cleared group and level 1, got %+v", m)
		}
	}
}

func TestBrokerGopassActions(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "besa.sock")
	pkVault := filepath.Join(dir, "vault.pkv.passkey")
	pwVault := filepath.Join(dir, "vault.pkv.password")

	authMock := &fakeVerifier{allow: true}
	srv, err := startBrokerServer(brokerServerConfig{
		SocketPath:    sock,
		PasskeyVault:  pkVault,
		PasswordVault: pwVault,
		Verifier:      authMock,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.close()

	h := newTestHarness(true)
	h.svc.defaultSocket = sock
	h.fds[3] = "broker-pass-123\n"
	var clipped []byte
	h.svc.clipboardFn = func(b []byte) error {
		clipped = append([]byte(nil), b...)
		return nil
	}

	if code, _, stderr := h.run("pw", "init", "--unlock", "passphrase", "--passphrase-fd", "3"); code != 0 {
		t.Fatalf("broker pw init: %s", stderr)
	}

	h.svc.editorFn = func(initial []byte) ([]byte, bool, error) {
		return []byte("broker-pw-1\nusername: broker-user\n"), true, nil
	}
	if code, _, stderr := h.run("pw", "edit", "--passphrase-fd", "3", "/team/db/main"); code != 0 {
		t.Fatalf("broker pw edit create: %s", stderr)
	}

	code, fieldOut, stderr := h.run("pw", "get", "--passphrase-fd", "3", "-f", "username", "team/db/main")
	if code != 0 || fieldOut != "broker-user" {
		t.Fatalf("broker pw get -f: code=%d out=%q err=%q", code, fieldOut, stderr)
	}

	if code, _, stderr := h.run("pw", "get", "--passphrase-fd", "3", "-c", "team/db/main"); code != 0 || string(clipped) != "broker-pw-1" {
		t.Fatalf("broker pw get -c: code=%d clipped=%q err=%q", code, string(clipped), stderr)
	}

	if code, _, stderr := h.run("pw", "mv", "--passphrase-fd", "3", "team/db/main", "team/db/primary"); code != 0 {
		t.Fatalf("broker pw mv: %s", stderr)
	}
	code, found, stderr := h.run("pw", "find", "--passphrase-fd", "3", "primary")
	if code != 0 || strings.TrimSpace(found) != "team/db/primary" {
		t.Fatalf("broker pw find: code=%d out=%q err=%q", code, found, stderr)
	}
}
