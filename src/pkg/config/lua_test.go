package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadLuaPolicyConfigAndHooks(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "init.lua")
	marker := filepath.Join(dir, "hook.txt")

	src := `
local besa = require("besa")
besa.vault.dir = "` + dir + `/vault"
besa.sync.timeout = 45
besa.sync.trusted = { "100.64.0.0/10", "fd00::/8" }
besa.sync.only = { "passwords" }
besa.sync.auto_trust = true

besa.on.sync(function(ev)
  local f = io.open("` + marker + `", "w")
  f:write(ev.peer .. ":" .. ev.ok)
  f:close()
end)
`
	if err := os.WriteFile(cfgPath, []byte(src), 0o600); err != nil {
		t.Fatalf("write init.lua: %v", err)
	}

	cfg, err := LoadFile(cfgPath)
	if err != nil {
		t.Fatalf("LoadFile: %v", err)
	}
	defer cfg.Close()

	if cfg.Sync.TimeoutSec != 45 || cfg.Sync.TimeoutMs() != 45000 {
		t.Fatalf("timeout = %d, want 45", cfg.Sync.TimeoutSec)
	}
	if len(cfg.Sync.Trusted) != 2 || cfg.Sync.Trusted[0] != "100.64.0.0/10" {
		t.Fatalf("trusted = %v", cfg.Sync.Trusted)
	}
	if len(cfg.Sync.Only) != 1 || cfg.Sync.Only[0] != "passwords" {
		t.Fatalf("only = %v", cfg.Sync.Only)
	}
	if !cfg.Sync.AutoTrust {
		t.Fatal("expected auto_trust = true")
	}

	cfg.FireOnSync(map[string]string{"peer": "hive", "ok": "true"})
	got, err := os.ReadFile(marker)
	if err != nil || string(got) != "hive:true" {
		t.Fatalf("hook marker = %q (%v), want hive:true", string(got), err)
	}
}
