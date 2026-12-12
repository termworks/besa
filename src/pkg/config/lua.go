package config

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/arnodel/golua/lib"
	rt "github.com/arnodel/golua/runtime"
)

const besaPrelude = `
local besa = {}
besa.vault = {}
besa.sync = {
  timeout = 30,
  trusted = {},
  only = {},
  auto_trust = false,
}

besa.on = {
  _sync = {},
}

function besa.on.sync(fn)
  if type(fn) ~= "function" then
    error("besa.on.sync requires a function", 2)
  end
  besa.on._sync[#besa.on._sync + 1] = fn
end

_G.besa = besa
package.loaded["besa"] = besa
return besa
`

// SyncPolicy holds universal mesh sync policy from shared dotfiles `~/.config/besa/init.lua`.
type SyncPolicy struct {
	TimeoutSec int
	Trusted    []string
	Only       []string
	AutoTrust  bool
}

func (p SyncPolicy) TimeoutMs() int {
	if p.TimeoutSec <= 0 {
		return 30000
	}
	return p.TimeoutSec * 1000
}

// AppConfig holds the parsed configuration and live Lua runtime (for hooks).
type AppConfig struct {
	ConfigPath   string
	VaultDir     string
	IdentityFile string
	Sync         SyncPolicy

	luaRT   *rt.Runtime
	cleanup func()
}

func DefaultConfigPath() string {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "besa", "init.lua")
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".config", "besa", "init.lua")
}

func DefaultSyncPolicy() SyncPolicy {
	return SyncPolicy{
		TimeoutSec: 30,
	}
}

func (c *AppConfig) Close() {
	if c == nil {
		return
	}
	if c.cleanup != nil {
		c.cleanup()
		c.cleanup = nil
	}
	c.luaRT = nil
}

// Load evaluates ~/.config/besa/init.lua (if present) using pure-Go Lua 5.4.
func Load() (*AppConfig, error) {
	return LoadFile(DefaultConfigPath())
}

// LoadFile evaluates a specific Lua config path (missing file returns defaults with nil error).
func LoadFile(path string) (*AppConfig, error) {
	cfg := &AppConfig{
		ConfigPath: path,
		Sync:       DefaultSyncPolicy(),
	}
	if strings.TrimSpace(os.Getenv("BESA_NO_CONFIG")) != "" {
		return cfg, nil
	}
	src, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return cfg, nil
	}
	if err != nil {
		return cfg, fmt.Errorf("reading %s: %w", path, err)
	}

	r := rt.New(io.Discard)
	cleanup := lib.LoadAll(r)
	cfg.luaRT = r
	cfg.cleanup = cleanup

	if err := runLuaChunk(r, "=[besa prelude]", []byte(besaPrelude)); err != nil {
		cfg.Close()
		return nil, fmt.Errorf("besa lua prelude failed: %w", err)
	}
	if err := runLuaChunk(r, "@"+path, src); err != nil {
		cfg.Close()
		return nil, fmt.Errorf("evaluating %s: %w", path, err)
	}

	extractConfig(r, cfg)
	return cfg, nil
}

// FireOnSync invokes every handler registered via besa.on.sync(fn).
func (c *AppConfig) FireOnSync(fields map[string]string) {
	if c == nil || c.luaRT == nil {
		return
	}
	besaTbl, ok := c.luaRT.GlobalEnv().Get(rt.StringValue("besa")).TryTable()
	if !ok {
		return
	}
	onTbl, ok := besaTbl.Get(rt.StringValue("on")).TryTable()
	if !ok {
		return
	}
	listTbl, ok := onTbl.Get(rt.StringValue("_sync")).TryTable()
	if !ok {
		return
	}
	ev := c.luaRT.NewTable()
	for k, v := range fields {
		ev.Set(rt.StringValue(k), rt.StringValue(v))
	}
	n := listTbl.Len()
	for i := int64(1); i <= n; i++ {
		fn := listTbl.Get(rt.IntValue(i))
		if fn.IsNil() {
			continue
		}
		_, _ = rt.Call1(c.luaRT.MainThread(), fn, rt.TableValue(ev))
	}
}

func runLuaChunk(r *rt.Runtime, name string, src []byte) error {
	closure, err := r.CompileAndLoadLuaChunk(name, src, rt.TableValue(r.GlobalEnv()))
	if err != nil {
		return err
	}
	_, err = rt.Call1(r.MainThread(), rt.FunctionValue(closure))
	return err
}

func tableStr(t *rt.Table, key string) string {
	s, ok := t.Get(rt.StringValue(key)).TryString()
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

func tableInt(t *rt.Table, key string) int {
	v := t.Get(rt.StringValue(key))
	if i, ok := v.TryInt(); ok {
		return int(i)
	}
	if f, ok := v.TryFloat(); ok {
		return int(f)
	}
	return 0
}

func tableBool(t *rt.Table, key string) (bool, bool) {
	v := t.Get(rt.StringValue(key))
	if b, ok := v.TryBool(); ok {
		return b, true
	}
	return false, false
}

func tableStringSeq(t *rt.Table, key string) []string {
	arr, ok := t.Get(rt.StringValue(key)).TryTable()
	if !ok {
		return nil
	}
	var out []string
	k := rt.NilValue
	for {
		nk, nv, ok := arr.Next(k)
		if !ok || nk.IsNil() {
			break
		}
		k = nk
		if s, ok := nv.TryString(); ok && strings.TrimSpace(s) != "" {
			out = append(out, strings.TrimSpace(s))
		}
	}
	return out
}

func expandTilde(p string) string {
	if strings.HasPrefix(p, "~/") {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

func extractConfig(r *rt.Runtime, cfg *AppConfig) {
	besaTbl, ok := r.GlobalEnv().Get(rt.StringValue("besa")).TryTable()
	if !ok {
		return
	}
	if vaultTbl, ok := besaTbl.Get(rt.StringValue("vault")).TryTable(); ok {
		if dir := tableStr(vaultTbl, "dir"); dir != "" {
			cfg.VaultDir = expandTilde(dir)
		}
		if id := tableStr(vaultTbl, "identity"); id != "" {
			cfg.IdentityFile = expandTilde(id)
		}
	}
	syncTbl, ok := besaTbl.Get(rt.StringValue("sync")).TryTable()
	if !ok {
		return
	}
	if tmo := tableInt(syncTbl, "timeout"); tmo > 0 {
		cfg.Sync.TimeoutSec = tmo
	}
	cfg.Sync.Trusted = tableStringSeq(syncTbl, "trusted")
	cfg.Sync.Only = tableStringSeq(syncTbl, "only")
	if at, ok := tableBool(syncTbl, "auto_trust"); ok {
		cfg.Sync.AutoTrust = at
	}
}
