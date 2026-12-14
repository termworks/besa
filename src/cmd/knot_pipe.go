package cmd

import (
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"filippo.io/age"

	"github.com/termworks/besa/src/pkg/config"
	"github.com/termworks/besa/src/pkg/syncmesh"
)

// maybeRunKnotPipe detects invocation inside a `knot` QUIC pipe (`KNOT_PROTO=knot-pipe/1`)
// and runs besa's existing encrypted sync directly over KNOT_PIPE_FD (leaving stdout free).
func (s *credentialService) maybeRunKnotPipe(opts syncOptions, appCfg *config.AppConfig) (bool, error) {
	if os.Getenv("KNOT_PROTO") != "knot-pipe/1" {
		return false, nil
	}
	side := strings.TrimSpace(os.Getenv("KNOT_SIDE"))
	fdStr := strings.TrimSpace(os.Getenv("KNOT_PIPE_FD"))
	scopesEnv := strings.TrimSpace(os.Getenv("KNOT_SCOPES"))
	dirEnv := strings.TrimSpace(os.Getenv("KNOT_DIRECTION"))
	dryRun := opts.dryRun || os.Getenv("KNOT_DRY_RUN") == "1"

	_ = os.Unsetenv("KNOT_PROTO")
	_ = os.Unsetenv("KNOT_PIPE_FD")
	_ = os.Unsetenv("KNOT_SIDE")

	var r io.Reader = os.Stdin
	var w io.Writer = s.stdout
	if fdStr != "" {
		fdNum, err := strconv.Atoi(fdStr)
		if err != nil || fdNum < 3 {
			return true, fmt.Errorf("invalid KNOT_PIPE_FD %q", fdStr)
		}
		pf := os.NewFile(uintptr(fdNum), "knot-pipe")
		defer pf.Close()
		r = pf
		w = pf
	}

	var only []string
	only = append(only, opts.only...)
	if scopesEnv != "" {
		for _, part := range strings.Split(scopesEnv, ",") {
			if t := strings.TrimSpace(part); t != "" {
				only = append(only, t)
			}
		}
	}
	scopes, err := resolveMeshScopes(only, appCfg.Sync.Only)
	if err != nil {
		return true, err
	}
	lk, err := syncmesh.LoadSyncLock("")
	if err != nil {
		return true, err
	}
	if opts.relay || os.Getenv("KNOT_SELF_ROLE") == "relay" {
		lk.Self.Role = syncmesh.RoleRelay
	}
	var extraIDs []age.Identity
	if lk.Self.Role != syncmesh.RoleRelay {
		extraIDs, err = s.loadSyncIdentities(opts, appCfg)
		if err != nil {
			return true, err
		}
	}
	node := &syncmesh.NodeStore{
		Lock:       lk,
		DataDir:    resolveVaultDir(opts, appCfg),
		ExtraIDs:   extraIDs,
		AutoTrust:  true,
		AutoEnroll: opts.enroll || len(extraIDs) > 0,
	}

	if side == "client" {
		dir := syncmesh.DirBoth
		if opts.pullOnly || dirEnv == "pull" {
			dir = syncmesh.DirPull
		} else if opts.pushOnly || dirEnv == "push" {
			dir = syncmesh.DirPush
		}
		outcome, err := syncmesh.RunInitiator(r, w, node, nil, scopes, dir, dryRun)
		if err != nil {
			return true, err
		}
		peerName := os.Getenv("KNOT_PEER_NAME")
		if peerName == "" {
			peerName = outcome.RemotePeer
		}
		fmt.Fprintf(s.stdout, "besa sync %s: pulled %d, pushed %d\n", peerName, outcome.PulledTotal(), outcome.PushedTotal())
		return true, nil
	}

	return true, syncmesh.RunResponder(r, w, node, scopes, false)
}
