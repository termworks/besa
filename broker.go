package main

// Unix socket broker server and client allowing secy serve to act as a privileged TPM/Polkit broker.

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/sys/unix"
)

const (
	defaultBrokerSocket   = "/run/secy/secy.sock"
	brokerProtocolVersion = 1
	maxBrokerMsgBytes     = 40 << 20
	brokerIOTimeout       = 90 * time.Second
)

type brokerRequest struct {
	Version    int    `json:"version"`
	Kind       string `json:"kind"`
	Action     string `json:"action"`
	Selector   string `json:"selector,omitempty"`
	Unlock     string `json:"unlock,omitempty"`
	Level      uint8  `json:"level,omitempty"`
	LevelSet   bool   `json:"level_set,omitempty"`
	Username   string `json:"username,omitempty"`
	URL        string `json:"url,omitempty"`
	JSONOut    bool   `json:"json,omitempty"`
	Replace    bool   `json:"replace,omitempty"`
	Yes        bool   `json:"yes,omitempty"`
	All        bool   `json:"all,omitempty"`
	Passphrase []byte `json:"passphrase,omitempty"`
	NewPass    []byte `json:"new_passphrase,omitempty"`
	EntryPass  []byte `json:"entry_passphrase,omitempty"`
	Password   []byte `json:"password,omitempty"`
	InputBytes []byte `json:"input_bytes,omitempty"`
	WantBackup bool   `json:"want_backup,omitempty"`
}

func (r *brokerRequest) zeroSecrets() {
	zero(r.Passphrase)
	zero(r.NewPass)
	zero(r.EntryPass)
	zero(r.Password)
	zero(r.InputBytes)
}

type brokerResponse struct {
	Version     int    `json:"version"`
	OK          bool   `json:"ok"`
	Error       string `json:"error,omitempty"`
	Stdout      []byte `json:"stdout,omitempty"`
	Stderr      string `json:"stderr,omitempty"`
	BackupBytes []byte `json:"backup_bytes,omitempty"`
}

type brokerVaultInfo struct {
	Exists bool   `json:"exists"`
	Mode   string `json:"mode,omitempty"`
}

type brokerEntryInfo struct {
	Exists bool  `json:"exists"`
	Level  uint8 `json:"level"`
}

type brokerServerConfig struct {
	SocketPath      string
	PasskeyVault    string
	PasswordVault   string
	AllowedUIDs     map[uint32]bool
	SocketMode      os.FileMode
	Verifier        biometricVerifier
	OpenAuthForPeer func(pid, uid uint32) (biometricVerifier, error)
	Logf            func(string, ...any)
}

type brokerServer struct {
	cfg      brokerServerConfig
	listener net.Listener
	wg       sync.WaitGroup
	mu       sync.Mutex
	closed   bool
}

func resolveAllowedUIDs(brokerUser string) (map[uint32]bool, string, uint32, error) {
	allowed := map[uint32]bool{
		uint32(os.Geteuid()): true,
		0:                    true,
	}
	targetUser := brokerUser
	if targetUser == "" {
		u, err := user.Current()
		if err != nil {
			return nil, "", 0, fmt.Errorf("resolving current user: %w", err)
		}
		targetUser = u.Username
	}
	u, err := user.Lookup(targetUser)
	if err != nil {
		return nil, "", 0, fmt.Errorf("looking up broker user %q: %w", targetUser, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, "", 0, fmt.Errorf("parsing uid for %q: %w", targetUser, err)
	}
	allowed[uint32(uid)] = true
	return allowed, targetUser, uint32(uid), nil
}

func startBrokerServer(cfg brokerServerConfig) (*brokerServer, error) {
	if cfg.SocketPath == "" {
		cfg.SocketPath = defaultBrokerSocket
	}
	if cfg.SocketMode == 0 {
		cfg.SocketMode = 0o660
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if len(cfg.AllowedUIDs) == 0 {
		cfg.AllowedUIDs = map[uint32]bool{uint32(os.Geteuid()): true, 0: true}
	}

	dir := filepath.Dir(cfg.SocketPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("creating broker socket directory: %w", err)
	}
	if fi, err := os.Lstat(cfg.SocketPath); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("refusing to remove non-socket file at %q", cfg.SocketPath)
		}
		if err := os.Remove(cfg.SocketPath); err != nil {
			return nil, fmt.Errorf("removing stale broker socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("checking broker socket path: %w", err)
	}

	ln, err := net.Listen("unix", cfg.SocketPath)
	if err != nil {
		return nil, fmt.Errorf("listening on broker socket %q: %w", cfg.SocketPath, err)
	}
	if err := os.Chmod(cfg.SocketPath, cfg.SocketMode); err != nil {
		_ = ln.Close()
		_ = os.Remove(cfg.SocketPath)
		return nil, fmt.Errorf("setting broker socket permissions: %w", err)
	}

	s := &brokerServer{cfg: cfg, listener: ln}
	s.wg.Add(1)
	go s.serveLoop()
	cfg.Logf("broker listening on %s", cfg.SocketPath)
	return s, nil
}

func (s *brokerServer) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	s.mu.Unlock()
	_ = s.listener.Close()
	_ = os.Remove(s.cfg.SocketPath)
	s.wg.Wait()
}

func (s *brokerServer) serveLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed {
				return
			}
			s.cfg.Logf("broker accept error: %v", err)
			continue
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			s.handleConn(c)
		}(conn)
	}
}

func peerCreds(conn net.Conn) (uid uint32, pid uint32, err error) {
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return 0, 0, errors.New("connection is not a Unix domain socket")
	}
	raw, err := uc.SyscallConn()
	if err != nil {
		return 0, 0, err
	}
	var (
		ucred   *unix.Ucred
		sockErr error
	)
	if err := raw.Control(func(fd uintptr) {
		ucred, sockErr = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED)
	}); err != nil {
		return 0, 0, err
	}
	if sockErr != nil {
		return 0, 0, sockErr
	}
	return ucred.Uid, uint32(ucred.Pid), nil
}

func (s *brokerServer) handleConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(brokerIOTimeout))

	uid, pid, err := peerCreds(conn)
	if err != nil {
		_ = writeBrokerFrame(conn, brokerResponse{Version: brokerProtocolVersion, Error: "could not identify peer credentials"})
		return
	}
	if !s.cfg.AllowedUIDs[uid] {
		s.cfg.Logf("broker rejected unauthorized peer uid=%d pid=%d", uid, pid)
		_ = writeBrokerFrame(conn, brokerResponse{Version: brokerProtocolVersion, Error: fmt.Sprintf("peer uid %d is not authorized", uid)})
		return
	}

	var req brokerRequest
	if err := readBrokerFrame(conn, &req); err != nil {
		_ = writeBrokerFrame(conn, brokerResponse{Version: brokerProtocolVersion, Error: fmt.Sprintf("invalid broker request: %v", err)})
		return
	}
	defer req.zeroSecrets()

	resp := s.dispatch(&req, pid, uid)
	defer zero(resp.Stdout)
	defer zero(resp.BackupBytes)
	_ = writeBrokerFrame(conn, resp)
}

func (s *brokerServer) vaultPathFor(kind vaultKind) (string, error) {
	switch kind {
	case kindPasskey:
		return s.cfg.PasskeyVault, nil
	case kindPassword:
		return s.cfg.PasswordVault, nil
	default:
		return "", fmt.Errorf("unknown credential kind %q", kind)
	}
}

func (s *brokerServer) dispatch(req *brokerRequest, pid, uid uint32) brokerResponse {
	if req.Version != brokerProtocolVersion {
		return brokerResponse{Version: brokerProtocolVersion, Error: fmt.Sprintf("unsupported broker protocol version %d", req.Version)}
	}
	kind := vaultKind(req.Kind)
	vaultPath, err := s.vaultPathFor(kind)
	if err != nil {
		return brokerResponse{Version: brokerProtocolVersion, Error: err.Error()}
	}

	if req.Action == "vault-info" {
		info := brokerVaultInfo{}
		canonical, cErr := canonicalVaultPath(vaultPath)
		if cErr != nil {
			return brokerResponse{Version: brokerProtocolVersion, Error: cErr.Error()}
		}
		if _, stErr := os.Stat(canonical); stErr == nil {
			mode, hErr := readVaultHeader(canonical)
			if hErr != nil {
				return brokerResponse{Version: brokerProtocolVersion, Error: hErr.Error()}
			}
			info.Exists = true
			info.Mode = mode.String()
		} else if !errors.Is(stErr, os.ErrNotExist) {
			return brokerResponse{Version: brokerProtocolVersion, Error: stErr.Error()}
		}
		raw, _ := json.Marshal(info)
		return brokerResponse{Version: brokerProtocolVersion, OK: true, Stdout: raw}
	}

	if req.Action == "entry-info" {
		v, oErr := openTypedVault(vaultPath, kind, req.Passphrase)
		if oErr != nil {
			return brokerResponse{Version: brokerProtocolVersion, Error: oErr.Error()}
		}
		defer v.close()
		info := brokerEntryInfo{}
		if kind == kindPassword {
			if rec, gErr := v.getPassword(req.Selector); gErr == nil {
				info.Exists = true
				info.Level = rec.Level
				zero(rec.Password)
			}
		} else {
			matches := matchPasskeys(v.list(), req.Selector)
			if len(matches) == 1 {
				info.Exists = true
				info.Level = matches[0].Level
				zero(matches[0].PrivateKey)
			}
		}
		raw, _ := json.Marshal(info)
		return brokerResponse{Version: brokerProtocolVersion, OK: true, Stdout: raw}
	}

	openAuth := func() (biometricVerifier, error) {
		if s.cfg.OpenAuthForPeer != nil {
			return s.cfg.OpenAuthForPeer(pid, uid)
		}
		return newPolkitVerifierForProcess(pid, uid, s.cfg.Logf), nil
	}

	var stdoutBuf, stderrBuf bytes.Buffer
	svc := &credentialService{
		stdin:       bytes.NewReader(req.InputBytes),
		stdout:      &stdoutBuf,
		stderr:      &stderrBuf,
		verifier:    s.cfg.Verifier,
		openAuth:    openAuth,
		skipHarden:  true,
		useTTYAgent: false,
		fdOpener: func(fd int) (io.ReadCloser, bool, error) {
			switch fd {
			case 10:
				return io.NopCloser(bytes.NewReader(append(append([]byte{}, req.Passphrase...), '\n'))), true, nil
			case 11:
				return io.NopCloser(bytes.NewReader(append(append([]byte{}, req.NewPass...), '\n'))), true, nil
			case 12:
				return io.NopCloser(bytes.NewReader(append(append([]byte{}, req.Password...), '\n'))), true, nil
			case 13:
				return io.NopCloser(bytes.NewReader(append(append([]byte{}, req.EntryPass...), '\n'))), true, nil
			default:
				return nil, false, fmt.Errorf("unsupported broker fd %d", fd)
			}
		},
	}

	opts := credentialCmdOpts{
		vaultPath:   vaultPath,
		unlock:      req.Unlock,
		level:       req.Level,
		levelSet:    req.LevelSet,
		passFD:      -1,
		newPassFD:   -1,
		entryPassFD: -1,
		passwordFD:  -1,
		username:    req.Username,
		url:         req.URL,
		jsonOut:     req.JSONOut,
		replace:     req.Replace,
		yes:         req.Yes,
		all:         req.All,
		mlock:       false,
		selector:    req.Selector,
	}
	if len(req.Passphrase) > 0 {
		opts.passFD = 10
	}
	if len(req.NewPass) > 0 {
		opts.newPassFD = 11
	}
	if len(req.Password) > 0 {
		opts.passwordFD = 12
	}
	if len(req.EntryPass) > 0 {
		opts.entryPassFD = 13
	}
	if len(req.InputBytes) > 0 && req.Action == "add" {
		opts.inputPath = "-"
	}

	var (
		opErr       error
		backupBytes []byte
	)
	switch req.Action {
	case "init":
		if opts.unlock == "" {
			opts.unlock = "tpm"
		}
		opErr = svc.initVault(kind, opts)
	case "add":
		opErr = svc.addRecord(kind, opts)
	case "list":
		opErr = svc.listRecords(kind, opts)
	case "get":
		opErr = svc.getRecord(kind, opts)
	case "delete":
		if !opts.yes {
			opErr = errors.New("broker delete requires client confirmation")
		} else {
			opErr = svc.deleteRecords(kind, opts)
		}
	case "rekey":
		opErr = svc.rekeyVault(kind, opts)
		if opErr == nil && req.WantBackup {
			backupBytes = extractLatestBackupBytes(stderrBuf.String())
		}
	case "backup":
		var mode unlockMode
		var bundle []byte
		bundle, mode, opErr = svc.backupVaultBytes(kind, opts)
		if opErr == nil {
			stdoutBuf.Write(bundle)
			if mode.needsTPM() {
				fmt.Fprintln(&stderrBuf, "note: this backup is bound to this machine's TPM and will not decrypt on a different computer")
			}
		}
	case "restore":
		var prevBackup string
		prevBackup, opErr = svc.restoreVaultFromBytes(kind, opts, req.InputBytes)
		if opErr == nil && req.WantBackup && prevBackup != "" {
			backupBytes, _ = os.ReadFile(prevBackup)
		}
	default:
		opErr = fmt.Errorf("unknown broker action %q", req.Action)
	}

	if opErr != nil {
		return brokerResponse{
			Version: brokerProtocolVersion,
			OK:      false,
			Error:   opErr.Error(),
			Stderr:  stderrBuf.String(),
		}
	}
	return brokerResponse{
		Version:     brokerProtocolVersion,
		OK:          true,
		Stdout:      append([]byte(nil), stdoutBuf.Bytes()...),
		Stderr:      stderrBuf.String(),
		BackupBytes: backupBytes,
	}
}

func extractLatestBackupBytes(stderrText string) []byte {
	for _, line := range strings.Split(stderrText, "\n") {
		const marker = " vault to "
		if strings.HasPrefix(line, "backed up previous ") {
			if idx := strings.Index(line, marker); idx >= 0 {
				path := strings.TrimSpace(line[idx+len(marker):])
				if data, err := os.ReadFile(path); err == nil {
					return data
				}
			}
		}
	}
	return nil
}

func writeBrokerFrame(w io.Writer, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(raw) > maxBrokerMsgBytes {
		return fmt.Errorf("broker message exceeds maximum size of %d bytes", maxBrokerMsgBytes)
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(raw)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(raw)
	return err
}

func readBrokerFrame(r io.Reader, dst any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n == 0 || n > maxBrokerMsgBytes {
		return fmt.Errorf("invalid broker message length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	defer zero(buf)
	return decodeStrictJSON(buf, dst)
}

func brokerCall(socketPath string, req brokerRequest) (*brokerResponse, error) {
	req.Version = brokerProtocolVersion
	conn, err := net.DialTimeout("unix", socketPath, 5*time.Second)
	if err != nil {
		return nil, fmt.Errorf("connecting to secy broker at %s: %w", socketPath, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(brokerIOTimeout))

	if err := writeBrokerFrame(conn, &req); err != nil {
		return nil, fmt.Errorf("sending broker request: %w", err)
	}
	var resp brokerResponse
	if err := readBrokerFrame(conn, &resp); err != nil {
		return nil, fmt.Errorf("reading broker response: %w", err)
	}
	return &resp, nil
}

func brokerSocketAvailable(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// runBrokerCredentialCommand runs a credential action against a secy serve broker socket.
func runBrokerCredentialCommand(svc *credentialService, socketPath string, kind vaultKind, action string, opts credentialCmdOpts) error {
	svc.harden(opts.mlock)

	if opts.outputPath != "" {
		if _, err := validateOutputPath(opts.outputPath); err != nil {
			return err
		}
	}
	if opts.backupPath != "" {
		if _, err := validateOutputPath(opts.backupPath); err != nil {
			return err
		}
	}

	req := brokerRequest{
		Kind:       string(kind),
		Action:     action,
		Selector:   opts.selector,
		Unlock:     opts.unlock,
		Level:      opts.level,
		LevelSet:   opts.levelSet,
		Username:   opts.username,
		URL:        opts.url,
		JSONOut:    opts.jsonOut,
		Replace:    opts.replace,
		Yes:        opts.yes,
		All:        opts.all,
		WantBackup: opts.backupPath != "",
	}
	defer req.zeroSecrets()

	if opts.inputPath != "" {
		maxBytes := int64(maxRecordFileBytes)
		if action == "restore" {
			maxBytes = maxBackupBytes
		}
		raw, err := svc.readInputBytes(opts.inputPath, maxBytes)
		if err != nil {
			return err
		}
		req.InputBytes = raw
	}

	var (
		needPass         bool
		confirmPass      bool
		needNewPass      bool
		needPw           bool
		needEntryPass    bool
		confirmEntryPass bool
		mayNeedPAM       bool
	)
	switch action {
	case "init":
		mode, err := parseUnlockMode(opts.unlock)
		if err != nil {
			return err
		}
		needPass = mode.needsPassphrase()
		confirmPass = true
	case "restore":
		bundle, err := parseVaultBackupBytes(req.InputBytes, kind)
		if err != nil {
			return err
		}
		needPass = bundle.Mode.needsPassphrase()
		mayNeedPAM = true
	default:
		infoResp, err := brokerCall(socketPath, brokerRequest{Kind: string(kind), Action: "vault-info"})
		if err != nil {
			return err
		}
		if !infoResp.OK {
			return errors.New(infoResp.Error)
		}
		var info brokerVaultInfo
		if err := json.Unmarshal(infoResp.Stdout, &info); err != nil {
			return fmt.Errorf("invalid broker vault-info response: %w", err)
		}
		if !info.Exists {
			return fmt.Errorf("%s vault does not exist on broker (run `secy %s init` first)", kind, kind)
		}
		mode, err := parseUnlockMode(info.Mode)
		if err != nil {
			return err
		}
		needPass = mode.needsPassphrase()
		if action == "rekey" {
			targetMode, err := parseUnlockMode(opts.selector)
			if err != nil {
				return err
			}
			needNewPass = targetMode.needsPassphrase()
			mayNeedPAM = true
		}
		if action == "backup" || action == "delete" {
			mayNeedPAM = true
		}
		if action == "add" {
			if opts.replace {
				mayNeedPAM = true
			}
			effectiveLevel := opts.level
			if !opts.levelSet && len(req.InputBytes) > 0 {
				if kind == kindPassword {
					if parsed, pErr := unmarshalPasswordExport(req.InputBytes); pErr == nil {
						effectiveLevel = parsed.Level
						zero(parsed.Password)
					}
				} else {
					if parsed, pErr := unmarshalPasskeyExport(req.InputBytes); pErr == nil {
						effectiveLevel = parsed.Level
						zero(parsed.PrivateKey)
					}
				}
			}
			if effectiveLevel == levelTPMPAMPhrase {
				needEntryPass = true
				confirmEntryPass = true
			}
			if kind == kindPassword && opts.inputPath == "" {
				needPw = true
			}
		}
	}

	if action == "delete" && !opts.yes {
		if err := svc.confirmDelete(opts.selector, kind == kindPasskey); err != nil {
			return err
		}
		req.Yes = true
	}

	if needPass {
		pass, err := svc.readPassphrase(opts.passFD, confirmPass, "")
		if err != nil {
			return err
		}
		req.Passphrase = pass
	}
	if action == "get" {
		eResp, err := brokerCall(socketPath, brokerRequest{
			Kind:       string(kind),
			Action:     "entry-info",
			Selector:   opts.selector,
			Passphrase: req.Passphrase,
		})
		if err == nil && eResp.OK {
			var eInfo brokerEntryInfo
			if json.Unmarshal(eResp.Stdout, &eInfo) == nil && eInfo.Exists {
				if eInfo.Level >= levelTPMPAM {
					mayNeedPAM = true
				}
				if eInfo.Level == levelTPMPAMPhrase {
					needEntryPass = true
					confirmEntryPass = false
				}
			}
		}
	}
	if needNewPass {
		newPass, err := svc.readPassphrase(opts.newPassFD, true, "new ")
		if err != nil {
			return err
		}
		req.NewPass = newPass
	}
	if needPw {
		var (
			pw  []byte
			err error
		)
		if opts.passwordFD >= 0 {
			pw, err = svc.readSecretFD(opts.passwordFD, maxPasswordBytes, "password")
		} else {
			pw, err = svc.prompter.readSecret(fmt.Sprintf("Password for %s: ", sanitizeTerminalText(opts.selector)), true, 1)
		}
		if err != nil {
			return err
		}
		req.Password = pw
	}
	if needEntryPass {
		label := opts.selector
		if label == "" {
			label = string(kind)
		}
		ep, err := svc.readEntryPassphrase(opts.entryPassFD, confirmEntryPass, label)
		if err != nil {
			return err
		}
		req.EntryPass = ep
	}

	if mayNeedPAM && svc.useTTYAgent {
		stopAgent := startTTYPolkitAgent()
		defer stopAgent()
	}

	resp, err := brokerCall(socketPath, req)
	if err != nil {
		return err
	}
	defer zero(resp.Stdout)
	defer zero(resp.BackupBytes)

	if resp.Stderr != "" {
		_, _ = io.WriteString(svc.stderr, resp.Stderr)
	}
	if !resp.OK {
		return errors.New(resp.Error)
	}

	if opts.backupPath != "" && len(resp.BackupBytes) > 0 {
		if err := writePrivateNewFile(opts.backupPath, resp.BackupBytes); err != nil {
			return err
		}
		svc.diagf("copied recovery backup to %s (mode 0600)", opts.backupPath)
	}

	if opts.outputPath != "" {
		if err := writePrivateNewFile(opts.outputPath, resp.Stdout); err != nil {
			return err
		}
		svc.diagf("wrote %s output to %s (mode 0600)", kind, opts.outputPath)
		return nil
	}
	if len(resp.Stdout) > 0 {
		_, err = svc.stdout.Write(resp.Stdout)
		return err
	}
	return nil
}
