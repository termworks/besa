package secrets

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/godbus/dbus/v5"

	"github.com/termworks/besa/src/pkg/auth"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/ui"
	"github.com/termworks/besa/src/pkg/vault"
)

// Config configures the org.freedesktop.secrets D-Bus provider.
type Config struct {
	Vault           *vault.Vault
	Verifier        auth.Verifier
	DefaultLevel    uint8
	EntryPassPrompt func(reason string) ([]byte, error)
	Conn            *dbus.Conn
	Logf            func(string, ...any)
}

type activeSession struct {
	path   dbus.ObjectPath
	sender dbus.Sender
	cipher *sessionCipher
}

// Server exposes a password vault over org.freedesktop.secrets on the session D-Bus.
type Server struct {
	cfg        Config
	conn       *dbus.Conn
	ownsConn   bool
	createdAt  uint64
	mu         sync.Mutex
	label      string
	sessions   map[dbus.ObjectPath]*activeSession
	itemPaths  map[dbus.ObjectPath]string
	nameToPath map[string]dbus.ObjectPath
	closed     bool
}

// Start connects to the session bus, claims org.freedesktop.secrets, and exports all objects.
func Start(cfg Config) (*Server, error) {
	if cfg.Vault == nil {
		return nil, errors.New("secrets server requires a password vault")
	}
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	if cfg.DefaultLevel > vault.LevelYubiKey {
		return nil, fmt.Errorf("invalid default level %d", cfg.DefaultLevel)
	}

	s := &Server{
		cfg:        cfg,
		createdAt:  uint64(time.Now().UTC().Unix()),
		label:      "Default",
		sessions:   map[dbus.ObjectPath]*activeSession{},
		itemPaths:  map[dbus.ObjectPath]string{},
		nameToPath: map[string]dbus.ObjectPath{},
	}

	if cfg.Conn != nil {
		s.conn = cfg.Conn
	} else {
		conn, err := dbus.SessionBusPrivate()
		if err != nil {
			return nil, fmt.Errorf("connecting to session bus: %w", err)
		}
		if err := conn.Auth(nil); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("authenticating on session bus: %w", err)
		}
		if err := conn.Hello(); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("registering on session bus: %w", err)
		}
		s.conn = conn
		s.ownsConn = true
	}

	reply, err := s.conn.RequestName(BusName, dbus.NameFlagDoNotQueue)
	if err != nil {
		s.Close()
		return nil, fmt.Errorf("requesting %s: %w", BusName, err)
	}
	if reply != dbus.RequestNameReplyPrimaryOwner {
		s.Close()
		return nil, fmt.Errorf("%s is already owned by another service (stop gnome-keyring-daemon or disable it)", BusName)
	}

	if err := s.exportBase(); err != nil {
		s.Close()
		return nil, err
	}
	if err := s.syncItems(); err != nil {
		s.Close()
		return nil, err
	}

	cfg.Logf("Secret Service active on session D-Bus (%s)", BusName)
	return s, nil
}

// newTestServer creates an in-memory Server without D-Bus for unit tests.
func newTestServer(cfg Config) *Server {
	if cfg.Logf == nil {
		cfg.Logf = func(string, ...any) {}
	}
	return &Server{
		cfg:        cfg,
		createdAt:  uint64(time.Now().UTC().Unix()),
		label:      "Default",
		sessions:   map[dbus.ObjectPath]*activeSession{},
		itemPaths:  map[dbus.ObjectPath]string{},
		nameToPath: map[string]dbus.ObjectPath{},
	}
}

func (s *Server) exportBase() error {
	svcObj := &serviceObj{srv: s}
	if err := s.conn.Export(svcObj, ServicePath, ServiceIface); err != nil {
		return err
	}
	if err := s.conn.Export(svcObj, ServicePath, PropsIface); err != nil {
		return err
	}
	if err := s.conn.Export(introspectObj(serviceIntrospectXML), ServicePath, IntrospectIface); err != nil {
		return err
	}

	colObj := &collectionObj{srv: s}
	for _, p := range []dbus.ObjectPath{CollectionPath, DefaultAliasPath} {
		if err := s.conn.Export(colObj, p, CollectionIface); err != nil {
			return err
		}
		if err := s.conn.Export(colObj, p, PropsIface); err != nil {
			return err
		}
		if err := s.conn.Export(introspectObj(collectionIntrospectXML), p, IntrospectIface); err != nil {
			return err
		}
	}
	return nil
}

// Close releases the D-Bus name, zeros session keys, and closes owned connections.
func (s *Server) Close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	for path, sess := range s.sessions {
		sess.cipher.close()
		if s.conn != nil {
			_ = s.conn.Export(nil, path, SessionIface)
			_ = s.conn.Export(nil, path, IntrospectIface)
		}
	}
	s.sessions = map[dbus.ObjectPath]*activeSession{}
	for path := range s.itemPaths {
		if s.conn != nil {
			_ = s.conn.Export(nil, path, ItemIface)
			_ = s.conn.Export(nil, path, PropsIface)
			_ = s.conn.Export(nil, path, IntrospectIface)
		}
	}
	s.itemPaths = map[dbus.ObjectPath]string{}
	s.nameToPath = map[string]dbus.ObjectPath{}
	conn := s.conn
	owns := s.ownsConn
	s.mu.Unlock()

	if conn != nil {
		_, _ = conn.ReleaseName(BusName)
		if owns {
			_ = conn.Close()
		}
	}
}

func itemPathForName(name string) dbus.ObjectPath {
	sum := sha256.Sum256([]byte(name))
	return dbus.ObjectPath(ItemPathPrefix + "i" + hex.EncodeToString(sum[:16]))
}

func randomSessionPath() dbus.ObjectPath {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return dbus.ObjectPath(SessionPathPrefix + "s" + hex.EncodeToString(b[:]))
}

func (s *Server) syncItems() error {
	entries, err := s.cfg.Vault.ListPasswords()
	if err != nil {
		return err
	}
	for i := range entries {
		harden.Zero(entries[i].Password)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	present := make(map[dbus.ObjectPath]string, len(entries))
	for _, e := range entries {
		p := itemPathForName(e.Name)
		present[p] = e.Name
	}

	for oldPath := range s.itemPaths {
		if _, keep := present[oldPath]; !keep {
			if s.conn != nil {
				_ = s.conn.Export(nil, oldPath, ItemIface)
				_ = s.conn.Export(nil, oldPath, PropsIface)
				_ = s.conn.Export(nil, oldPath, IntrospectIface)
			}
			delete(s.itemPaths, oldPath)
		}
	}

	s.nameToPath = make(map[string]dbus.ObjectPath, len(present))
	for p, name := range present {
		s.nameToPath[name] = p
		if _, exists := s.itemPaths[p]; !exists {
			s.itemPaths[p] = name
			if s.conn != nil {
				io := &itemObj{srv: s, path: p}
				_ = s.conn.Export(io, p, ItemIface)
				_ = s.conn.Export(io, p, PropsIface)
				_ = s.conn.Export(introspectObj(itemIntrospectXML), p, IntrospectIface)
			}
		}
	}
	return nil
}

func (s *Server) nameForItemPath(p dbus.ObjectPath) (string, bool) {
	s.mu.Lock()
	name, ok := s.itemPaths[p]
	s.mu.Unlock()
	if ok {
		return name, true
	}
	_ = s.syncItems()
	s.mu.Lock()
	name, ok = s.itemPaths[p]
	s.mu.Unlock()
	return name, ok
}

func (s *Server) lookupSession(path dbus.ObjectPath, sender dbus.Sender) (*activeSession, *dbus.Error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[path]
	if !ok {
		return nil, errNoSession(fmt.Sprintf("unknown session %s", path))
	}
	if sender != "" && sess.sender != "" && sess.sender != sender {
		return nil, errNoSession("session belongs to a different client")
	}
	return sess, nil
}

func (s *Server) requireAuthForLevel(level uint8, reason string) *dbus.Error {
	if level < vault.LevelTPMPAM {
		return nil
	}
	if s.cfg.Verifier == nil {
		return errIsLocked("PAM/Polkit verifier unavailable")
	}
	ok, err := s.cfg.Verifier.Verify(reason)
	if err != nil {
		s.cfg.Logf("secret service auth error: %v", err)
		return errIsLocked(fmt.Sprintf("authentication failed: %v", err))
	}
	if !ok {
		return errIsLocked("authentication denied")
	}
	return nil
}

func effectiveAttributes(r vault.PasswordRecord) map[string]string {
	out := make(map[string]string, len(r.Attributes)+3)
	maps.Copy(out, r.Attributes)
	if _, ok := out["name"]; !ok && r.Name != "" {
		out["name"] = r.Name
	}
	if _, ok := out["username"]; !ok && r.Username != "" {
		out["username"] = r.Username
	}
	if _, ok := out["url"]; !ok && r.URL != "" {
		out["url"] = r.URL
	}
	return out
}

func matchesAttributes(r vault.PasswordRecord, query map[string]string) bool {
	if len(query) == 0 {
		return true
	}
	eff := effectiveAttributes(r)
	for k, want := range query {
		if got, ok := eff[k]; !ok || got != want {
			return false
		}
	}
	return true
}

func exactAttributesEqual(a, b map[string]string) bool {
	if len(a) == 0 || len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if bv, ok := b[k]; !ok || bv != v {
			return false
		}
	}
	return true
}

func (s *Server) openSession(algorithm string, input dbus.Variant, sender dbus.Sender) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	var (
		sc  *sessionCipher
		out dbus.Variant
	)
	switch algorithm {
	case algPlain:
		sc = newPlainCipher()
		out = dbus.MakeVariant("")
	case algDH:
		raw, ok := input.Value().([]byte)
		if !ok {
			return dbus.Variant{}, "", errInvalidArgs("DH OpenSession input must be byte array")
		}
		c, pub, err := newDHCipher(raw)
		if err != nil {
			return dbus.Variant{}, "", errInvalidArgs(err.Error())
		}
		sc = c
		out = dbus.MakeVariant(pub)
	default:
		return dbus.Variant{}, "", errNotSupported(fmt.Sprintf("unsupported session algorithm %q", algorithm))
	}

	path := randomSessionPath()
	sess := &activeSession{path: path, sender: sender, cipher: sc}
	s.mu.Lock()
	s.sessions[path] = sess
	if s.conn != nil {
		so := &sessionObj{srv: s, path: path}
		_ = s.conn.Export(so, path, SessionIface)
		_ = s.conn.Export(introspectObj(sessionIntrospectXML), path, IntrospectIface)
	}
	s.mu.Unlock()
	return out, path, nil
}

func (s *Server) closeSession(path dbus.ObjectPath, sender dbus.Sender) *dbus.Error {
	s.mu.Lock()
	sess, ok := s.sessions[path]
	if !ok {
		s.mu.Unlock()
		return nil
	}
	if sender != "" && sess.sender != "" && sess.sender != sender {
		s.mu.Unlock()
		return errNoSession("session belongs to a different client")
	}
	sess.cipher.close()
	delete(s.sessions, path)
	if s.conn != nil {
		_ = s.conn.Export(nil, path, SessionIface)
		_ = s.conn.Export(nil, path, IntrospectIface)
	}
	s.mu.Unlock()
	return nil
}

func (s *Server) searchItems(attrs map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	if err := s.syncItems(); err != nil {
		return nil, nil, errFailed(err.Error())
	}
	entries, err := s.cfg.Vault.ListPasswords()
	if err != nil {
		return nil, nil, errFailed(err.Error())
	}
	var unlocked []dbus.ObjectPath
	for _, e := range entries {
		harden.Zero(e.Password)
		if matchesAttributes(e, attrs) {
			unlocked = append(unlocked, itemPathForName(e.Name))
		}
	}
	sort.Slice(unlocked, func(i, j int) bool { return unlocked[i] < unlocked[j] })
	if unlocked == nil {
		unlocked = []dbus.ObjectPath{}
	}
	return unlocked, []dbus.ObjectPath{}, nil
}

func (s *Server) getItemSecret(path dbus.ObjectPath, sessionPath dbus.ObjectPath, sender dbus.Sender) (Secret, *dbus.Error) {
	sess, derr := s.lookupSession(sessionPath, sender)
	if derr != nil {
		return Secret{}, derr
	}
	name, ok := s.nameForItemPath(path)
	if !ok {
		return Secret{}, errNoSuchObject(fmt.Sprintf("item %s does not exist", path))
	}
	rec, err := s.cfg.Vault.GetPassword(name)
	if err != nil {
		return Secret{}, errNoSuchObject(err.Error())
	}
	defer harden.Zero(rec.Password)

	if derr := s.requireAuthForLevel(rec.Level, fmt.Sprintf("Retrieve secret %q", ui.SanitizeTerminalText(rec.Name))); derr != nil {
		return Secret{}, derr
	}

	plain := rec.Password
	if rec.Level == vault.LevelTPMPAM && len(rec.LockedSecret) > 0 {
		unwrapped, err := s.cfg.Vault.UnsealLevel1Secret(rec.LockedSecret, nil)
		if err != nil {
			return Secret{}, errIsLocked(err.Error())
		}
		defer harden.Zero(unwrapped)
		plain = unwrapped
	} else if rec.Level == vault.LevelTPMPAMPhrase {
		if s.cfg.EntryPassPrompt == nil {
			return Secret{}, errIsLocked("level-2 entry requires passphrase via CLI")
		}
		ep, err := s.cfg.EntryPassPrompt(fmt.Sprintf("Passphrase for %s", rec.Name))
		if err != nil {
			return Secret{}, errIsLocked(err.Error())
		}
		defer harden.Zero(ep)
		unwrapped, err := vault.UnsealEntrySecret(vault.KindPassword, rec.Name, ep, rec.LockedSecret)
		if err != nil {
			return Secret{}, errIsLocked(err.Error())
		}
		defer harden.Zero(unwrapped)
		plain = unwrapped
	} else if rec.Level == vault.LevelYubiKey {
		return Secret{}, errIsLocked("level-3 YubiKey-only secret requires CLI with --identity")
	}

	ct := rec.ContentType
	if ct == "" {
		ct = defaultContentType
	}
	outPlain := plain
	if len(rec.Attributes) == 0 && strings.HasPrefix(ct, "text/plain") && len(vault.ParseDocumentFields(plain)) > 0 {
		outPlain = vault.FirstLine(plain)
	}
	params, val, err := sess.cipher.encrypt(outPlain)
	if err != nil {
		return Secret{}, errFailed(err.Error())
	}
	return Secret{
		Session:     sessionPath,
		Parameters:  params,
		Value:       val,
		ContentType: ct,
	}, nil
}

func (s *Server) setItemSecret(path dbus.ObjectPath, sec Secret, sender dbus.Sender) *dbus.Error {
	sess, derr := s.lookupSession(sec.Session, sender)
	if derr != nil {
		return derr
	}
	name, ok := s.nameForItemPath(path)
	if !ok {
		return errNoSuchObject(fmt.Sprintf("item %s does not exist", path))
	}
	existing, err := s.cfg.Vault.GetPassword(name)
	if err != nil {
		return errNoSuchObject(err.Error())
	}
	harden.Zero(existing.Password)
	if derr := s.requireAuthForLevel(existing.Level, fmt.Sprintf("Update secret %q", ui.SanitizeTerminalText(existing.Name))); derr != nil {
		return derr
	}

	plain, err := sess.cipher.decrypt(sec.Parameters, sec.Value)
	if err != nil {
		return errInvalidArgs(err.Error())
	}
	defer harden.Zero(plain)

	var l1Locked []byte
	if existing.Level == vault.LevelTPMPAM && s.cfg.Vault.Mode() == vault.ModeAge {
		var sErr error
		l1Locked, sErr = s.cfg.Vault.SealLevel1Secret(plain)
		if sErr != nil {
			return errFailed(sErr.Error())
		}
	}
	var l3Locked []byte
	if existing.Level == vault.LevelYubiKey {
		var sErr error
		l3Locked, sErr = s.cfg.Vault.SealLevel3Secret(plain)
		if sErr != nil {
			return errFailed(sErr.Error())
		}
	}

	if _, err := s.cfg.Vault.UpdatePassword(name, func(r *vault.PasswordRecord) error {
		if r.Level == vault.LevelTPMPAMPhrase {
			return errors.New("level-2 secrets must be updated via CLI")
		}
		if len(l1Locked) > 0 {
			r.Password = nil
			r.LockedSecret = l1Locked
			r.RecoverySecret = nil
		} else if len(l3Locked) > 0 {
			r.Password = nil
			r.LockedSecret = l3Locked
			r.RecoverySecret = nil
		} else {
			r.Password = append([]byte(nil), plain...)
			r.LockedSecret = nil
			r.RecoverySecret = nil
		}
		if sec.ContentType != "" {
			r.ContentType = sec.ContentType
		}
		return nil
	}); err != nil {
		return errFailed(err.Error())
	}
	s.emitCollectionSignal("ItemChanged", path)
	return nil
}

func (s *Server) createItem(props map[string]dbus.Variant, sec Secret, replace bool, sender dbus.Sender) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	sess, derr := s.lookupSession(sec.Session, sender)
	if derr != nil {
		return "", "", derr
	}
	plain, err := sess.cipher.decrypt(sec.Parameters, sec.Value)
	if err != nil {
		return "", "", errInvalidArgs(err.Error())
	}
	defer harden.Zero(plain)

	label := ""
	if v, ok := props[ItemIface+".Label"]; ok {
		if sVal, ok := v.Value().(string); ok {
			label = strings.TrimSpace(sVal)
		}
	}
	attrs := map[string]string{}
	if v, ok := props[ItemIface+".Attributes"]; ok {
		if m, ok := v.Value().(map[string]string); ok {
			maps.Copy(attrs, m)
		}
	}

	entries, err := s.cfg.Vault.ListPasswords()
	if err != nil {
		return "", "", errFailed(err.Error())
	}
	existingNames := map[string]vault.PasswordRecord{}
	var matchedAttr *vault.PasswordRecord
	for _, e := range entries {
		harden.Zero(e.Password)
		existingNames[e.Name] = e
		if replace && exactAttributesEqual(e.Attributes, attrs) {
			cp := e
			matchedAttr = &cp
		}
	}

	targetName := label
	if targetName == "" {
		if svc := attrs["service"]; svc != "" {
			targetName = svc
		} else if app := attrs["application"]; app != "" {
			targetName = app
		} else {
			var b [6]byte
			_, _ = rand.Read(b[:])
			targetName = "secret-" + hex.EncodeToString(b[:])
		}
	}

	if norm, nErr := vault.NormalizePath(targetName); nErr == nil {
		targetName = norm
	}

	var targetLevel = s.cfg.DefaultLevel
	if matchedAttr != nil {
		if derr := s.requireAuthForLevel(matchedAttr.Level, fmt.Sprintf("Replace secret %q", ui.SanitizeTerminalText(matchedAttr.Name))); derr != nil {
			return "", "", derr
		}
		targetName = matchedAttr.Name
		targetLevel = matchedAttr.Level
	} else if prev, exists := existingNames[targetName]; exists {
		if replace {
			if derr := s.requireAuthForLevel(prev.Level, fmt.Sprintf("Replace secret %q", ui.SanitizeTerminalText(prev.Name))); derr != nil {
				return "", "", derr
			}
			targetLevel = prev.Level
		} else {
			var b [4]byte
			_, _ = rand.Read(b[:])
			targetName = fmt.Sprintf("%s#%s", targetName, hex.EncodeToString(b[:]))
		}
	}

	ct := sec.ContentType
	if ct == "" {
		ct = defaultContentType
	}
	rec := vault.PasswordRecord{
		Name:        targetName,
		Username:    attrs["username"],
		URL:         attrs["url"],
		Attributes:  attrs,
		ContentType: ct,
		Password:    plain,
		Level:       targetLevel,
	}
	if rec.Username == "" && rec.URL == "" {
		vault.SyncMetadataFromBody(&rec)
	}
	if rec.Level == vault.LevelTPMPAM && s.cfg.Vault.Mode() == vault.ModeAge {
		locked, err := s.cfg.Vault.SealLevel1Secret(plain)
		if err != nil {
			return "", "", errFailed(err.Error())
		}
		rec.Password = nil
		rec.LockedSecret = locked
	} else if rec.Level == vault.LevelTPMPAMPhrase {
		if s.cfg.EntryPassPrompt == nil {
			return "", "", errIsLocked("level-2 creation requires passphrase via CLI")
		}
		ep, err := s.cfg.EntryPassPrompt(fmt.Sprintf("Choose level-2 passphrase for %s", rec.Name))
		if err != nil {
			return "", "", errIsLocked(err.Error())
		}
		defer harden.Zero(ep)
		locked, err := vault.SealEntrySecret(vault.KindPassword, rec.Name, ep, plain)
		if err != nil {
			return "", "", errFailed(err.Error())
		}
		recov, err := s.cfg.Vault.SealLevel2Recovery(plain)
		if err != nil {
			return "", "", errFailed(err.Error())
		}
		rec.Password = nil
		rec.LockedSecret = locked
		rec.RecoverySecret = recov
	} else if rec.Level == vault.LevelYubiKey {
		locked, err := s.cfg.Vault.SealLevel3Secret(plain)
		if err != nil {
			return "", "", errFailed(err.Error())
		}
		rec.Password = nil
		rec.LockedSecret = locked
	}

	if err := s.cfg.Vault.AddPassword(rec, matchedAttr != nil || replace); err != nil {
		return "", "", errFailed(err.Error())
	}
	_ = s.syncItems()
	p := itemPathForName(rec.Name)
	if matchedAttr != nil {
		s.emitCollectionSignal("ItemChanged", p)
	} else {
		s.emitCollectionSignal("ItemCreated", p)
	}
	return p, EmptyPromptPath, nil
}

func (s *Server) deleteItem(path dbus.ObjectPath) (dbus.ObjectPath, *dbus.Error) {
	name, ok := s.nameForItemPath(path)
	if !ok {
		return "", errNoSuchObject(fmt.Sprintf("item %s does not exist", path))
	}
	rec, err := s.cfg.Vault.GetPassword(name)
	if err != nil {
		return "", errNoSuchObject(err.Error())
	}
	harden.Zero(rec.Password)
	if derr := s.requireAuthForLevel(rec.Level, fmt.Sprintf("Delete secret %q", ui.SanitizeTerminalText(rec.Name))); derr != nil {
		return "", derr
	}
	if _, err := s.cfg.Vault.RemovePasswords(func(r vault.PasswordRecord) bool { return r.Name == name }); err != nil {
		return "", errFailed(err.Error())
	}
	_ = s.syncItems()
	s.emitCollectionSignal("ItemDeleted", path)
	return EmptyPromptPath, nil
}

func (s *Server) emitCollectionSignal(member string, itemPath dbus.ObjectPath) {
	if s.conn == nil {
		return
	}
	_ = s.conn.Emit(CollectionPath, CollectionIface+"."+member, itemPath)
	_ = s.conn.Emit(DefaultAliasPath, CollectionIface+"."+member, itemPath)
}

func (s *Server) listItemPaths() ([]dbus.ObjectPath, *dbus.Error) {
	if err := s.syncItems(); err != nil {
		return nil, errFailed(err.Error())
	}
	s.mu.Lock()
	paths := make([]dbus.ObjectPath, 0, len(s.itemPaths))
	for p := range s.itemPaths {
		paths = append(paths, p)
	}
	s.mu.Unlock()
	sort.Slice(paths, func(i, j int) bool { return paths[i] < paths[j] })
	return paths, nil
}

// D-Bus exported object wrappers.

type introspectObj string

func (x introspectObj) Introspect() (string, *dbus.Error) {
	return string(x), nil
}

type serviceObj struct{ srv *Server }

func (o *serviceObj) OpenSession(algorithm string, input dbus.Variant, sender dbus.Sender) (dbus.Variant, dbus.ObjectPath, *dbus.Error) {
	return o.srv.openSession(algorithm, input, sender)
}

func (o *serviceObj) CreateCollection(props map[string]dbus.Variant, alias string) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if alias == "default" || alias == "" {
		return CollectionPath, EmptyPromptPath, nil
	}
	return "", "", errNotSupported("besa provides a single default collection")
}

func (o *serviceObj) SearchItems(attrs map[string]string) ([]dbus.ObjectPath, []dbus.ObjectPath, *dbus.Error) {
	return o.srv.searchItems(attrs)
}

func (o *serviceObj) Unlock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	if err := o.srv.syncItems(); err != nil {
		return nil, "", errFailed(err.Error())
	}
	var out []dbus.ObjectPath
	for _, p := range objects {
		if p == CollectionPath || p == DefaultAliasPath {
			out = append(out, p)
			continue
		}
		if _, ok := o.srv.nameForItemPath(p); ok {
			out = append(out, p)
		}
	}
	if out == nil {
		out = []dbus.ObjectPath{}
	}
	return out, EmptyPromptPath, nil
}

func (o *serviceObj) Lock(objects []dbus.ObjectPath) ([]dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return []dbus.ObjectPath{}, EmptyPromptPath, nil
}

func (o *serviceObj) GetSecrets(items []dbus.ObjectPath, session dbus.ObjectPath, sender dbus.Sender) (map[dbus.ObjectPath]Secret, *dbus.Error) {
	if _, derr := o.srv.lookupSession(session, sender); derr != nil {
		return nil, derr
	}
	out := make(map[dbus.ObjectPath]Secret, len(items))
	for _, p := range items {
		sec, derr := o.srv.getItemSecret(p, session, sender)
		if derr != nil {
			return nil, derr
		}
		out[p] = sec
	}
	return out, nil
}

func (o *serviceObj) ReadAlias(name string) (dbus.ObjectPath, *dbus.Error) {
	if name == "default" {
		return CollectionPath, nil
	}
	return EmptyPromptPath, nil
}

func (o *serviceObj) SetAlias(name string, collection dbus.ObjectPath) *dbus.Error {
	if name == "default" && (collection == CollectionPath || collection == DefaultAliasPath) {
		return nil
	}
	return errNotSupported("only the default collection alias is supported")
}

func (o *serviceObj) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	if iface != ServiceIface && iface != "" {
		return dbus.Variant{}, errInvalidArgs("unknown interface")
	}
	if prop == "Collections" {
		return dbus.MakeVariant([]dbus.ObjectPath{CollectionPath}), nil
	}
	return dbus.Variant{}, errInvalidArgs("unknown property " + prop)
}

func (o *serviceObj) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != ServiceIface && iface != "" {
		return nil, errInvalidArgs("unknown interface")
	}
	return map[string]dbus.Variant{
		"Collections": dbus.MakeVariant([]dbus.ObjectPath{CollectionPath}),
	}, nil
}

func (o *serviceObj) Set(iface, prop string, val dbus.Variant) *dbus.Error {
	return errNotSupported("service properties are read-only")
}

type collectionObj struct{ srv *Server }

func (o *collectionObj) Delete() (dbus.ObjectPath, *dbus.Error) {
	return "", errNotSupported("cannot delete the default collection")
}

func (o *collectionObj) SearchItems(attrs map[string]string) ([]dbus.ObjectPath, *dbus.Error) {
	unlocked, _, derr := o.srv.searchItems(attrs)
	return unlocked, derr
}

func (o *collectionObj) CreateItem(props map[string]dbus.Variant, secret Secret, replace bool, sender dbus.Sender) (dbus.ObjectPath, dbus.ObjectPath, *dbus.Error) {
	return o.srv.createItem(props, secret, replace, sender)
}

func (o *collectionObj) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	all, derr := o.GetAll(iface)
	if derr != nil {
		return dbus.Variant{}, derr
	}
	v, ok := all[prop]
	if !ok {
		return dbus.Variant{}, errInvalidArgs("unknown property " + prop)
	}
	return v, nil
}

func (o *collectionObj) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != CollectionIface && iface != "" {
		return nil, errInvalidArgs("unknown interface")
	}
	items, derr := o.srv.listItemPaths()
	if derr != nil {
		return nil, derr
	}
	o.srv.mu.Lock()
	label := o.srv.label
	created := o.srv.createdAt
	o.srv.mu.Unlock()
	return map[string]dbus.Variant{
		"Items":    dbus.MakeVariant(items),
		"Label":    dbus.MakeVariant(label),
		"Locked":   dbus.MakeVariant(false),
		"Created":  dbus.MakeVariant(created),
		"Modified": dbus.MakeVariant(uint64(time.Now().UTC().Unix())),
	}, nil
}

func (o *collectionObj) Set(iface, prop string, val dbus.Variant) *dbus.Error {
	if iface != CollectionIface && iface != "" {
		return errInvalidArgs("unknown interface")
	}
	if prop != "Label" {
		return errNotSupported("property is read-only")
	}
	sVal, ok := val.Value().(string)
	if !ok {
		return errInvalidArgs("Label must be a string")
	}
	o.srv.mu.Lock()
	o.srv.label = sVal
	o.srv.mu.Unlock()
	return nil
}

type itemObj struct {
	srv  *Server
	path dbus.ObjectPath
}

func (o *itemObj) Delete() (dbus.ObjectPath, *dbus.Error) {
	return o.srv.deleteItem(o.path)
}

func (o *itemObj) GetSecret(session dbus.ObjectPath, sender dbus.Sender) (Secret, *dbus.Error) {
	return o.srv.getItemSecret(o.path, session, sender)
}

func (o *itemObj) SetSecret(secret Secret, sender dbus.Sender) *dbus.Error {
	return o.srv.setItemSecret(o.path, secret, sender)
}

func (o *itemObj) Get(iface, prop string) (dbus.Variant, *dbus.Error) {
	all, derr := o.GetAll(iface)
	if derr != nil {
		return dbus.Variant{}, derr
	}
	v, ok := all[prop]
	if !ok {
		return dbus.Variant{}, errInvalidArgs("unknown property " + prop)
	}
	return v, nil
}

func (o *itemObj) GetAll(iface string) (map[string]dbus.Variant, *dbus.Error) {
	if iface != ItemIface && iface != "" {
		return nil, errInvalidArgs("unknown interface")
	}
	name, ok := o.srv.nameForItemPath(o.path)
	if !ok {
		return nil, errNoSuchObject("item does not exist")
	}
	rec, err := o.srv.cfg.Vault.GetPassword(name)
	if err != nil {
		return nil, errNoSuchObject(err.Error())
	}
	harden.Zero(rec.Password)
	return map[string]dbus.Variant{
		"Locked":     dbus.MakeVariant(false),
		"Attributes": dbus.MakeVariant(effectiveAttributes(rec)),
		"Label":      dbus.MakeVariant(rec.Name),
		"Created":    dbus.MakeVariant(uint64(rec.CreatedAt.Unix())),
		"Modified":   dbus.MakeVariant(uint64(rec.UpdatedAt.Unix())),
	}, nil
}

func (o *itemObj) Set(iface, prop string, val dbus.Variant) *dbus.Error {
	if iface != ItemIface && iface != "" {
		return errInvalidArgs("unknown interface")
	}
	name, ok := o.srv.nameForItemPath(o.path)
	if !ok {
		return errNoSuchObject("item does not exist")
	}
	switch prop {
	case "Attributes":
		m, ok := val.Value().(map[string]string)
		if !ok {
			return errInvalidArgs("Attributes must be a{ss}")
		}
		if _, err := o.srv.cfg.Vault.UpdatePassword(name, func(r *vault.PasswordRecord) error {
			r.Attributes = maps.Clone(m)
			return nil
		}); err != nil {
			return errFailed(err.Error())
		}
		o.srv.emitCollectionSignal("ItemChanged", o.path)
		return nil
	case "Label":
		newLabel, ok := val.Value().(string)
		if !ok || strings.TrimSpace(newLabel) == "" {
			return errInvalidArgs("Label must be a non-empty string")
		}
		if _, err := o.srv.cfg.Vault.UpdatePassword(name, func(r *vault.PasswordRecord) error {
			r.Name = strings.TrimSpace(newLabel)
			return nil
		}); err != nil {
			return errFailed(err.Error())
		}
		_ = o.srv.syncItems()
		o.srv.emitCollectionSignal("ItemChanged", itemPathForName(strings.TrimSpace(newLabel)))
		return nil
	default:
		return errNotSupported("property is read-only")
	}
}

type sessionObj struct {
	srv  *Server
	path dbus.ObjectPath
}

func (o *sessionObj) Close(sender dbus.Sender) *dbus.Error {
	return o.srv.closeSession(o.path, sender)
}
