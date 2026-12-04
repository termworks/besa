package fido

import (
	"crypto/ecdsa"
	"encoding/binary"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/termworks/besa/src/pkg/auth"
	"github.com/termworks/besa/src/pkg/harden"
	"github.com/termworks/besa/src/pkg/ui"
	"github.com/termworks/besa/src/pkg/vault"
)

// Authenticator handles CTAP2 commands backed by a passkey vault.
type Authenticator struct {
	Vault              *vault.Vault
	Approver           ui.Approver
	Verifier           auth.Verifier
	StrictUV           bool
	FingerprintConsent bool
	DefaultLevel       uint8
	EntryPassPrompt    func(reason string) ([]byte, error)
	UVGrace            time.Duration
	AAGUID             [16]byte
	Logf               func(string, ...any)

	graceMu   sync.Mutex
	graceRP   string
	graceTime time.Time
}

func (a *Authenticator) log(format string, args ...any) {
	if a.Logf != nil {
		a.Logf(format, args...)
	}
}

func (a *Authenticator) recentlyVerified(rpID string) bool {
	if a.UVGrace <= 0 {
		return false
	}
	a.graceMu.Lock()
	defer a.graceMu.Unlock()
	return a.graceRP == rpID && time.Since(a.graceTime) < a.UVGrace
}

func (a *Authenticator) markVerified(rpID string) {
	a.graceMu.Lock()
	defer a.graceMu.Unlock()
	a.graceRP, a.graceTime = rpID, time.Now()
}

func (a *Authenticator) consentIsFingerprint() bool {
	return a.FingerprintConsent && a.Verifier != nil
}

func (a *Authenticator) requestConsent(rpID, title, affirmative, reason string) bool {
	if a.consentIsFingerprint() {
		return a.verifyUserFor(rpID, reason)
	}
	choice, err := a.Approver.Confirm(title, []string{affirmative, "Cancel"})
	if err != nil {
		a.log("could not ask for approval: %v", err)
		return false
	}
	if choice != affirmative {
		a.log("declined by user: %s", reason)
		return false
	}
	return a.verifyUserFor(rpID, reason)
}

func (a *Authenticator) verifyUserFor(rpID, reason string) bool {
	if a.Verifier == nil {
		return true
	}
	if rpID != "" && a.recentlyVerified(rpID) {
		a.log("reusing the scan from moments ago for %s", rpID)
		return true
	}
	ok, err := a.Verifier.Verify(reason)
	if err != nil {
		if a.StrictUV {
			a.log("verification unavailable (%v); denying because -uv-strict is set", err)
			ui.Notify("Verification unavailable", "Request denied")
			return false
		}
		a.log("verification unavailable (%v); accepting the desktop approval alone", err)
		ui.Notify("Verification unavailable", "Approved on the desktop prompt alone")
		return true
	}
	if !ok {
		a.log("user verification did not match")
		ui.Notify("Verification failed", reason)
		return false
	}
	if rpID != "" {
		a.markVerified(rpID)
	}
	return true
}

// Handle decodes one CTAP2 CBOR message and returns the status-prefixed reply.
func (a *Authenticator) Handle(payload []byte) []byte {
	if len(payload) == 0 {
		return []byte{StatusInvalidLength}
	}
	cmd, body := payload[0], payload[1:]

	switch cmd {
	case CtapGetInfo:
		return a.getInfo()
	case CtapMakeCredential:
		return a.makeCredential(body)
	case CtapGetAssertion:
		return a.getAssertion(body)
	case CtapSelection:
		return a.selection()
	case CtapReset:
		a.log("refusing authenticatorReset")
		return []byte{StatusOperationDenied}
	default:
		a.log("unimplemented CTAP2 command 0x%02x", cmd)
		return []byte{StatusNotAllowed}
	}
}

func (a *Authenticator) getInfo() []byte {
	info := authenticatorInfo{
		Versions: []string{"FIDO_2_0"},
		AAGUID:   a.AAGUID[:],
		Options: map[string]bool{
			"rk":   true,
			"up":   true,
			"uv":   true,
			"plat": false,
		},
		MaxMsgSize: 1200,
	}
	body, err := ctapEncMode.Marshal(info)
	if err != nil {
		a.log("getInfo encode failed: %v", err)
		return []byte{StatusOther}
	}
	return append([]byte{StatusOK}, body...)
}

func (a *Authenticator) selection() []byte {
	choice, err := a.Approver.Confirm("Use Besa for this site?", []string{"Use it", "Cancel"})
	if err != nil || choice != "Use it" {
		return []byte{StatusOperationDenied}
	}
	return []byte{StatusOK}
}

func (a *Authenticator) makeCredential(body []byte) []byte {
	var req makeCredentialRequest
	if err := ctapDecMode.Unmarshal(body, &req); err != nil {
		a.log("makeCredential: malformed request: %v", err)
		return []byte{StatusInvalidParameter}
	}
	if req.RP.ID == "" || len(req.ClientDataHash) != 32 {
		return []byte{StatusInvalidParameter}
	}
	if !vault.IsPlausibleRPID(req.RP.ID) {
		a.log("makeCredential: refusing throwaway registration for %q", req.RP.ID)
		return []byte{StatusUnsupportedAlgo}
	}
	if !supportsES256(req.PubKeyCredParams) {
		a.log("makeCredential: RP %q did not offer ES256", req.RP.ID)
		return []byte{StatusUnsupportedAlgo}
	}
	if a.Vault.HasCredentialFor(req.RP.ID, req.ExcludeList) {
		a.log("makeCredential: %s already has a credential in the exclude list", req.RP.ID)
		return []byte{StatusCredentialExcluded}
	}

	label := sanitizePickerField(displayName(req.User))
	title := fmt.Sprintf("Create a passkey for %s?", req.RP.ID)
	if label != "" {
		title = fmt.Sprintf("Create a passkey for %s as %s?", req.RP.ID, label)
	}
	reason := fmt.Sprintf("Create a passkey for %s", req.RP.ID)
	if label != "" {
		reason = fmt.Sprintf("Create a passkey for %s as %s", req.RP.ID, label)
	}
	if a.DefaultLevel >= vault.LevelTPMPAM || !a.consentIsFingerprint() {
		if !a.requestConsent(req.RP.ID, title, "Create passkey", reason) {
			return []byte{StatusOperationDenied}
		}
	}

	cred, priv, excluded, err := a.Vault.AddCredentialWithLevel(req.RP, req.User, req.ExcludeList, a.DefaultLevel)
	if excluded {
		a.log("makeCredential: %s already has a credential in the exclude list", req.RP.ID)
		return []byte{StatusCredentialExcluded}
	}
	if err != nil {
		a.log("makeCredential: vault write failed: %v", err)
		return []byte{StatusOther}
	}

	attested, err := a.attestedCredentialData(cred.ID, priv)
	if err != nil {
		a.log("makeCredential: encoding public key failed: %v", err)
		return []byte{StatusOther}
	}

	flags := byte(vault.FlagUserPresent | vault.FlagUserVerified | vault.FlagAttestedData)
	authData := vault.BuildAuthData(req.RP.ID, flags, 0, attested)

	resp := makeCredentialResponse{
		Fmt:      "none",
		AuthData: authData,
		AttStmt:  map[string]any{},
	}
	out, err := ctapEncMode.Marshal(resp)
	if err != nil {
		a.log("makeCredential: encode failed: %v", err)
		return []byte{StatusOther}
	}

	a.log("registered passkey for %s (%s), credential %x", req.RP.ID, label, cred.ID[:8])
	ui.Notify("Passkey created", fmt.Sprintf("%s (%s)", req.RP.ID, label))
	return append([]byte{StatusOK}, out...)
}

func (a *Authenticator) getAssertion(body []byte) []byte {
	var req GetAssertionRequest
	if err := ctapDecMode.Unmarshal(body, &req); err != nil {
		a.log("getAssertion: malformed request: %v", err)
		return []byte{StatusInvalidParameter}
	}
	if req.RPID == "" || len(req.ClientDataHash) != 32 {
		return []byte{StatusInvalidParameter}
	}

	matches := a.Vault.FindForRP(req.RPID, req.AllowList)
	if len(matches) == 0 {
		a.log("getAssertion: no credential for %s", req.RPID)
		return []byte{StatusNoCredentials}
	}

	chosen := matches[0]
	if len(matches) > 1 {
		picker := newAccountPicker(matches)
		choice, err := a.Approver.Confirm(fmt.Sprintf("Sign in to %s as:", req.RPID), picker.rows())
		if err != nil || choice == "" {
			a.log("getAssertion: declined or timed out for %s", req.RPID)
			return []byte{StatusOperationDenied}
		}
		idx := picker.match(choice)
		if idx < 0 {
			a.log("getAssertion: picker result %q did not identify a credential for %s", choice, req.RPID)
			return []byte{StatusOperationDenied}
		}
		chosen = picker.items[idx].cred
		if chosen.Level >= vault.LevelTPMPAM {
			if !a.verifyUserFor(req.RPID, fmt.Sprintf("Sign in to %s as %s", req.RPID, picker.items[idx].label)) {
				return []byte{StatusOperationDenied}
			}
		}
	} else {
		label := sanitizePickerField(displayName(vault.UserEntity{Name: chosen.UserName, DisplayName: chosen.UserDisplay}))
		title := fmt.Sprintf("Sign in to %s?", req.RPID)
		if label != "" {
			title = fmt.Sprintf("Sign in to %s as %s?", req.RPID, label)
		}
		reason := fmt.Sprintf("Sign in to %s", req.RPID)
		if label != "" {
			reason = fmt.Sprintf("Sign in to %s as %s", req.RPID, label)
		}
		if chosen.Level == vault.LevelTPMOnly && a.consentIsFingerprint() {
		} else if chosen.Level == vault.LevelTPMOnly {
			choice, err := a.Approver.Confirm(title, []string{"Sign in", "Cancel"})
			if err != nil || choice != "Sign in" {
				return []byte{StatusOperationDenied}
			}
		} else {
			if !a.requestConsent(req.RPID, title, "Sign in", reason) {
				return []byte{StatusOperationDenied}
			}
		}
	}

	var entryPass []byte
	if chosen.Level == vault.LevelTPMPAMPhrase {
		if a.EntryPassPrompt == nil {
			a.log("getAssertion: level-2 passkey for %s requires passphrase prompt (unavailable in headless mode)", req.RPID)
			return []byte{StatusOperationDenied}
		}
		p, err := a.EntryPassPrompt(fmt.Sprintf("Passphrase for %s", req.RPID))
		if err != nil {
			a.log("getAssertion: level-2 passphrase failed for %s: %v", req.RPID, err)
			return []byte{StatusOperationDenied}
		}
		entryPass = p
		defer harden.Zero(entryPass)
	} else if chosen.Level == vault.LevelYubiKey {
		a.log("getAssertion: level-3 YubiKey-only passkey for %s cannot be signed headlessly without YubiKey identity", req.RPID)
		return []byte{StatusOperationDenied}
	}

	chosen, count, authData, sig, err := a.Vault.SignAssertionTxWithKey(req.RPID, chosen.ID, req.AllowList, req.ClientDataHash, entryPass)
	if err != nil {
		if strings.Contains(err.Error(), "no longer present") {
			a.log("getAssertion: credential disappeared before signing for %s", req.RPID)
			return []byte{StatusNoCredentials}
		}
		a.log("getAssertion: %v", err)
		return []byte{StatusOther}
	}

	resp := GetAssertionResponse{
		Credential: vault.CredentialDescriptor{Type: "public-key", ID: chosen.ID},
		AuthData:   authData,
		Signature:  sig,
		User: &vault.UserEntity{
			ID:          chosen.UserID,
			Name:        chosen.UserName,
			DisplayName: chosen.UserDisplay,
		},
	}
	out, err := ctapEncMode.Marshal(resp)
	if err != nil {
		a.log("getAssertion: encode failed: %v", err)
		return []byte{StatusOther}
	}

	a.log("signed assertion for %s (%s, credential %s), counter now %d",
		req.RPID, sanitizePickerField(chosen.UserName), vault.CredIDPrefix(chosen.ID), count)
	return append([]byte{StatusOK}, out...)
}

func (a *Authenticator) attestedCredentialData(credID []byte, priv *ecdsa.PrivateKey) ([]byte, error) {
	pub := priv.PublicKey
	key := coseKey{
		Kty: 2,
		Alg: algES256,
		Crv: 1,
		X:   pub.X.FillBytes(make([]byte, 32)),
		Y:   pub.Y.FillBytes(make([]byte, 32)),
	}
	coseBytes, err := ctapEncMode.Marshal(key)
	if err != nil {
		return nil, err
	}

	out := make([]byte, 0, 16+2+len(credID)+len(coseBytes))
	out = append(out, a.AAGUID[:]...)
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(credID)))
	out = append(out, l[:]...)
	out = append(out, credID...)
	out = append(out, coseBytes...)
	return out, nil
}

func supportsES256(params []pubKeyCredParam) bool {
	for _, p := range params {
		if p.Type == "public-key" && p.Alg == algES256 {
			return true
		}
	}
	return false
}

func displayName(u vault.UserEntity) string {
	if u.Name != "" {
		return u.Name
	}
	if u.DisplayName != "" {
		return u.DisplayName
	}
	if s := strings.TrimSpace(string(u.ID)); s != "" && isPrintable(s) {
		return s
	}
	return "this account"
}

func isPrintable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if !unicode.IsPrint(r) {
			return false
		}
	}
	return true
}

func sanitizePickerField(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsSpace(r):
			b.WriteRune(' ')
		case unicode.Is(unicode.Cf, r), !unicode.IsPrint(r):
		default:
			b.WriteRune(r)
		}
	}
	return strings.Join(strings.Fields(b.String()), " ")
}

type accountPickerItem struct {
	cred    vault.StoredCredential
	name    string
	label   string
	id      string
	subtext string
	row     string
	key     string
}

const maxPickerNameRunes = 40

type accountPicker struct {
	items []accountPickerItem
}

func newAccountPicker(matches []vault.StoredCredential) accountPicker {
	names := make([]string, len(matches))
	labels := make([]string, len(matches))
	counts := make(map[string]int, len(matches))
	for i, c := range matches {
		names[i] = displayName(vault.UserEntity{Name: c.UserName, DisplayName: c.UserDisplay})
		labels[i] = ui.Truncate(sanitizePickerField(names[i]), maxPickerNameRunes)
		if labels[i] == "" {
			labels[i] = "this account"
		}
		counts[labels[i]]++
	}

	items := make([]accountPickerItem, len(matches))
	for i, c := range matches {
		id := vault.CredIDPrefix(c.ID)
		label := labels[i]
		var date string
		if !c.CreatedAt.IsZero() {
			date = c.CreatedAt.Local().Format("2006-01-02")
		}
		subtext := id
		if date != "" {
			subtext = id + " · " + date
		}
		if counts[label] > 1 {
			label = label + " · " + id
			subtext = date
		}
		key := label
		if subtext != "" {
			key += "\t" + subtext
		}
		items[i] = accountPickerItem{
			cred:    c,
			name:    names[i],
			label:   label,
			id:      id,
			subtext: subtext,
			row:     "\t" + label + "\t" + subtext,
			key:     key,
		}
	}
	return accountPicker{items: items}
}

func (p accountPicker) rows() []string {
	out := make([]string, len(p.items))
	for i, it := range p.items {
		out[i] = it.row
	}
	return out
}

func (p accountPicker) match(choice string) int {
	choice = strings.TrimSpace(choice)
	if choice == "" {
		return -1
	}
	found := -1
	for i, it := range p.items {
		if choice == it.key || choice == strings.TrimSpace(it.row) {
			if found >= 0 {
				return -1
			}
			found = i
		}
	}
	if found >= 0 {
		return found
	}
	if i := p.matchByCredID(choice); i >= 0 {
		return i
	}
	for i, it := range p.items {
		if choice == it.label {
			if found >= 0 {
				return -1
			}
			found = i
		}
	}
	return found
}

func (p accountPicker) matchByCredID(choice string) int {
	token := choice
	if i := strings.LastIndexByte(choice, '\t'); i >= 0 {
		token = choice[i+1:]
	}
	if i := strings.Index(token, " · "); i >= 0 {
		token = token[:i]
	}
	token = strings.TrimSpace(token)
	if token == "" {
		return -1
	}
	found := -1
	for i, it := range p.items {
		if it.id != "" && it.id == token {
			if found >= 0 {
				return -1
			}
			found = i
		}
	}
	return found
}
