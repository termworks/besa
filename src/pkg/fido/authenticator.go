package fido

import (
	"context"
	"crypto/ecdsa"
	"encoding/binary"
	"errors"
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

func (a *Authenticator) requestConsent(ctx context.Context, rpID, title, affirmative, reason string) byte {
	if ctx.Err() != nil {
		return StatusKeepaliveCancel
	}
	if a.consentIsFingerprint() {
		return a.verifyUserFor(ctx, rpID, reason)
	}
	choice, err := ui.ConfirmWithContext(ctx, a.Approver, title, []string{affirmative, "Cancel"})
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		a.log("approval cancelled: %s", reason)
		return StatusKeepaliveCancel
	}
	if err != nil {
		a.log("could not ask for approval: %v", err)
		return StatusOperationDenied
	}
	if choice != affirmative {
		a.log("declined by user: %s", reason)
		return StatusOperationDenied
	}
	return a.verifyUserFor(ctx, rpID, reason)
}

func (a *Authenticator) verifyUserFor(ctx context.Context, rpID, reason string) byte {
	if ctx.Err() != nil {
		return StatusKeepaliveCancel
	}
	if a.Verifier == nil {
		return StatusOK
	}
	if rpID != "" && a.recentlyVerified(rpID) {
		a.log("reusing the scan from moments ago for %s", rpID)
		return StatusOK
	}
	ok, err := auth.VerifyWithContext(ctx, a.Verifier, reason)
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		a.log("user verification cancelled: %s", reason)
		return StatusKeepaliveCancel
	}
	if err != nil {
		if a.StrictUV {
			a.log("verification unavailable (%v); denying because -uv-strict is set", err)
			ui.Notify("Verification unavailable", "Request denied")
			return StatusOperationDenied
		}
		a.log("verification unavailable (%v); accepting the desktop approval alone", err)
		ui.Notify("Verification unavailable", "Approved on the desktop prompt alone")
		return StatusOK
	}
	if !ok {
		a.log("user verification did not match")
		ui.Notify("Verification failed", reason)
		return StatusOperationDenied
	}
	if rpID != "" {
		a.markVerified(rpID)
	}
	return StatusOK
}

// Handle decodes one CTAP2 CBOR message and returns the status-prefixed reply.
func (a *Authenticator) Handle(payload []byte) []byte {
	return a.HandleContext(context.Background(), payload)
}

// HandleContext decodes one CTAP2 CBOR message and honors ctx cancellation.
func (a *Authenticator) HandleContext(ctx context.Context, payload []byte) []byte {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctx.Err() != nil {
		return []byte{StatusKeepaliveCancel}
	}
	if len(payload) == 0 {
		return []byte{StatusInvalidLength}
	}
	cmd, body := payload[0], payload[1:]

	switch cmd {
	case CtapGetInfo:
		return a.getInfo()
	case CtapMakeCredential:
		return a.makeCredential(ctx, body)
	case CtapGetAssertion:
		return a.getAssertion(ctx, body)
	case CtapSelection:
		return a.selection(ctx)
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

func (a *Authenticator) promptUseBesa(ctx context.Context) byte {
	if ctx.Err() != nil {
		return StatusKeepaliveCancel
	}
	choice, err := ui.ConfirmWithContext(ctx, a.Approver, "Use Besa for this site?", []string{"Use Besa", "Cancel"})
	if ctx.Err() != nil || errors.Is(err, context.Canceled) {
		a.log("selection: cancelled")
		return StatusKeepaliveCancel
	}
	if err != nil {
		a.log("selection: prompt failed: %v", err)
		return StatusOperationDenied
	}
	if choice != "Use Besa" {
		a.log("selection: declined")
		return StatusOperationDenied
	}
	if ctx.Err() != nil {
		a.log("selection: cancelled after click; discarding")
		return StatusKeepaliveCancel
	}
	a.log("selection: accepted (Use Besa)")
	return StatusOK
}

func (a *Authenticator) selection(ctx context.Context) []byte {
	a.log("selection: CTAP2 authenticatorSelection -> prompting \"Use Besa\"")
	return []byte{a.promptUseBesa(ctx)}
}

func hasEmptyPinAuth(req makeCredentialRequest) bool {
	return req.PinUvAuthParam != nil && len(*req.PinUvAuthParam) == 0
}

func isSelectionProbe(req makeCredentialRequest) bool {
	if hasEmptyPinAuth(req) {
		return true
	}
	if strings.EqualFold(req.RP.ID, "make.me.blink") || strings.EqualFold(req.RP.ID, ".dummy") {
		return true
	}
	if req.RP.ID != "" && !vault.IsPlausibleRPID(req.RP.ID) {
		return true
	}
	if len(req.PubKeyCredParams) == 0 {
		return true
	}
	return false
}

func (a *Authenticator) makeCredential(ctx context.Context, body []byte) []byte {
	var req makeCredentialRequest
	if err := ctapDecMode.Unmarshal(body, &req); err != nil {
		a.log("makeCredential: malformed request: %v", err)
		return []byte{StatusInvalidParameter}
	}
	if len(req.ClientDataHash) != 32 {
		return []byte{StatusInvalidParameter}
	}
	if isSelectionProbe(req) {
		emptyPinAuth := hasEmptyPinAuth(req)
		a.log("makeCredential: FIDO 2.0 selection probe (rp=%q emptyPinAuth=%v params=%d) -> prompting \"Use Besa\"",
			req.RP.ID, emptyPinAuth, len(req.PubKeyCredParams))
		if status := a.promptUseBesa(ctx); status != StatusOK {
			return []byte{status}
		}
		if emptyPinAuth {
			a.log("makeCredential: selection probe accepted -> returning PIN_NOT_SET (0x35), no passkey created")
			return []byte{StatusPinNotSet}
		}
		a.log("makeCredential: selection probe accepted -> returning UNSUPPORTED_ALGO (0x26), no passkey created")
		return []byte{StatusUnsupportedAlgo}
	}
	if req.RP.ID == "" {
		return []byte{StatusInvalidParameter}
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
		if status := a.requestConsent(ctx, req.RP.ID, title, "Create passkey", reason); status != StatusOK {
			return []byte{status}
		}
	}
	if ctx.Err() != nil {
		return []byte{StatusKeepaliveCancel}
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

func (a *Authenticator) getAssertion(ctx context.Context, body []byte) []byte {
	var req GetAssertionRequest
	if err := ctapDecMode.Unmarshal(body, &req); err != nil {
		a.log("getAssertion: malformed request: %v", err)
		return []byte{StatusInvalidParameter}
	}
	if req.RPID == "" || len(req.ClientDataHash) != 32 {
		return []byte{StatusInvalidParameter}
	}

	up := true
	if v, ok := req.Options["up"]; ok {
		up = v
	}

	matches := a.Vault.FindForRP(req.RPID, req.AllowList)
	a.log("getAssertion: lookup rp=%s up=%v allowList=%d matches=%d", req.RPID, up, len(req.AllowList), len(matches))
	if len(matches) == 0 {
		a.log("getAssertion: no credential for %s -> NO_CREDENTIALS (0x2e)", req.RPID)
		return []byte{StatusNoCredentials}
	}

	if !up {
		chosen := matches[0]
		if chosen.Level != vault.LevelTPMOnly {
			a.log("getAssertion: silent lookup rp=%s matched protected level-%d credential -> UNSUPPORTED_OPTION (0x2b)", req.RPID, chosen.Level)
			return []byte{StatusUnsupportedOption}
		}
		signedCred, authData, sig, err := a.Vault.SignAssertionSilent(req.RPID, chosen.ID, req.AllowList, req.ClientDataHash)
		if err != nil {
			a.log("getAssertion: silent lookup failed for %s: %v", req.RPID, err)
			return []byte{StatusNoCredentials}
		}
		resp := GetAssertionResponse{
			Credential: vault.CredentialDescriptor{Type: "public-key", ID: signedCred.ID},
			AuthData:   authData,
			Signature:  sig,
		}
		out, err := ctapEncMode.Marshal(resp)
		if err != nil {
			a.log("getAssertion: silent encode failed: %v", err)
			return []byte{StatusOther}
		}
		a.log("getAssertion: silent lookup rp=%s -> OK (credential %s)", req.RPID, vault.CredIDPrefix(signedCred.ID))
		return append([]byte{StatusOK}, out...)
	}

	chosen := matches[0]
	if len(matches) > 1 {
		picker := newAccountPicker(matches)
		choice, err := ui.ConfirmWithContext(ctx, a.Approver, fmt.Sprintf("Sign in to %s as:", req.RPID), picker.rows())
		if ctx.Err() != nil || errors.Is(err, context.Canceled) {
			a.log("getAssertion: account picker cancelled for %s", req.RPID)
			return []byte{StatusKeepaliveCancel}
		}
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
			if status := a.verifyUserFor(ctx, req.RPID, fmt.Sprintf("Sign in to %s as %s", req.RPID, picker.items[idx].label)); status != StatusOK {
				return []byte{status}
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
			choice, err := ui.ConfirmWithContext(ctx, a.Approver, title, []string{"Sign in", "Cancel"})
			if ctx.Err() != nil || errors.Is(err, context.Canceled) {
				a.log("getAssertion: prompt cancelled for %s", req.RPID)
				return []byte{StatusKeepaliveCancel}
			}
			if err != nil || choice != "Sign in" {
				return []byte{StatusOperationDenied}
			}
		} else {
			if status := a.requestConsent(ctx, req.RPID, title, "Sign in", reason); status != StatusOK {
				return []byte{status}
			}
		}
	}
	if ctx.Err() != nil {
		return []byte{StatusKeepaliveCancel}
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
