package fido

import (
	"context"
	"encoding/binary"
	"fmt"
	"math/rand"
	"sync"
	"sync/atomic"
	"time"
)

const (
	packetSize  = 64
	initDataLen = packetSize - 7
	contDataLen = packetSize - 5

	maxMessageSize = initDataLen + 128*contDataLen

	broadcastCID = 0xFFFFFFFF

	cmdPing      = 0x01
	cmdMsg       = 0x03
	cmdInit      = 0x06
	cmdWink      = 0x08
	cmdCBOR      = 0x10
	cmdCancel    = 0x11
	cmdKeepalive = 0x3B
	cmdError     = 0x3F

	capCBOR = 0x04
	capNMSG = 0x08

	errInvalidCmd  = 0x01
	errInvalidLen  = 0x03
	errInvalidSeq  = 0x04
	errChannelBusy = 0x06
	errOther       = 0x7F

	statusProcessing = 0x01
	statusUPNeeded   = 0x02

	keepaliveInterval = 100 * time.Millisecond
	cancelReplyGrace  = 250 * time.Millisecond
)

// HIDSink sends 64-byte device-to-host HID reports.
type HIDSink interface {
	SendInput(report []byte) error
}

type assembly struct {
	cmd     byte
	total   int
	payload []byte
	nextSeq byte
}

type inFlight struct {
	cid         uint32
	cborCmd     byte
	ctx         context.Context
	cancel      context.CancelFunc
	silentAbort atomic.Bool
	done        chan struct{}
}

// CtapHID implements CTAPHID framing, message reassembly, and cancellable CBOR dispatch.
type CtapHID struct {
	dev       HIDSink
	pending   map[uint32]*assembly
	nextCID   uint32
	onCBORCtx func(ctx context.Context, payload []byte) []byte
	async     bool
	logf      func(format string, args ...any)

	stateMu sync.Mutex
	active  *inFlight

	writeMu sync.Mutex
}

// NewCtapHID constructs a synchronous CTAPHID framing layer writing replies to dev.
func NewCtapHID(dev HIDSink, onCBOR func([]byte) []byte, logf func(string, ...any)) *CtapHID {
	var fn func(context.Context, []byte) []byte
	if onCBOR != nil {
		fn = func(_ context.Context, payload []byte) []byte { return onCBOR(payload) }
	}
	return newCtapHID(dev, fn, false, logf)
}

// NewCtapHIDContext constructs an async CTAPHID layer that honors CTAPHID_CANCEL immediately.
func NewCtapHIDContext(dev HIDSink, onCBOR func(context.Context, []byte) []byte, logf func(string, ...any)) *CtapHID {
	return newCtapHID(dev, onCBOR, true, logf)
}

func newCtapHID(dev HIDSink, onCBOR func(context.Context, []byte) []byte, async bool, logf func(string, ...any)) *CtapHID {
	if logf == nil {
		logf = func(string, ...any) {}
	}
	if onCBOR == nil {
		onCBOR = func(context.Context, []byte) []byte { return []byte{StatusNotAllowed} }
	}
	return &CtapHID{
		dev:       dev,
		pending:   make(map[uint32]*assembly),
		nextCID:   rand.Uint32() | 1,
		onCBORCtx: onCBOR,
		async:     async,
		logf:      logf,
	}
}

// CancelAll cancels any active in-flight CBOR transaction without sending a reply.
func (c *CtapHID) CancelAll() {
	c.stateMu.Lock()
	tx := c.active
	c.stateMu.Unlock()
	if tx == nil {
		return
	}
	c.logf("cancelling active %s on %08x", describeCBORCommand(tx.cborCmd), tx.cid)
	tx.silentAbort.Store(true)
	tx.cancel()
	select {
	case <-tx.done:
	case <-time.After(cancelReplyGrace):
	}
}

// Wait blocks until any active async CBOR transaction completes.
func (c *CtapHID) Wait() {
	c.stateMu.Lock()
	tx := c.active
	c.stateMu.Unlock()
	if tx != nil {
		<-tx.done
	}
}

// HandlePacket consumes one 64-byte host-to-device CTAPHID packet.
func (c *CtapHID) HandlePacket(p []byte) {
	if len(p) < 5 {
		c.logf("runt packet (%d bytes), ignoring", len(p))
		return
	}
	if len(p) < packetSize {
		padded := make([]byte, packetSize)
		copy(padded, p)
		p = padded
	}

	cid := binary.BigEndian.Uint32(p[0:4])

	if p[4]&0x80 != 0 {
		cmd := p[4] & 0x7F
		bcnt := int(binary.BigEndian.Uint16(p[5:7]))

		if cmd == cmdInit {
			delete(c.pending, cid)
			c.abortActiveForCID(cid, true)
			c.handleInit(cid, p[7:7+8])
			return
		}
		if cmd == cmdCancel {
			delete(c.pending, cid)
			c.cancelActiveForCID(cid)
			return
		}
		if bcnt > maxMessageSize {
			c.sendError(cid, errInvalidLen)
			return
		}

		a := &assembly{cmd: cmd, total: bcnt}
		n := bcnt
		if n > initDataLen {
			n = initDataLen
		}
		a.payload = append(a.payload, p[7:7+n]...)
		if len(a.payload) >= bcnt {
			c.dispatch(cid, a)
			return
		}
		c.pending[cid] = a
		return
	}

	a, ok := c.pending[cid]
	if !ok {
		c.logf("continuation for idle channel %08x, ignoring", cid)
		return
	}
	seq := p[4]
	if seq != a.nextSeq {
		c.logf("bad sequence on %08x: got %d want %d", cid, seq, a.nextSeq)
		delete(c.pending, cid)
		c.sendError(cid, errInvalidSeq)
		return
	}
	a.nextSeq++
	remaining := a.total - len(a.payload)
	n := contDataLen
	if n > remaining {
		n = remaining
	}
	a.payload = append(a.payload, p[5:5+n]...)
	if len(a.payload) >= a.total {
		delete(c.pending, cid)
		c.dispatch(cid, a)
	}
}

func (c *CtapHID) cancelActiveForCID(cid uint32) {
	c.stateMu.Lock()
	tx := c.active
	c.stateMu.Unlock()
	if tx == nil || (cid != broadcastCID && tx.cid != cid) {
		c.logf("CTAPHID_CANCEL on %08x (no active transaction)", cid)
		return
	}
	c.logf("CTAPHID_CANCEL on %08x: cancelling active %s", cid, describeCBORCommand(tx.cborCmd))
	tx.cancel()
}

func (c *CtapHID) abortActiveForCID(cid uint32, silent bool) {
	c.stateMu.Lock()
	tx := c.active
	c.stateMu.Unlock()
	if tx == nil || (cid != broadcastCID && tx.cid != cid) {
		return
	}
	if silent {
		tx.silentAbort.Store(true)
	}
	c.logf("CTAPHID_INIT on %08x: aborting active %s", cid, describeCBORCommand(tx.cborCmd))
	tx.cancel()
	select {
	case <-tx.done:
	case <-time.After(cancelReplyGrace):
	}
}

func (c *CtapHID) handleInit(cid uint32, nonce []byte) {
	newCID := cid
	if cid == broadcastCID {
		c.nextCID++
		if c.nextCID == 0 || c.nextCID == broadcastCID {
			c.nextCID = 1
		}
		newCID = c.nextCID
	}
	c.logf("CTAPHID_INIT on %08x -> allocated channel %08x", cid, newCID)

	resp := make([]byte, 17)
	copy(resp[0:8], nonce)
	binary.BigEndian.PutUint32(resp[8:12], newCID)
	resp[12] = 2
	resp[13] = 0
	resp[14] = 1
	resp[15] = 0
	resp[16] = capCBOR | capNMSG
	c.sendMessage(cid, cmdInit, resp)
}

func (c *CtapHID) dispatch(cid uint32, a *assembly) {
	switch a.cmd {
	case cmdPing:
		c.logf("CTAPHID_PING on %08x (%d bytes), echoing", cid, len(a.payload))
		c.sendMessage(cid, cmdPing, a.payload)
	case cmdCBOR:
		if len(a.payload) == 0 {
			c.sendError(cid, errInvalidLen)
			return
		}
		c.startCBOR(cid, a.payload)
	case cmdWink:
		c.logf("CTAPHID_WINK on %08x", cid)
		c.sendMessage(cid, cmdWink, nil)
	case cmdMsg:
		c.logf("CTAPHID_MSG on %08x (legacy U2F), refusing", cid)
		c.sendError(cid, errInvalidCmd)
	default:
		c.logf("unhandled CTAPHID command 0x%02x on %08x", a.cmd, cid)
		c.sendError(cid, errInvalidCmd)
	}
}

func (c *CtapHID) startCBOR(cid uint32, payload []byte) {
	cborCmd := payload[0]
	c.stateMu.Lock()
	if c.active != nil {
		busyCID := c.active.cid
		c.stateMu.Unlock()
		c.logf("CTAPHID_CBOR on %08x (%s): channel %08x busy", cid, describeCBORCommand(cborCmd), busyCID)
		c.sendError(cid, errChannelBusy)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	tx := &inFlight{
		cid:     cid,
		cborCmd: cborCmd,
		ctx:     ctx,
		cancel:  cancel,
		done:    make(chan struct{}),
	}
	c.active = tx
	c.stateMu.Unlock()

	c.logf("CTAPHID_CBOR on %08x: %s (%d bytes)", cid, describeCBORCommand(cborCmd), len(payload))
	reqCopy := append([]byte(nil), payload...)
	if c.async {
		go c.runWithKeepalive(tx, reqCopy)
		return
	}
	c.runWithKeepalive(tx, reqCopy)
}

func (c *CtapHID) runWithKeepalive(tx *inFlight, payload []byte) {
	defer func() {
		tx.cancel()
		c.stateMu.Lock()
		if c.active == tx {
			c.active = nil
		}
		c.stateMu.Unlock()
		close(tx.done)
	}()

	done := make(chan []byte, 1)
	go func() { done <- c.onCBORCtx(tx.ctx, payload) }()

	ticker := time.NewTicker(keepaliveInterval)
	defer ticker.Stop()

	for {
		select {
		case resp := <-done:
			if tx.silentAbort.Load() {
				return
			}
			if tx.ctx.Err() != nil {
				c.logf("CTAPHID_CBOR on %08x (%s): discarding late response after cancel", tx.cid, describeCBORCommand(tx.cborCmd))
				c.sendMessage(tx.cid, cmdCBOR, []byte{StatusKeepaliveCancel})
				return
			}
			c.sendMessage(tx.cid, cmdCBOR, resp)
			return
		case <-tx.ctx.Done():
			ticker.Stop()
			select {
			case <-done:
			case <-time.After(cancelReplyGrace):
			}
			if tx.silentAbort.Load() {
				return
			}
			c.logf("CTAPHID_CBOR on %08x (%s): sending CTAP2_ERR_KEEPALIVE_CANCEL (0x2d)", tx.cid, describeCBORCommand(tx.cborCmd))
			c.sendMessage(tx.cid, cmdCBOR, []byte{StatusKeepaliveCancel})
			return
		case <-ticker.C:
			if tx.ctx.Err() == nil && !tx.silentAbort.Load() {
				c.sendKeepalive(tx.cid, statusUPNeeded)
			}
		}
	}
}

func (c *CtapHID) sendKeepalive(cid uint32, status byte) {
	pkt := make([]byte, packetSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmdKeepalive | 0x80
	binary.BigEndian.PutUint16(pkt[5:7], 1)
	pkt[7] = status
	c.writeMu.Lock()
	err := c.dev.SendInput(pkt)
	c.writeMu.Unlock()
	if err != nil {
		c.logf("keepalive send failed: %v", err)
	}
}

func (c *CtapHID) sendError(cid uint32, code byte) {
	c.sendMessage(cid, cmdError, []byte{code})
}

func (c *CtapHID) sendMessage(cid uint32, cmd byte, payload []byte) {
	if len(payload) > maxMessageSize {
		c.logf("reply of %d bytes on %08x exceeds the %d-byte CTAPHID maximum", len(payload), cid, maxMessageSize)
		c.sendError(cid, errOther)
		return
	}

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	pkt := make([]byte, packetSize)
	binary.BigEndian.PutUint32(pkt[0:4], cid)
	pkt[4] = cmd | 0x80
	binary.BigEndian.PutUint16(pkt[5:7], uint16(len(payload)))

	n := len(payload)
	if n > initDataLen {
		n = initDataLen
	}
	copy(pkt[7:], payload[:n])
	if err := c.dev.SendInput(pkt); err != nil {
		c.logf("send failed: %v", err)
		return
	}
	sent := n

	var seq byte
	for sent < len(payload) {
		cont := make([]byte, packetSize)
		binary.BigEndian.PutUint32(cont[0:4], cid)
		cont[4] = seq
		n := len(payload) - sent
		if n > contDataLen {
			n = contDataLen
		}
		copy(cont[5:], payload[sent:sent+n])
		if err := c.dev.SendInput(cont); err != nil {
			c.logf("send failed: %v", err)
			return
		}
		sent += n
		seq++
	}
}

func describeCBORCommand(b byte) string {
	switch b {
	case 0x01:
		return "authenticatorMakeCredential"
	case 0x02:
		return "authenticatorGetAssertion"
	case 0x04:
		return "authenticatorGetInfo"
	case 0x06:
		return "authenticatorClientPIN"
	case 0x08:
		return "authenticatorGetNextAssertion"
	case 0x0A:
		return "authenticatorCredentialManagement"
	case 0x0B:
		return "authenticatorSelection"
	default:
		return fmt.Sprintf("unknown(0x%02x)", b)
	}
}
