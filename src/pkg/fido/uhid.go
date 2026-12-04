package fido

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	UHIDDestroy = 1
	UHIDStart   = 2
	UHIDStop    = 3
	UHIDOpen    = 4
	UHIDClose   = 5
	UHIDOutput  = 6
	UHIDCreate2 = 11
	UHIDInput2  = 12

	uhidEventSize = 4376
	busUSB        = 0x03
)

const (
	offName    = 4
	offPhys    = 132
	offUniq    = 196
	offRDSize  = 260
	offBus     = 262
	offVendor  = 264
	offProduct = 268
	offVersion = 272
	offCountry = 276
	offRDData  = 280
)

var fidoReportDescriptor = []byte{
	0x06, 0xD0, 0xF1,
	0x09, 0x01,
	0xA1, 0x01,
	0x09, 0x20,
	0x15, 0x00,
	0x26, 0xFF, 0x00,
	0x75, 0x08,
	0x95, 0x40,
	0x81, 0x02,
	0x09, 0x21,
	0x15, 0x00,
	0x26, 0xFF, 0x00,
	0x75, 0x08,
	0x95, 0x40,
	0x91, 0x02,
	0xC0,
}

// UHIDDevice wraps an open /dev/uhid character device.
type UHIDDevice struct {
	f *os.File
}

// CheckUHIDAccess verifies the current process can open /dev/uhid read-write.
func CheckUHIDAccess() error {
	f, err := os.OpenFile("/dev/uhid", os.O_RDWR, 0)
	if err == nil {
		f.Close()
		return nil
	}
	if errors.Is(err, os.ErrPermission) {
		return fmt.Errorf("no access to /dev/uhid.\n"+
			"       Install the udev rule that grants it to the logged-in user:\n\n"+
			"         echo 'KERNEL==\"uhid\", SUBSYSTEM==\"misc\", TAG+=\"uaccess\"' | \\\n"+
			"           sudo tee /etc/udev/rules.d/70-uhid-uaccess.rules\n"+
			"         sudo udevadm control --reload-rules && sudo udevadm trigger /dev/uhid\n\n"+
			"       (underlying error: %v)", err)
	}
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("/dev/uhid is missing. Load the module with: sudo modprobe uhid")
	}
	return fmt.Errorf("opening /dev/uhid: %w", err)
}

// OpenUHID opens /dev/uhid.
func OpenUHID() (*UHIDDevice, error) {
	f, err := os.OpenFile("/dev/uhid", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/uhid (needs root): %w", err)
	}
	return &UHIDDevice{f: f}, nil
}

// Create registers the virtual FIDO2 HID device with the kernel.
func (d *UHIDDevice) Create(name string) error {
	ev := make([]byte, uhidEventSize)
	binary.LittleEndian.PutUint32(ev[0:], UHIDCreate2)
	copy(ev[offName:offName+127], name)
	copy(ev[offPhys:offPhys+63], "secy")
	copy(ev[offUniq:offUniq+63], "secy-0")
	binary.LittleEndian.PutUint16(ev[offRDSize:], uint16(len(fidoReportDescriptor)))
	binary.LittleEndian.PutUint16(ev[offBus:], busUSB)
	binary.LittleEndian.PutUint32(ev[offVendor:], 0x1209)
	binary.LittleEndian.PutUint32(ev[offProduct:], 0x000C)
	binary.LittleEndian.PutUint32(ev[offVersion:], 1)
	binary.LittleEndian.PutUint32(ev[offCountry:], 0)
	copy(ev[offRDData:], fidoReportDescriptor)

	if _, err := d.f.Write(ev); err != nil {
		return fmt.Errorf("UHID_CREATE2: %w", err)
	}
	return nil
}

// Destroy tears down the virtual HID device.
func (d *UHIDDevice) Destroy() error {
	ev := make([]byte, 4)
	binary.LittleEndian.PutUint32(ev[0:], UHIDDestroy)
	_, err := d.f.Write(ev)
	return err
}

// Close closes the underlying /dev/uhid file descriptor.
func (d *UHIDDevice) Close() error {
	return d.f.Close()
}

// SendInput writes one 64-byte HID input report from device to host.
func (d *UHIDDevice) SendInput(report []byte) error {
	ev := make([]byte, 6+len(report))
	binary.LittleEndian.PutUint32(ev[0:], UHIDInput2)
	binary.LittleEndian.PutUint16(ev[4:], uint16(len(report)))
	copy(ev[6:], report)
	_, err := d.f.Write(ev)
	return err
}

// UHIDEvent represents one kernel event read from /dev/uhid.
type UHIDEvent struct {
	Kind uint32
	Data []byte
}

// Read blocks for the next event from /dev/uhid.
func (d *UHIDDevice) Read() (UHIDEvent, error) {
	buf := make([]byte, uhidEventSize)
	n, err := d.f.Read(buf)
	if err != nil {
		return UHIDEvent{}, err
	}
	if n < 4 {
		return UHIDEvent{}, fmt.Errorf("short uhid event: %d bytes", n)
	}
	ev := UHIDEvent{Kind: binary.LittleEndian.Uint32(buf[0:])}

	if ev.Kind == UHIDOutput {
		const (
			outOffData  = 4
			outOffSize  = 4100
			outOffRtype = 4102
		)
		if n < outOffRtype+1 {
			return UHIDEvent{}, fmt.Errorf("truncated UHID_OUTPUT: %d bytes", n)
		}
		size := int(binary.LittleEndian.Uint16(buf[outOffSize:]))
		if size > outOffSize-outOffData {
			return UHIDEvent{}, fmt.Errorf("implausible output size %d", size)
		}
		data := make([]byte, size)
		copy(data, buf[outOffData:outOffData+size])
		if len(data) == 65 && data[0] == 0 {
			data = data[1:]
		}
		ev.Data = data
	}
	return ev, nil
}

// ReportNode logs the materialized /dev/hidraw* node and checks readability.
func ReportNode(logf func(string, ...any)) {
	if logf == nil {
		return
	}
	time.Sleep(400 * time.Millisecond)
	matches, _ := filepath.Glob("/sys/class/hidraw/hidraw*")
	for _, m := range matches {
		data, err := os.ReadFile(filepath.Join(m, "device", "uevent"))
		if err != nil || !strings.Contains(string(data), "secy") {
			continue
		}
		node := "/dev/" + filepath.Base(m)
		if f, err := os.OpenFile(node, os.O_RDWR, 0); err == nil {
			f.Close()
			logf("presenting as %s, readable by this user", node)
		} else {
			logf("presenting as %s, but THIS USER CANNOT OPEN IT: %v", node, err)
			logf("browsers will not see the key until that is fixed")
		}
		return
	}
	logf("warning: could not locate our hidraw node")
}
