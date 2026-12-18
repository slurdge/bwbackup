package bwclient

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// Bitwarden device types for command-line clients.
const (
	DeviceTypeWindowsCLI = 23
	DeviceTypeMacOsCLI   = 24
	DeviceTypeLinuxCLI   = 25
)

// Device identifies this installation to the server. Bitwarden remembers
// devices it has seen, so the identifier must stay stable between runs and
// be unique per installation.
type Device struct {
	Identifier string `json:"identifier"`
	Name       string `json:"name"`
	Type       int    `json:"type"`
}

const deviceFile = "device.json"

// LoadOrCreateDevice reads the device identity stored in dir, creating it
// (and dir) on first use.
func LoadOrCreateDevice(dir string) (Device, error) {
	path := filepath.Join(dir, deviceFile)
	data, err := os.ReadFile(path)
	if err == nil {
		var d Device
		if err := json.Unmarshal(data, &d); err != nil || d.Identifier == "" {
			return Device{}, fmt.Errorf("invalid device file %s", path)
		}
		d.Name, d.Type = deviceName(), deviceType()
		return d, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return Device{}, err
	}
	d := NewDevice()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return Device{}, err
	}
	data, _ = json.Marshal(struct {
		Identifier string `json:"identifier"`
	}{d.Identifier})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		return Device{}, err
	}
	return d, nil
}

// NewDevice returns a device with a fresh random identifier.
func NewDevice() Device {
	return Device{Identifier: newUUID(), Name: deviceName(), Type: deviceType()}
}

func deviceName() string { return "bwbackup" }

func deviceType() int {
	switch runtime.GOOS {
	case "windows":
		return DeviceTypeWindowsCLI
	case "darwin":
		return DeviceTypeMacOsCLI
	default:
		return DeviceTypeLinuxCLI
	}
}

// newUUID returns a random (version 4) UUID.
func newUUID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}
