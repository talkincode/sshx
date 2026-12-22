// Package console manages local and SSH serial sessions. Discovery never opens a tty.
package console

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var (
	ErrMissing      = errors.New("serial device not found or identity changed")
	ErrAmbiguous    = errors.New("multiple serial devices match the saved identity")
	ErrBusy         = errors.New("serial port in use")
	ErrLimit        = errors.New("receive limit reached")
	ErrDisconnected = errors.New("serial port disconnected")
)

type Port struct {
	Path      string `json:"path"`
	VID       string `json:"vid,omitempty"`
	PID       string `json:"pid,omitempty"`
	Serial    string `json:"serial_number,omitempty"`
	Interface string `json:"interface,omitempty"`
	Product   string `json:"product,omitempty"`
}

type Profile struct {
	On      string `json:"on,omitempty"`
	Name    string `json:"name,omitempty"`
	Port    Port   `json:"port"`
	Baud    int    `json:"baud"`
	Framing string `json:"framing"`
}

func Discover(ctx context.Context) ([]Port, error) {
	ports, err := discover(ctx)
	slices.SortFunc(ports, func(a, b Port) int { return strings.Compare(a.Path, b.Path) })
	return ports, err
}

// Resolve follows a USB adapter only when its full identity is unique.
// A path-only binding must never silently switch between different USB models.
func (p Port) Resolve(ports []Port) (Port, error) {
	var found Port
	for _, v := range ports {
		if p.Serial == "" && p.Path != v.Path {
			continue
		}
		if p.VID != v.VID || p.PID != v.PID || p.Serial != v.Serial || p.Interface != v.Interface {
			continue
		}
		if found.Path != "" {
			return Port{}, ErrAmbiguous
		}
		found = v
	}
	if found.Path == "" {
		return Port{}, ErrMissing
	}
	return found, nil
}

func (p Profile) Validate() error {
	switch p.Baud {
	case 1200, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600:
	default:
		return fmt.Errorf("unsupported baud rate %d", p.Baud)
	}
	f := p.Framing
	if len(f) != 3 || !strings.Contains("78", f[:1]) || !strings.Contains("NEO", f[1:2]) || !strings.Contains("12", f[2:]) {
		return errors.New("use 7 or 8 data bits, N/E/O parity and 1 or 2 stop bits, e.g. 8N1")
	}
	return nil
}

// Select binds an explicit path once, or follows the saved identity. Check
// uniqueness when saving so a new alias is usable on the next invocation.
func (p *Profile) Select(ports []Port, action string) (int, error) {
	if p.Name == "" || action == "add" {
		i := slices.IndexFunc(ports, func(v Port) bool { return v.Path == p.Port.Path })
		if i < 0 {
			return -1, ErrMissing
		}
		p.Port = ports[i]
		if action != "add" {
			return i, nil
		}
	}
	v, err := p.Port.Resolve(ports)
	if err != nil {
		return -1, err
	}
	p.Port = v
	return slices.Index(ports, v), nil
}
