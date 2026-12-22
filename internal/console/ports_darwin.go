package console

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"time"

	"golang.org/x/sys/unix"
	"howett.net/plist"
)

const getAttr = unix.TIOCGETA
const setAttr = unix.TIOCSETA

func speed(t *unix.Termios, baud int) {
	t.Ispeed = uint64(baud) // #nosec G115 -- validated baud
	t.Ospeed = t.Ispeed
}

// Use the system registry snapshot so release builds need neither cgo nor
// active USB probes. A hub's identity must not leak into its child devices.
type registryNode struct {
	Child     *registryNode `plist:"IORegistryEntryChildren"`
	Callout   string        `plist:"IOCalloutDevice"`
	VID       uint64        `plist:"idVendor"`
	PID       uint64        `plist:"idProduct"`
	Product   string        `plist:"USB Product Name"`
	Serial    string        `plist:"USB Serial Number"`
	Interface *uint64       `plist:"bInterfaceNumber"`
}

func (n registryNode) collect(p Port, byPath map[string]Port) {
	if n.VID != 0 {
		vid, pid := fmt.Sprintf("%04x", n.VID), fmt.Sprintf("%04x", n.PID)
		if (n.Product != "" && n.Interface == nil) || p.VID != vid || p.PID != pid {
			p = Port{VID: vid, PID: pid}
		}
		if n.Serial != "" {
			p.Serial = n.Serial
		}
		if n.Product != "" {
			p.Product = n.Product
		}
	}
	if n.Interface != nil {
		p.Interface = strconv.FormatUint(*n.Interface, 10)
	}
	if n.Callout != "" {
		p.Path = n.Callout
		byPath[p.Path] = p
	}
	if n.Child != nil {
		n.Child.collect(p, byPath)
	}
}

func discover(ctx context.Context) ([]Port, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	// -t emits one root-to-client chain per tty, avoiding unrelated USB subtrees.
	data, err := exec.CommandContext(ctx, "/usr/sbin/ioreg", "-a", "-r", "-c", "IOSerialBSDClient", "-t", "-l", "-d1").Output()
	if err != nil {
		return nil, fmt.Errorf("USB registry: %w", err)
	}
	var roots []registryNode
	if _, err = plist.Unmarshal(data, &roots); err != nil {
		return nil, err
	}
	byPath := map[string]Port{}
	for _, root := range roots {
		root.collect(Port{}, byPath)
	}
	paths, err := filepath.Glob("/dev/cu.*")
	ports := make([]Port, 0, len(paths))
	for _, path := range paths {
		p := byPath[path]
		p.Path = path
		ports = append(ports, p)
	}
	return ports, err
}
