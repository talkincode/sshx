package console

import (
	"context"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/sys/unix"
)

const getAttr = unix.TCGETS
const setAttr = unix.TCSETS

func speed(t *unix.Termios, baud int) {
	rates := map[int]uint32{
		1200: unix.B1200, 2400: unix.B2400, 4800: unix.B4800, 9600: unix.B9600,
		19200: unix.B19200, 38400: unix.B38400, 57600: unix.B57600, 115200: unix.B115200,
		230400: unix.B230400, 460800: unix.B460800, 921600: unix.B921600,
	}
	t.Cflag = t.Cflag&^unix.CBAUD | rates[baud]
}

var serialName = regexp.MustCompile("^(tty(USB|ACM|S|AMA|THS|XRUSB|AP|O|HS)|rfcomm)[0-9]+$")

func discover(ctx context.Context) ([]Port, error) {
	entries, err := os.ReadDir("/sys/class/tty")
	if err != nil {
		return nil, err
	}
	ports := []Port{}
	for _, e := range entries {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if !serialName.MatchString(e.Name()) {
			continue
		}
		p := Port{Path: filepath.Join("/dev", e.Name())}
		if info, statErr := os.Stat(p.Path); statErr != nil || info.Mode()&os.ModeCharDevice == 0 {
			continue
		}
		dir, linkErr := filepath.EvalSymlinks(filepath.Join("/sys/class/tty", e.Name(), "device"))
		if linkErr != nil {
			// A tty may disappear between listing and resolving the device.
			continue
		}
		for ; strings.HasPrefix(dir, "/sys/"); dir = filepath.Dir(dir) {
			read := func(key string) string {
				b, readErr := os.ReadFile(filepath.Join(dir, key)) // #nosec G304 -- sysfs tty attributes
				if readErr != nil {
					// USB attributes are optional on individual ancestor nodes.
					return ""
				}
				return strings.TrimSpace(string(b))
			}
			if iface := read("bInterfaceNumber"); iface != "" {
				p.Interface = iface
			}
			if p.VID = read("idVendor"); p.VID != "" {
				p.PID = read("idProduct")
				p.Serial = read("serial")
				p.Product = read("product")
				break
			}
		}
		ports = append(ports, p)
	}
	return ports, nil
}
