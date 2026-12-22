package console

import (
	"context"
	"errors"
	"io"
	"regexp"
	"strings"

	"go.bug.st/serial/enumerator"
	"golang.org/x/sys/windows"
)

var comName = regexp.MustCompile("^COM[1-9][0-9]*$")

func discover(_ context.Context) ([]Port, error) {
	list, err := enumerator.GetDetailedPortsList()
	ports := []Port{}
	for _, p := range list {
		if comName.MatchString(p.Name) {
			ports = append(ports, Port{Path: p.Name, VID: strings.ToLower(p.VID), PID: strings.ToLower(p.PID), Serial: p.SerialNumber, Product: p.Product})
		}
	}
	return ports, err
}

type device struct{ h windows.Handle }

func openDevice(p Profile) (*device, error) {
	if !comName.MatchString(p.Port.Path) {
		return nil, ErrMissing
	}
	path, err := windows.UTF16PtrFromString("\\\\.\\" + p.Port.Path)
	if err != nil {
		return nil, err
	}
	h, err := windows.CreateFile(path, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, ErrBusy
	}
	if err != nil {
		return nil, err
	}
	var cfg windows.DCB
	if err = windows.GetCommState(h, &cfg); err == nil {
		cfg.BaudRate = uint32(p.Baud) // #nosec G115 -- validated rate
		cfg.ByteSize = p.Framing[0] - '0'
		cfg.Flags = 1 // Binary, no flow control or asserted DTR/RTS.
		cfg.Parity = 0
		if p.Framing[1] != 'N' {
			cfg.Flags |= 2
			cfg.Parity = 1
			if p.Framing[1] == 'E' {
				cfg.Parity = 2
			}
		}
		cfg.StopBits = (p.Framing[2] - '1') * 2
		err = windows.SetCommState(h, &cfg)
	}
	if err == nil {
		err = windows.SetCommTimeouts(h, &windows.CommTimeouts{ReadIntervalTimeout: 0xffffffff, ReadTotalTimeoutConstant: 20, WriteTotalTimeoutConstant: 100})
	}
	if err != nil {
		return nil, errors.Join(err, windows.CloseHandle(h))
	}
	return &device{h}, nil
}

func (d *device) Close() error { return windows.CloseHandle(d.h) }

func (d *device) Read(b []byte) (int, error) {
	var n uint32
	err := windows.ReadFile(d.h, b, &n, nil)
	return int(n), err
}

func (d *device) Write(b []byte) (int, error) {
	var n uint32
	err := windows.WriteFile(d.h, b, &n, nil)
	return int(n), err
}

func interactiveOK() bool { return false }

func interactive(context.Context, io.ReadWriter, *Result) error { return ErrTTY }
