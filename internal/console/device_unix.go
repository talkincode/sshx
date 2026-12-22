//go:build darwin || linux

package console

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

type device struct {
	fd    int
	saved unix.Termios
}

func openDevice(p Profile) (*device, error) {
	fd, err := unix.Open(p.Port.Path, unix.O_RDWR|unix.O_NONBLOCK|unix.O_NOCTTY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if errors.Is(err, unix.EBUSY) {
		return nil, ErrBusy
	}
	if err != nil {
		return nil, err
	}
	// Cooperate with existing flock users before changing any tty settings.
	if err = unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB); err != nil {
		if errors.Is(err, unix.EWOULDBLOCK) {
			err = ErrBusy
		}
		return nil, errors.Join(err, unix.Close(fd))
	}
	saved, err := unix.IoctlGetTermios(fd, getAttr)
	if err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	if err = unix.IoctlSetInt(fd, unix.TIOCEXCL, 0); err != nil {
		return nil, errors.Join(err, unix.Close(fd))
	}
	d := &device{fd, *saved}
	raw := *saved
	raw.Iflag, raw.Oflag, raw.Lflag = 0, 0, 0
	raw.Cflag = unix.CREAD | unix.CLOCAL
	if p.Framing[0] == '8' {
		raw.Cflag |= unix.CS8
	} else {
		raw.Cflag |= unix.CS7
	}
	if p.Framing[2] == '2' {
		raw.Cflag |= unix.CSTOPB
	}
	if p.Framing[1] != 'N' {
		raw.Cflag |= unix.PARENB
		raw.Iflag |= unix.INPCK
	}
	if p.Framing[1] == 'O' {
		raw.Cflag |= unix.PARODD
	}
	raw.Cc[unix.VMIN], raw.Cc[unix.VTIME] = 1, 0
	speed(&raw, p.Baud)
	if err = unix.IoctlSetTermios(fd, setAttr, &raw); err != nil {
		return nil, errors.Join(err, d.Close())
	}
	return d, nil
}

func (d *device) Close() error {
	return errors.Join(unix.IoctlSetTermios(d.fd, setAttr, &d.saved), unix.IoctlSetInt(d.fd, unix.TIOCNXCL, 0), unix.Close(d.fd))
}

func ready(fd int, event int16, ms int) (bool, error) {
	fds := []unix.PollFd{{Fd: int32(fd), Events: event}} // #nosec G115 -- kernel file descriptor
	_, err := unix.Poll(fds, ms)
	if errors.Is(err, unix.EINTR) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if fds[0].Revents&event != 0 {
		return true, nil
	}
	if fds[0].Revents != 0 {
		return false, ErrDisconnected
	}
	return false, nil
}

func (d *device) Read(b []byte) (int, error) {
	if ok, err := ready(d.fd, unix.POLLIN, 20); !ok {
		return 0, err
	}
	n, err := unix.Read(d.fd, b)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return 0, nil
	}
	if n <= 0 {
		return 0, errors.Join(ErrDisconnected, err)
	}
	return n, err
}

func (d *device) Write(b []byte) (int, error) {
	if ok, err := ready(d.fd, unix.POLLOUT, 20); !ok {
		return 0, err
	}
	n, err := unix.Write(d.fd, b)
	if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
		return 0, nil
	}
	return max(0, n), err
}

func interactiveOK() bool { return term.IsTerminal(0) && term.IsTerminal(1) }

func interactive(ctx context.Context, d io.ReadWriter, result *Result) (err error) {
	old, err := term.MakeRaw(0)
	if err != nil {
		return err
	}
	defer func() { err = errors.Join(err, term.Restore(0, old)) }()
	fmt.Fprint(os.Stderr, "Connected. Ctrl+] exits.\r\n")
	buf := make([]byte, 4096)
	for ctx.Err() == nil {
		ok, pollErr := ready(0, unix.POLLIN, 0)
		if pollErr != nil {
			return pollErr
		}
		if ok {
			n, inErr := os.Stdin.Read(buf)
			if inErr != nil {
				return inErr
			}
			for i, c := range buf[:n] {
				if c == 0x1d {
					return send(ctx, d, buf[:i], result)
				}
			}
			if err = send(ctx, d, buf[:n], result); err != nil {
				return err
			}
		}
		n, readErr := d.Read(buf)
		result.Received += n
		if n > 0 {
			if _, err = os.Stdout.Write(buf[:n]); err != nil {
				return err
			}
		}
		if readErr != nil {
			return readErr
		}
	}
	return ctx.Err()
}
