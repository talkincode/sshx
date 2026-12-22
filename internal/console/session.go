package console

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"time"
)

var ErrTTY = errors.New("open requires an interactive macOS or Linux terminal")

type Operation struct {
	Action       string
	Timeout      time.Duration
	Send         []byte
	Match        []byte
	Limit        int
	Exact        int
	LengthPrefix string
}

type Result struct {
	WriteUncertain bool   `json:"-"`
	Opened         bool   `json:"opened"`
	Sent           int    `json:"bytes_sent"`
	Received       int    `json:"bytes_received"`
	Matched        bool   `json:"matched,omitempty"`
	DurationMS     int64  `json:"duration_ms"`
	Data           []byte `json:"-"`
}

func Run(ctx context.Context, p Profile, op Operation, r *Result) (err error) {
	if err = p.Validate(); err != nil {
		return err
	}
	if len(op.Send) > 0 && op.Action != "request" {
		return errors.New("only request accepts outbound data")
	}
	if op.Action == "open" && !interactiveOK() {
		return ErrTTY
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	start := time.Now()
	dev, err := openDevice(p)
	if err != nil {
		return err
	}
	r.Opened = true
	defer func() {
		err = errors.Join(err, dev.Close())
		r.DurationMS = time.Since(start).Milliseconds()
	}()
	if op.Action == "open" {
		return interactive(ctx, dev, r)
	}
	return exchange(ctx, dev, op, r)
}

func send(ctx context.Context, w io.Writer, b []byte, r *Result) error {
	for len(b) > 0 {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := w.Write(b)
		r.Sent += n
		if err != nil {
			return err
		}
		b = b[n:]
	}
	return nil
}

// Each read/write is a short, cancellable polling step. A failed write
// ends the exchange even if the driver acknowledged only a prefix.
func exchange(parent context.Context, d io.ReadWriter, op Operation, r *Result) error {
	ctx, cancel := context.WithTimeout(parent, op.Timeout)
	defer cancel()
	limit := op.Limit
	if op.Exact > 0 {
		limit = op.Exact
	}
	prefix := 0
	if op.LengthPrefix != "" {
		prefix = 4
		if op.LengthPrefix == "u16le" || op.LengthPrefix == "u16be" {
			prefix = 2
		}
		if prefix > op.Limit {
			return ErrLimit
		}
		limit = prefix
	}
	if err := send(ctx, d, op.Send, r); err != nil {
		return err
	}
	buf := make([]byte, 4096)
	for r.Received < limit {
		if err := ctx.Err(); err != nil {
			if op.Action == "capture" && parent.Err() == nil && errors.Is(err, context.DeadlineExceeded) {
				return nil
			}
			return err
		}
		n, err := d.Read(buf[:min(len(buf), limit-r.Received)])
		start := max(0, r.Received-len(op.Match)+1)
		r.Data = append(r.Data, buf[:n]...)
		r.Received += n
		if err != nil {
			return err
		}
		if prefix > 0 && r.Received == prefix {
			var order binary.ByteOrder = binary.LittleEndian
			if op.LengthPrefix == "u16be" || op.LengthPrefix == "u32be" {
				order = binary.BigEndian
			}
			var size uint32
			if prefix == 2 {
				size = uint32(order.Uint16(r.Data))
			} else {
				size = order.Uint32(r.Data)
			}
			if int64(size) > int64(op.Limit-prefix) {
				return ErrLimit
			}
			limit = prefix + int(size)
			prefix = 0
		}
		if (op.Exact > 0 || op.LengthPrefix != "") && r.Received == limit {
			return nil
		}
		if len(op.Match) > 0 && bytes.Contains(r.Data[start:], op.Match) {
			r.Matched = true
			return nil
		}
	}
	return ErrLimit
}
