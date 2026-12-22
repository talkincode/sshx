package console

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type fakeDevice struct {
	in        *bytes.Reader
	out       bytes.Buffer
	failWrite bool
}

func (f *fakeDevice) Read(p []byte) (int, error) { return f.in.Read(p[:min(1, len(p))]) }

func (f *fakeDevice) Write(p []byte) (int, error) {
	if f.failWrite {
		f.out.Write(p[:1])
		return 1, io.ErrClosedPipe
	}
	return f.out.Write(p)
}

func TestExchangeFragmented(t *testing.T) {
	cases := []struct {
		name, prefix, data, want string
		match                    string
		exact                    int
		err                      error
	}{
		{"text", "", "xxREADYmore", "xxREADY", "READY", 0, nil},
		{"exact", "", "abcde", "abc", "", 3, nil},
		{"fragment", "u32le", "\x03\x00\x00\x00A\xffBmore", "\x03\x00\x00\x00A\xffB", "", 0, nil},
		{"short", "u16be", "\x00\x02xy", "\x00\x02xy", "", 0, nil},
		{"empty", "u16le", "\x00\x00", "\x00\x00", "", 0, nil},
		{"oversize", "u32be", "\xff\xff\xff\xffx", "\xff\xff\xff\xff", "", 0, ErrLimit},
		{"partial", "u32le", "\x03\x00\x00\x00A", "\x03\x00\x00\x00A", "", 0, io.EOF},
		{"limit", "", "0123456789", "01234567", "?", 0, ErrLimit},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := &fakeDevice{in: bytes.NewReader([]byte(tc.data))}
			op := Operation{Action: "request", Send: []byte{0xff, 0}, Timeout: time.Second, Match: []byte(tc.match), Exact: tc.exact, LengthPrefix: tc.prefix, Limit: 8}
			var r Result
			err := exchange(t.Context(), d, op, &r)
			require.ErrorIs(t, err, tc.err)
			require.Equal(t, tc.want, string(r.Data))
			require.Equal(t, len(tc.want), r.Received)
			require.Equal(t, op.Send, d.out.Bytes())
			require.Equal(t, 2, r.Sent)
			require.Equal(t, tc.match != "" && tc.err == nil, r.Matched)
		})
	}
}

func TestPartialWriteAndPreCancellation(t *testing.T) {
	d := &fakeDevice{failWrite: true}
	op := Operation{Send: []byte("xy"), Timeout: time.Second, Limit: 20}
	var r Result
	require.ErrorIs(t, exchange(t.Context(), d, op, &r), io.ErrClosedPipe)
	require.Equal(t, 1, r.Sent)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	require.ErrorIs(t, exchange(ctx, d, op, &Result{}), context.Canceled)
	require.Equal(t, "x", d.out.String())
}

func TestIdentity(t *testing.T) {
	p := Port{Path: "original", VID: "0123", PID: "1000", Serial: "abc", Interface: "1"}
	moved := p
	moved.Path = "other"
	wrong := p
	wrong.Interface = "2"
	got, err := p.Resolve([]Port{wrong, moved})
	require.NoError(t, err)
	require.Equal(t, moved, got)
	_, err = p.Resolve([]Port{moved, p})
	require.ErrorIs(t, err, ErrAmbiguous)
	_, err = p.Resolve([]Port{wrong})
	require.ErrorIs(t, err, ErrMissing)
	p.Serial = ""
	moved.Serial = ""
	_, err = p.Resolve([]Port{moved})
	require.ErrorIs(t, err, ErrMissing)
}
