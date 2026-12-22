package console

import (
	"bytes"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type bridgeInput struct{ bytes.Buffer }

func (*bridgeInput) Close() error { return nil }

func TestRemoteExchange(t *testing.T) {
	const inventory = `{"version":1,"ports":[{"path":"/dev/ttyUSB2","serial_number":"adapter"}]}` + "\n"
	const ready = inventory + `{"ready":true}` + "\n"
	const sent = ready + `{"sent":3}` + "\n"
	const data = sent + `{"data":"YWJj"}` + "\n"
	const closed = `{"closed":true}` + "\n"
	for _, tt := range []struct {
		name, output      string
		want              error
		opened, uncertain bool
		count             int
	}{
		{"missing Python", "", ErrBridge, false, false, 0},
		{"unexpected banner", "unexpected stdout\n", ErrBridge, false, false, 0},
		{"bad version", "{}\n", ErrProtocol, false, false, 0},
		{"busy", inventory + `{"error":"busy"}`, ErrBusy, false, false, 0},
		{"no ack", ready, ErrDisconnected, true, true, 0},
		{"invalid ack", ready + `{"sent":200}`, ErrProtocol, true, true, 0},
		{"partial", ready + `{"error":"remote_io","sent":1}`, ErrRemoteIO, true, false, 1},
		{"lost reply", sent, ErrDisconnected, true, false, 3},
		{"missing close", data, ErrDisconnected, true, false, 3},
		{"complete", data + closed, nil, true, false, 3},
	} {
		t.Run(tt.name, func(t *testing.T) {
			in := new(bridgeInput)
			watch := time.AfterFunc(time.Minute, func() {})
			defer watch.Stop()
			profile := Profile{Name: "board", On: "lab", Port: Port{Path: "/dev/ttyUSB1", Serial: "adapter"}, Baud: 115200, Framing: "8N1"}
			op := Operation{Action: "request", Send: []byte("xyz"), Timeout: time.Second, Exact: 3, Limit: 3}
			var r Result
			_, err := RunRemote(t.Context(), in, strings.NewReader(tt.output), watch, &profile, op, &r)
			require.ErrorIs(t, err, tt.want)
			require.Equal(t, tt.opened, r.Opened)
			require.Equal(t, tt.uncertain, r.WriteUncertain)
			require.Equal(t, tt.count, r.Sent)
			wire := strings.TrimPrefix(in.String(), bridge)
			require.NotContains(t, wire, "ttyUSB")
			require.Equal(t, tt.opened, strings.Contains(wire, "eHl6"))
			if err == nil {
				require.Equal(t, "/dev/ttyUSB2", profile.Port.Path)
				require.Equal(t, "abc", string(r.Data))
			}
		})
	}
}
