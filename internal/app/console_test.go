package app

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/talkincode/sshx/internal/sshclient"
)

func TestConsoleOptions(t *testing.T) {
	for _, tc := range []string{
		"open board --json",
		"list --serial=COM1",
		"list -h=lab --on=other",
		"list --on=",
		"capture board --on=lab --host=lab",
		"remove board --on=lab",
		"capture board --serial=COM1",
		"capture board --duration=0s",
		"capture board --format=raw --json",
		"capture board --baud=0",
		"capture board --max-bytes=20000000",
		"expect board --match=READY --send=oops",
		"expect board --match=OK --timeout=1s --timeout=2s",
		"request board --send-hex=ff --send=x --until=OK",
		"request board --send-hex=2 --until=OK",
		"request board --send=x --read-bytes=2 --until=OK",
		"request board --send=x --read-bytes=10 --max-bytes=5",
		"request board --send=x --length-prefix=u32le --max-bytes=2",
		"request board --send=x --length-prefix=invalid",
		"request board --send=x --until=OK --force",
		"open --serial=COM1 --sudo",
		"remove board --baud=115200",
		"add invalid/name --serial=COM1",
	} {
		t.Run(tc, func(t *testing.T) {
			_, err := parseConsole(strings.Fields(tc), strings.Contains(tc, "--json"))
			require.Error(t, err)
		})
	}
	c, err := parseConsole([]string{"request", "modem", "--send=AT+MODE=1", "--eol=cr", "--until=OK", "--timeout=2s", "--json"}, true)
	require.NoError(t, err)
	require.Equal(t, []byte("AT+MODE=1\r"), c.Send)
	require.Equal(t, []byte("OK"), c.Match)
	require.Equal(t, 2*time.Second, c.Timeout)
}

func TestSerialEvidence(t *testing.T) {
	for _, tc := range []struct {
		action                   string
		sent                     int
		match                    bool
		failure                  error
		completion, verification string
		verified                 bool
	}{
		{"expect", 0, true, nil, "completed", "passed", true},
		{"request", 4, true, nil, "completed", "protocol_verified", false},
		{"request", 2, false, context.DeadlineExceeded, "partial", "unknown", false},
		{"expect", 0, false, context.DeadlineExceeded, "unknown", "unknown", false},
	} {
		c := &sshclient.Config{Mode: "console", ConsoleAction: tc.action, Context: t.Context()}
		r := consoleReply{deviceReply: newDeviceReply(c, "sshx.console.v1", tc.action)}
		r.Opened, r.Sent, r.Matched = true, tc.sent, tc.match
		r.observeExchange(true, tc.failure)
		if tc.failure != nil {
			r.ErrorKind = consoleError(tc.failure, &r)
		}
		r.finish(c, nil, tc.failure)
		require.Equal(t, tc.completion, r.Completion)
		require.NotNil(t, r.Executed)
		require.True(t, *r.Executed)
		require.Equal(t, tc.verification, r.Verification)
		require.Equal(t, tc.verified, r.Verified)
		require.Len(t, r.Postconditions, 1)
		require.Empty(t, r.Postconditions[0].Observed)
		require.Empty(t, r.Postconditions[0].Expected)
		if tc.failure != nil {
			require.Equal(t, "deadline_exceeded", r.CancellationCause)
		}
	}
}
