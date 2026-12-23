package android

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestDevicesAndIdentity(t *testing.T) {
	devices, err := ParseDevices("List of devices attached\r\nA device usb:1 product:dev model:Test_Phone transport_id:5\r\nB unauthorized\nC offline\nD no permissions (check USB rules)\nE recovery\n\n")
	require.NoError(t, err)
	require.Len(t, devices, 5)
	p := Profile{Serial: "A", Product: "dev", Model: "Test_Phone"}
	phone, err := p.Resolve(devices)
	require.NoError(t, err)
	require.Equal(t, "5", phone.TransportID)
	for _, tc := range []struct{ serial, kind string }{{"B", "unauthorized"}, {"C", "offline"}, {"D", "permission"}, {"E", "unavailable"}, {"missing", "not_found"}} {
		_, err = (Profile{Serial: tc.serial}).Resolve(devices)
		assertKind(t, err, tc.kind)
	}
	_, err = p.Resolve(append(devices, phone))
	assertKind(t, err, "ambiguous")
	p.Model = "another"
	_, err = p.Resolve(devices)
	assertKind(t, err, "identity_changed")
	_, err = ParseDevices("daemon error")
	assertKind(t, err, "protocol")
	empty, err := ParseDevices("List of devices attached\n\n")
	require.NoError(t, err)
	require.NotNil(t, empty)
	require.Empty(t, empty)
}
func assertKind(t *testing.T, err error, kind string) {
	t.Helper()
	var failure *Failure
	require.True(t, errors.As(err, &failure))
	require.Equal(t, kind, failure.Kind)
}
func TestBoundedOutput(t *testing.T) {
	b := &capture{limit: 4}
	n, err := io.Copy(b, bytes.NewBufferString("abcdefgh"))
	require.NoError(t, err)
	require.Equal(t, int64(8), n)
	require.True(t, b.truncated)
	require.Equal(t, "abcd", b.buf.String())
}
func TestInstallConfirmation(t *testing.T) {
	require.True(t, installConfirmed("Performing Incremental Install\r\nSuccess\r\nInstall command complete in 521 ms\r\n"))
	require.True(t, installConfirmed("Success\n"))
	require.False(t, installConfirmed("Not Success\n"))
	require.False(t, installConfirmed("Failure [INSTALL_FAILED_ALREADY_EXISTS]"))
}
