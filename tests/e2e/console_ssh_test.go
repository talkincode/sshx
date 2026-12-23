//go:build linux || darwin

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/creack/pty"
	"github.com/stretchr/testify/require"
	"github.com/talkincode/sshx/internal/console"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
	"golang.org/x/sys/unix"
)

type serialFixture struct {
	home         string
	env          map[string]string
	target, jump *testSSHServer
}

func startSerialFixture(t *testing.T, handler func(ssh.Channel, string, string)) serialFixture {
	t.Helper()
	signer := newHostSigner(t)
	target := startSSHServer(t, serverOptions{hostSigner: signer, execHandler: handler})
	addr := net.JoinHostPort("192.0.2.19", target.port)
	edge := newHostSigner(t)
	jump := startSSHServer(t, serverOptions{hostSigner: edge, directTCPIP: map[string]string{addr: net.JoinHostPort(target.host, target.port)}})
	home := t.TempDir()
	known := filepath.Join(home, "known_hosts")
	lines := knownhosts.Line([]string{addr}, signer.PublicKey()) + "\n" + knownhosts.Line([]string{net.JoinHostPort(jump.host, jump.port)}, edge.PublicKey()) + "\n"
	require.NoError(t, os.WriteFile(known, []byte(lines), 0600))
	require.NoError(t, os.MkdirAll(filepath.Join(home, ".sshx"), 0700))
	config := fmt.Sprintf(`{"hosts":[{"name":"edge","host":%q,"port":%q,"user":"operator"},{"name":"lab","host":"192.0.2.19","port":%q,"user":"operator","via":"edge"}]}`, jump.host, jump.port, target.port)
	require.NoError(t, os.WriteFile(filepath.Join(home, ".sshx", "settings.json"), []byte(config), 0600))
	return serialFixture{home, map[string]string{"SSH_PASSWORD": operatorPassword, "SSH_KNOWN_HOSTS": known, "SSHX_NO_AUDIT": "false"}, target, jump}
}

func (f serialFixture) run(t *testing.T, kind string, args ...string) map[string]any {
	t.Helper()
	res := runSSHX(t, f.home, append([]string{"console", "--json"}, args...), f.env)
	var obj map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.stdout), &obj), res.stdout+res.stderr)
	require.Equal(t, kind == "", res.exitCode == 0, res.stdout+res.stderr)
	require.Equal(t, kind == "", obj["success"])
	if kind != "" {
		require.Equal(t, kind, obj["error_kind"], res.stdout)
	}
	return obj
}

// Substitute only the inventory. The real bridge handles the tty, framing,
// lease, exclusive access and teardown using the bytes sent over SSH.
func serialPTY(t *testing.T, path string) func(ssh.Channel, string, string) {
	t.Helper()
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("Python 3 required for remote serial tests")
	}
	src, err := os.ReadFile(filepath.Join(repositoryRoot(), "internal", "console", "bridge.py"))
	require.NoError(t, err)
	return func(ch ssh.Channel, command, _ string) {
		if command != console.RemoteCommand() {
			sendExitStatus(ch, 126)
			return
		}
		code := `import sys
src=sys.stdin.buffer.read(int(sys.argv[1]))
exec(src.replace(b'for p in inventory():',b'for p in [dict(path=sys.argv[2],vid="abcd",pid="1234",serial_number="fixture")]:'))`
		cmd := exec.Command(python, "-I", "-u", "-c", code, fmt.Sprint(len(src)), path) // #nosec G204 -- fixed fixture with a test PTY
		cmd.Stdin, cmd.Stdout, cmd.Stderr = ch, ch, os.Stderr
		if cmd.Run() != nil {
			sendExitStatus(ch, 1)
			return
		}
		sendExitStatus(ch, 0)
	}
}

func TestConsoleOverSSH(t *testing.T) {
	master, slave, err := pty.Open()
	require.NoError(t, err)
	defer func() { require.NoError(t, master.Close()) }()
	defer func() { require.NoError(t, slave.Close()) }()
	f := startSerialFixture(t, serialPTY(t, slave.Name()))
	f.env["SSH_DISABLE_KEY"] = "1"
	path := "--serial=" + slave.Name()
	plan := f.run(t, "", "capture", "--on=lab", path, "--dry-run")
	require.Equal(t, "edge", plan["via"])
	require.Equal(t, "ssh", plan["transport"])
	f.run(t, "config", "list", "-h=unknown")
	require.Zero(t, f.jump.connections.Load())
	require.Zero(t, f.target.connections.Load())
	f.run(t, "", "add", "board", "--on=lab", path)
	require.Equal(t, "lab", f.run(t, "", "list", "-h=lab")["ssh_host"])
	require.Nil(t, f.run(t, "", "list", "--dry-run")["aliases"])
	f.run(t, "config", "capture", "board", "--on=edge")
	f.run(t, "not_found", "capture", "--host=lab", "--serial=/dev/missing")
	require.NoError(t, unix.Flock(int(slave.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	f.run(t, "busy", "capture", "board", "--duration=40ms")
	require.NoError(t, unix.Flock(int(slave.Fd()), unix.LOCK_UN))
	preview := f.run(t, "", "request", "board", "--send-hex=48454c4c4f0d", "--length-prefix=u32le", "--max-bytes=7", "--timeout=2000ms", "--dry-run")
	public := devicePreview(t, preview)
	require.Equal(t, true, public["bindable"], public)
	require.Len(t, public["targets"], 2)
	expected := devicePlanFlag(t, preview)
	connections := f.jump.connections.Load()
	for _, option := range []string{"--eol=lf", "--baud=9600", "--framing=8E1", "--timeout=3s", "--max-bytes=8", "--length-prefix=u32be", "--send=OTHER"} {
		args := []string{"request", "board", "--send=HELLO", "--eol=cr", "--length-prefix=u32le", "--max-bytes=7", "--timeout=2s", expected}
		for i, v := range args {
			if strings.SplitN(v, "=", 2)[0] == strings.SplitN(option, "=", 2)[0] {
				args[i] = option
				option = ""
				break
			}
		}
		if option != "" {
			args = append(args, option)
		}
		denied := f.run(t, "plan_mismatch", args...)
		require.Equal(t, false, denied["opened"])
		require.Equal(t, "not_sent", denied["write_state"])
	}
	require.Equal(t, connections, f.jump.connections.Load())
	rx := make(chan string, 1)
	go func() {
		buf := make([]byte, 6)
		if _, readErr := io.ReadFull(master, buf); readErr != nil {
			return
		}
		rx <- string(buf)
		if _, writeErr := master.Write([]byte{3, 0}); writeErr != nil {
			return
		}
		time.Sleep(15 * time.Millisecond)
		if _, writeErr := master.Write([]byte{0, 0, 255, 0, 10}); writeErr != nil {
			return
		}
	}()
	d := f.run(t, "", "request", "board", "--send=HELLO", "--eol=cr", "--length-prefix=u32le", "--max-bytes=7", "--format=hex", "--timeout=2s", expected)
	require.Equal(t, preview["plan_hash"], d["plan_hash"])
	require.Equal(t, "HELLO\r", <-rx)
	require.Equal(t, "03000000ff000a", d["data"])
	require.Equal(t, "sent", d["write_state"])
	assertDeviceLifecycle(t, d, "succeeded", "completed", true, "unknown", "unsupported", "written")
	require.Equal(t, float64(6), d["bytes_sent"])
	require.Equal(t, float64(7), d["bytes_received"])
	require.Greater(t, f.jump.directHits.Load(), int64(0))
	require.Equal(t, float64(0), f.run(t, "timeout", "expect", "board", "--match=READY", "--timeout=60ms")["bytes_sent"])
	f.run(t, "", "capture", "--on=lab", path, "--duration=60ms")
	files, err := filepath.Glob(filepath.Join(f.home, ".sshx", "audit", "*.jsonl"))
	require.NoError(t, err)
	require.NotEmpty(t, files)
	var logs strings.Builder
	for _, name := range files {
		b, readErr := os.ReadFile(name) // #nosec G304 -- isolated audit directory
		require.NoError(t, readErr)
		logs.Write(b)
	}
	assertDeviceAudit(t, logs.String(), d)
	require.Contains(t, logs.String(), `"remote_write":true`)
	require.Contains(t, logs.String(), `"host_input":"lab"`)
	require.NotContains(t, logs.String(), "HELLO")
	require.NotContains(t, logs.String(), "03000000ff000a")
	require.NoError(t, os.WriteFile(f.env["SSH_KNOWN_HOSTS"], nil, 0600))
	connections = f.jump.connections.Load()
	f.run(t, "plan_mismatch", "request", "board", "--send=HELLO", "--eol=cr", "--length-prefix=u32le", "--max-bytes=7", "--timeout=2s", expected)
	require.Equal(t, connections, f.jump.connections.Load())
	before := f.target.connections.Load()
	f.run(t, "host_key", "list", "-h=lab")
	f.run(t, "", "remove", "board")
	require.Equal(t, before, f.target.connections.Load())
}

func TestConsoleLostWriteAck(t *testing.T) {
	f := startSerialFixture(t, func(ch ssh.Channel, command, _ string) {
		if command != console.RemoteCommand() {
			return
		}
		src, err := os.ReadFile(filepath.Join(repositoryRoot(), "internal", "console", "bridge.py"))
		if err != nil {
			return
		}
		if _, err = io.ReadFull(ch, src); err != nil {
			return
		}
		rd := bufio.NewReader(ch)
		if _, err := fmt.Fprintln(ch, `{"version":1,"ports":[{"path":"/dev/ttyUSB0"}]}`); err != nil {
			return
		}
		if _, err := rd.ReadString('\n'); err != nil {
			return
		}
		if _, err := fmt.Fprintln(ch, `{"ready":true}`); err != nil {
			return
		}
		if _, err := rd.ReadString('\n'); err != nil {
			return
		}
		// Lose the channel after receipt, before the serial write acknowledgement.
	})
	d := f.run(t, "disconnected", "request", "--on=lab", "--serial=/dev/ttyUSB0", "--send=ONCE", "--read-bytes=1")
	require.Equal(t, "unknown", d["write_state"])
	assertDeviceLifecycle(t, d, "failed", "unknown", nil, "unknown", "unsupported", "written")
	require.Equal(t, int64(1), f.target.connections.Load())
}

func TestConsoleSSHDisconnectReleasesPort(t *testing.T) {
	master, slave, err := pty.Open()
	require.NoError(t, err)
	defer func() { require.NoError(t, master.Close()) }()
	defer func() { require.NoError(t, slave.Close()) }()
	f := startSerialFixture(t, serialPTY(t, slave.Name()))
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	path := "--serial=" + slave.Name()
	cmd := exec.CommandContext(ctx, testBinary, "console", "request", "--on=lab", path, "--send=PING", "--until=PONG", "--timeout=1m", "--json") // #nosec G204 -- harness-built test binary
	cmd.Env = isolatedEnvironment(f.home, f.env)
	require.NoError(t, cmd.Start())
	readSerialUntil(t, master, "PING")
	require.Error(t, unix.Flock(int(slave.Fd()), unix.LOCK_EX|unix.LOCK_NB))
	require.NoError(t, cmd.Process.Kill())
	require.Error(t, cmd.Wait())
	require.Eventually(t, func() bool {
		return unix.Flock(int(slave.Fd()), unix.LOCK_EX|unix.LOCK_NB) == nil
	}, 3*time.Second, 20*time.Millisecond)
	require.NoError(t, unix.Flock(int(slave.Fd()), unix.LOCK_UN))
	f.run(t, "", "capture", "--on=lab", path, "--duration=60ms")
}

func readSerialUntil(t *testing.T, fd *os.File, want string) {
	t.Helper()
	poll := []unix.PollFd{{Fd: int32(fd.Fd()), Events: unix.POLLIN}} // #nosec G115 -- PTY descriptor
	var data []byte
	for !bytes.Contains(data, []byte(want)) {
		n, err := unix.Poll(poll, 5000)
		if err == unix.EINTR {
			continue
		}
		require.NoError(t, err)
		require.Equal(t, 1, n, "waiting for %q, got %q", want, data)
		var b [256]byte
		n, err = fd.Read(b[:])
		require.NoError(t, err)
		data = append(data, b[:n]...)
		require.Less(t, len(data), 4096)
	}
}

func TestConsoleSSHInteractive(t *testing.T) {
	master, slave, err := pty.Open()
	require.NoError(t, err)
	defer func() { require.NoError(t, master.Close()) }()
	defer func() { require.NoError(t, slave.Close()) }()
	f := startSerialFixture(t, serialPTY(t, slave.Name()))
	ctx, cancel := context.WithTimeout(t.Context(), 12*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, testBinary, "console", "open", "--on=lab", "--serial="+slave.Name()) // #nosec G204 -- harness-built test binary
	cmd.Env = isolatedEnvironment(f.home, f.env)
	terminal, err := pty.Start(cmd)
	require.NoError(t, err)
	defer func() { require.NoError(t, terminal.Close()) }()
	readSerialUntil(t, terminal, "Ctrl+]")
	_, err = terminal.Write([]byte("test\x00"))
	require.NoError(t, err)
	readSerialUntil(t, master, "test\x00")
	_, err = master.Write([]byte("reply\xff"))
	require.NoError(t, err)
	readSerialUntil(t, terminal, "reply\xff")
	_, err = terminal.Write([]byte{0x1d})
	require.NoError(t, err)
	require.NoError(t, cmd.Wait())
	require.NoError(t, unix.Flock(int(slave.Fd()), unix.LOCK_EX|unix.LOCK_NB))
}
