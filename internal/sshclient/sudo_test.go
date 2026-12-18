package sshclient

import (
	"bytes"
	"io"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSudoFramingAcrossEveryPacketBoundary(t *testing.T) {
	const prompt = "SSHX_SUDO_PROMPT_fixture"
	const handoff = "SSHX_SUDO_HANDOFF_fixture"
	const ready = "SSHX_SUDO_READY_fixture"
	first := "notice:" + prompt + "authenticated:" + handoff
	last := ready + "application stderr"
	for split := 0; split <= max(len(first), len(last)); split++ {
		exchange := &sudoExchange{prompt: prompt, handoff: handoff, ready: ready, events: make(chan sudoFrame, 3), abort: func() { t.Fatal("unexpected protocol rejection") }}
		var out bytes.Buffer
		writer := &sudoControlWriter{dst: &out, auth: exchange}
		testSudoWrites(t, writer, first, min(split, len(first)))
		require.Len(t, exchange.events, 2)
		assert.Equal(t, sudoPrompt, <-exchange.events)
		assert.Equal(t, sudoHandoff, <-exchange.events)
		exchange.handoffSent = true // sender has written the handoff line
		testSudoWrites(t, writer, last, min(split, len(last)))
		require.NoError(t, writer.flush())
		assert.Equal(t, "notice:authenticated:application stderr", out.String())
		require.Len(t, exchange.events, 1)
		assert.Equal(t, sudoReady, <-exchange.events)
	}
}

func TestSudoNoPromptDoesNotRequestCredential(t *testing.T) {
	exchange := &sudoExchange{prompt: "PROMPT", handoff: "HANDOFF", ready: "READY", events: make(chan sudoFrame, 3), abort: func() { t.Fatal("unexpected abort") }}
	var out bytes.Buffer
	writer := &sudoControlWriter{dst: &out, auth: exchange}
	_, err := writer.Write([]byte("HANDOFF"))
	require.NoError(t, err)
	require.Len(t, exchange.events, 1)
	assert.Equal(t, sudoHandoff, <-exchange.events)
	exchange.handoffSent = true
	_, err = writer.Write([]byte("READYpayload"))
	require.NoError(t, err)
	require.Len(t, exchange.events, 1)
	assert.Equal(t, sudoReady, <-exchange.events)
	assert.Equal(t, "payload", out.String())
}

func TestSudoRequiresHandoffBeforeReadiness(t *testing.T) {
	aborted := false
	auth := &sudoExchange{prompt: "PROMPT", handoff: "HANDOFF", ready: "READY", events: make(chan sudoFrame, 3), abort: func() { aborted = true }}
	writer := &sudoControlWriter{dst: &bytes.Buffer{}, auth: auth}
	_, err := writer.Write([]byte("READY"))
	require.ErrorContains(t, err, "without completing the input handoff")
	require.Empty(t, auth.events)
	require.True(t, aborted)
}

func TestSudoInputGuardDoesNotLaunchOnUnrecognizedInput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires POSIX sh")
	}
	cmd := exec.Command("sh", "-xc", sudoInputGuard("HANDOFF", "READY"), "sh", "printf", "%s", "child-ran") // #nosec G204 -- constant test fixture.
	cmd.Stdin = strings.NewReader("unrecognized-test-frame\n")
	out, err := cmd.CombinedOutput()
	require.Error(t, err)
	require.Contains(t, string(out), "HANDOFF")
	require.NotContains(t, string(out), "READY")
	require.NotContains(t, string(out), "child-ran")
	require.NotContains(t, string(out), "unrecognized-test-frame")
}

func TestSudoCredentialOutputRedactionAcrossEveryPacketBoundary(t *testing.T) {
	const fake = "test-password-fixture"
	text := "diagnostic: " + fake + " / " + fake + "\n"
	for split := 0; split <= len(text); split++ {
		var out bytes.Buffer
		writer := &sudoOutputRedactor{dst: &out, auth: &sudoExchange{sentPassword: fake}}
		testSudoWrites(t, writer, text, split)
		require.NoError(t, writer.flush())
		require.Equal(t, "diagnostic: <redacted> / <redacted>\n", out.String())
	}
}

func testSudoWrites(t *testing.T, w io.Writer, text string, split int) {
	t.Helper()
	_, err := w.Write([]byte(text[:split]))
	require.NoError(t, err)
	_, err = w.Write([]byte(text[split:]))
	require.NoError(t, err)
}

func TestSudoCommandKeepsShellBoundary(t *testing.T) {
	for _, cmd := range []string{`sudo cat`, `sudo -u root sh -c 'printf x' | grep x`, `sudo -H echo "a b" > /tmp/file`, `sudo --user=root -- cat`} {
		wrapped, err := sudoReadyCommand(cmd, "PROMPT", "HANDOFF", "READY")
		require.NoError(t, err)
		assert.Contains(t, wrapped, `exec "$@"`)
		if strings.Contains(cmd, " | grep x") {
			assert.True(t, strings.HasSuffix(wrapped, `sh -c 'printf x' | grep x`))
		}
	}
	for _, cmd := range []string{"sudo", "sudo -i", "sudo -s sh", "sudo -u", "sudo -u $(whoami) id", "sudo -n true"} {
		_, err := sudoReadyCommand(cmd, "PROMPT", "HANDOFF", "READY")
		require.Error(t, err, cmd)
	}
}

func TestSudoNonInteractiveDisablesAutofillOnlyInOptions(t *testing.T) {
	for _, command := range []string{"sudo -n true", "sudo -u root --non-interactive -- id", "sudo -n -l"} {
		require.True(t, CommandUsesSudo(command))
		require.False(t, CommandAllowsSudoAutofill(command), command)
	}
	for _, command := range []string{"sudo printf -n", "sudo -p -n true", "sudo -- printf --non-interactive"} {
		require.True(t, CommandAllowsSudoAutofill(command), command)
	}
}
