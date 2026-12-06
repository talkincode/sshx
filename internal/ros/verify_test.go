package ros

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestVerifySelectsExactLiteralAndOnlyRequestedMetadata(t *testing.T) {
	name := `Script "01"; [$x]\ End`
	req, err := ParseVerify([]string{"verify", "--object=system-script", "--name=" + name,
		`--before={"policy":"write, read","comment":"001\n ","dont-require-permissions":"false"}`,
		`--after={"comment":" 002 ","dont-require-permissions":"true","policy":"read;write"}`,
	})
	require.NoError(t, err)
	require.Equal(t, []string{"comment", "dont-require-permissions", "policy"}, req.Properties)
	require.Equal(t, "001\n ", req.Before["comment"])
	require.Equal(t, " 002 ", req.After["comment"])
	require.Equal(t, "read,write", req.After["policy"])
	require.Equal(t, "no", req.Before["dont-require-permissions"])
	cmd, err := BuildVerifyCommand(req)
	require.NoError(t, err)
	require.Contains(t, cmd, `:local sshxname "Script \"01\"; [\$x]\\ End"`)
	require.Contains(t, cmd, `/system script find where name=$sshxname`)
	require.Contains(t, cmd, "json.no-string-conversion")
	require.NotContains(t, cmd, "001")
	require.NotContains(t, cmd, "002")
	require.NotContains(t, cmd, "source")
	req, err = ParseVerify([]string{"verify", "--object=system-script", "--name=Case", "--properties=comment"})
	require.NoError(t, err)
	cmd, err = BuildVerifyCommand(req)
	require.NoError(t, err)
	require.NotContains(t, cmd, "policy")
	require.NotContains(t, cmd, "dont-require-permissions")
	req.Properties = []string{"source"}
	_, err = BuildVerifyCommand(req)
	require.Error(t, err)
}

func TestParseVerifyRejectsAmbiguousOrUnsupportedRequests(t *testing.T) {
	base := []string{"verify", "--object=system-script", "--name=Case"}
	for _, flags := range [][]string{
		{}, {"--properties="}, {"--properties=source"}, {"--properties=policy,policy"}, {"--properties=comment,"},
		{"--properties=comment", "--name=other"}, {"--properties=comment", "--write"}, {"--object=interface"},
		{`--before={"comment":"a"}`}, {`--before={}`, `--after={}`},
		{`--before={"comment":"a"}`, `--after={"policy":"read"}`},
		{`--before={"comment":"a"}`, `--after={"comment":null}`},
		{`--before={"comment":"a","comment":"b"}`, `--after={"comment":"b"}`},
		{`--before={"dont-require-permissions":"a"}`, `--after={"dont-require-permissions":"no"}`},
		{`--before={"policy":"read,,write"}`, `--after={"policy":"read"}`},
		{"--properties=policy", `--before={"comment":"a"}`, `--after={"comment":"b"}`},
	} {
		_, err := ParseVerify(append(slices.Clone(base), flags...))
		require.Error(t, err, flags)
	}
}

func TestParseVerifyOutputComparesTypedMetadata(t *testing.T) {
	args := []string{"verify", "--object=system-script", "--name=Case"}
	req, err := ParseVerify(append(slices.Clone(args),
		`--before={"policy":"read;write","comment":"old","dont-require-permissions":"no"}`,
		`--after={"policy":"write,read","comment":"new ","dont-require-permissions":"yes"}`,
	))
	require.NoError(t, err)
	for _, tc := range []struct {
		comment, value, state string
	}{{"old", "false", "old"}, {"new ", "yes", "new"}, {"new", "true", "diverged"}, {"", "no", "diverged"}} {
		properties := map[string]string{"comment": tc.comment, "policy": "write;read", "dont-require-permissions": tc.value}
		frame, marshalErr := json.Marshal(map[string]any{
			"schema": verifySchema, "object": "system-script", "name": "Case", "count": 1, "id": "*1A", "properties": properties,
		})
		require.NoError(t, marshalErr)
		out, parseErr := ParseVerifyOutput(req, string(frame)+"\r\n")
		require.NoError(t, parseErr)
		require.Equal(t, tc.state, out.State)
		require.Equal(t, "*1A", out.ID)
		require.Equal(t, tc.comment, out.Values["comment"])
		require.Equal(t, "read,write", out.Values["policy"])
	}
	base, err := ParseVerify(append(args, "--properties=comment"))
	require.NoError(t, err)
	const head = `{"schema":"sshx.ros.verify.v1","object":"system-script","name":"Case","count":`
	for _, tc := range []struct{ suffix, state string }{
		{`0}`, "missing"}, {`2}`, "ambiguous"}, {`1,"id":"*0","properties":{"comment":"001"}}`, "observed"},
	} {
		out, parseErr := ParseVerifyOutput(base, head+tc.suffix)
		require.NoError(t, parseErr)
		require.Equal(t, tc.state, out.State)
	}
}

func TestParseVerifyOutputRejectsUntrustedFrames(t *testing.T) {
	base, err := ParseVerify([]string{"verify", "--object=system-script", "--name=Case", "--properties=comment"})
	require.NoError(t, err)
	const frame = `{"schema":"sshx.ros.verify.v1","object":"system-script","name":"Case","count":1,"id":"*F","properties":{"comment":"001"}}`
	for _, data := range []string{
		"failure: not enough permissions", "log\n" + frame, frame + "\n" + frame, frame + "\x00",
		strings.Replace(frame, `"Case"`, `"case"`, 1), strings.Replace(frame, "system-script", "interface", 1),
		strings.Replace(frame, `"count":1`, `"count":null`, 1), strings.Replace(frame, `"count":1`, `"count":"1"`, 1),
		strings.Replace(frame, `"count":1`, `"count":1,"count":0`, 1), strings.Replace(frame, `"count":1`, `"count":0`, 1),
		strings.Replace(frame, "*F", "0", 1), strings.Replace(frame, `"001"`, "12", 1),
		strings.Replace(frame, `"001"`, "null", 1), strings.Replace(frame, `"001"`, `"001","comment":"ok"`, 1),
		strings.Replace(frame, `"001"`, `"001","source":"private"`, 1), strings.Replace(frame, "comment", "policy", 1),
	} {
		out, parseErr := ParseVerifyOutput(base, data)
		require.Error(t, parseErr, data)
		require.Equal(t, "unknown", out.State)
		require.Nil(t, out.Values)
		require.NotContains(t, parseErr.Error(), "private")
	}
}
