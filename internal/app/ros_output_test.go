package app

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestROSDisplayRedaction(t *testing.T) {
	for _, tc := range []struct {
		name, text   string
		hide, retain []string
	}{
		{
			name: "flags in log lines",
			text: "12:34:56 container,info started --oauth-token-file=fixture-flag --PASSWORD 'fixture quoted password' --public=ok\n",
			hide: []string{"fixture-flag", "fixture quoted password"}, retain: []string{"--oauth-token-file", "--public=ok", "12:34:56"},
		},
		{
			name: "equals sign in space-separated option value",
			text: "opts=--service-token-next foo=fixture-value --port=9000\n",
			hide: []string{"foo=fixture-value"}, retain: []string{"--port=9000"},
		},
		{
			name: "soft wrapped option and nonhex value",
			text: " log=-- api-to\r\n     ken synth-first+/-\r\n     synth-second_==\r\n file=ordinary.tgz\r\n",
			hide: []string{"synth-first", "synth-second"}, retain: []string{"ordinary.tgz"},
		},
		{
			name: "soft wrapped assignment and indented property",
			text: " 0   name=ordinary pass\n     word=\n     synth-one/\n     synth-two=\n     disabled=no\n",
			hide: []string{"synth-one", "synth-two"}, retain: []string{"name=ordinary", "disabled=no"},
		},
		{
			name: "escaped inner quotes and continuations in export",
			text: `/container` + "\n" + `add cmd="--control-to\` + "\n    " + `ken-next=\"synthetic \\\"quoted\\\" tail\" --port=9000"` + "\n",
			hide: []string{"synthetic", "quoted", "tail"}, retain: []string{"--port=9000"},
		},
		{
			name: "environment scope in export",
			text: "/container envs\nadd list=services key=UNLABELED value=\"fixture one\\\r\n    fixture two\"\n/interface bridge\nadd name=lan value=ordinary\n/container/envs/add list=services key=SECOND value=fixture-three\n",
			hide: []string{"fixture one", "fixture two", "fixture-three"}, retain: []string{"key=UNLABELED", "key=SECOND", "name=lan value=ordinary"},
		},
		{
			name: "logged environment update",
			text: "12:34:56 system,info changed /container/envs/set *1 value=fixture-env comment=ordinary\n12:35:12 system,info changed value=ordinary\n",
			hide: []string{"fixture-env"}, retain: []string{"comment=ordinary", "changed value=ordinary"},
		},
		{
			name: "secret fields in JSON",
			text: ` {"comment":"--service-token-next fixture-comment","--service-token-next":"fixture-value","password":["fixture-array"],"counter":9007199254740993} `,
			hide: []string{"fixture-comment", "fixture-value", "fixture-array"}, retain: []string{"9007199254740993"},
		},
		{
			name: "partial JSON in log text",
			text: `12:34:56 request body {"comment":"ordinary","password":"fixture clipped`,
			hide: []string{"fixture clipped"}, retain: []string{`"comment":"ordinary"`, `"password": "<redacted>"`},
		},
		{
			name: "authorization header and wireguard fields",
			text: "authorization: Bearer synthetic-header\n 0   private-key=synthetic-private preshared-key=synthetic-shared public-key=fixture-public\n",
			hide: []string{"synthetic-header", "synthetic-private", "synthetic-shared"}, retain: []string{"public-key=fixture-public"},
		},
		{
			name: "unterminated quoted credential",
			text: " 0   name=ordinary password=\"fixture-visible-head fixture-visible-tail\n",
			hide: []string{"fixture-visible-head", "fixture-visible-tail"}, retain: []string{"name=ordinary"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := redactROSOutput(tc.text)
			for _, hidden := range tc.hide {
				if strings.Contains(got, hidden) {
					t.Errorf("display leaked %q: %q", hidden, got)
				}
			}
			for _, kept := range tc.retain {
				if !strings.Contains(got, kept) {
					t.Errorf("display lost %q: %q", kept, got)
				}
			}
			if twice := redactROSOutput(got); twice != got {
				t.Errorf("redaction is not idempotent: %q → %q", got, twice)
			}
			if json.Valid([]byte(tc.text)) && !json.Valid([]byte(got)) {
				t.Errorf("JSON display is invalid: %q", got)
			}
		})
	}
}

func TestROSDisplayRedactionPreservesUnchangedOutput(t *testing.T) {
	for _, text := range []string{
		" 0 name=ordinary value=ok orig-packets=30 623\r\n",
		"/interface bridge\nadd comment=ordinary\\\n    name=br1\r\n",
		` {"comment":"token policy was checked","value":"ordinary"} `,
	} {
		if got := redactROSOutput(text); got != text {
			t.Errorf("safe display changed: %q → %q", text, got)
		}
	}
}
