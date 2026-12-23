package android

import (
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestUITransport(t *testing.T) {
	dex, err := base64.StdEncoding.DecodeString(helperBase64)
	require.NoError(t, err)
	require.True(t, strings.HasPrefix(string(dex), "dex\n"))
	require.Error(t, Client{}.Execute(context.Background(), Operation{Action: "ui", UI: &UIRequest{}}, &Result{}))
	for _, s := range []string{"", strings.Repeat("x", MaxUIInput+1), "\xff"} {
		_, err = ReadUIInput(strings.NewReader(s))
		require.Error(t, err)
	}
	s, err := ReadUIInput(strings.NewReader("中文\n"))
	require.NoError(t, err)
	require.Equal(t, "中文\n", s)
}

func TestUIResponse(t *testing.T) {
	r, err := decodeUI("ui", []byte(` {"version":1,"nodes":[{"index":0,"parent":-1},{"index":1,"parent":0,"password":true,"text":"PRIVATE","description":"PRIVATE"}]}`))
	require.NoError(t, err)
	require.Empty(t, r.Nodes[1].Text)
	require.Empty(t, r.Nodes[1].Description)
	for _, data := range []string{`{"version":1,"nodes":[]}`, `{"version":1,"nodes":[{"parent":0}]}`, `{"version":1,"error":"PRIVATE"}`, `PRIVATE`, `{"version":2}`} {
		_, err = decodeUI("ui", []byte(data))
		require.Error(t, err)
		require.NotContains(t, err.Error(), "PRIVATE")
	}
	_, err = decodeUI("input", []byte(`{"version":1,"error":"ambiguous"}`))
	var fail *Failure
	require.ErrorAs(t, err, &fail)
	require.Equal(t, "ambiguous", fail.Kind)
	_, err = decodeUI("tap", []byte(`{"version":1,"nodes":[{"text":"PRIVATE"}],"bounds":[1,2,3,4]}`))
	require.Error(t, err)
}
