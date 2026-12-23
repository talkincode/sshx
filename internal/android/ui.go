package android

import (
	"context"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"unicode/utf8"
)

//go:generate sh ui/build.sh
//go:embed ui/classes.dex.b64
var helperBase64 string

// Only the size of our own build artifact enters the shell script. The
// executable and request share stdin. dd must not read into the request.
const uiScript = `set -e
umask 077
d=$(mktemp -d /data/local/tmp/sshx-ui.XXXXXXXX)
trap 'rm -f "$d/helper.dex"; rmdir "$d"' EXIT
trap 'exit 1' HUP TERM INT
dd ibs=1 obs=4096 count=%d of="$d/helper.dex" 2>/dev/null
chmod 400 "$d/helper.dex"
CLASSPATH="$d/helper.dex" app_process /system/bin SshxUi`

type UIRequest struct {
	ID         string `json:"id,omitempty"`
	Text       string `json:"text,omitempty"`
	Desc       string `json:"desc,omitempty"`
	Class      string `json:"class,omitempty"`
	Value      string `json:"value"`
	State      string `json:"state,omitempty"`
	Direction  string `json:"direction,omitempty"`
	Points     []int  `json:"points,omitempty"`
	DurationMS int64  `json:"duration_ms,omitempty"`
	TimeoutMS  int64  `json:"timeout_ms,omitempty"`
	IntervalMS int64  `json:"interval_ms,omitempty"`
}

const MaxUIInput = 16 << 10

func ReadUIInput(in io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(in, MaxUIInput+1))
	if err != nil || len(b) == 0 || len(b) > MaxUIInput || !utf8.Valid(b) {
		return "", Fail("config", "expected 1..16384 bytes of UTF-8 input")
	}
	return string(b), nil
}

type UINode struct {
	Index       int    `json:"index"`
	Parent      int    `json:"parent"`
	Depth       int    `json:"depth"`
	Class       string `json:"class"`
	Package     string `json:"package"`
	ResourceID  string `json:"resource_id"`
	Text        string `json:"text"`
	Description string `json:"description"`
	Bounds      [4]int `json:"bounds"`
	Visible     bool   `json:"visible"`
	Enabled     bool   `json:"enabled"`
	Clickable   bool   `json:"clickable"`
	Editable    bool   `json:"editable"`
	Focused     bool   `json:"focused"`
	Scrollable  bool   `json:"scrollable"`
	Checkable   bool   `json:"checkable"`
	Checked     bool   `json:"checked"`
	Selected    bool   `json:"selected"`
	Password    bool   `json:"password"`
}

type UIResult struct {
	Nodes    []UINode `json:"nodes,omitempty"`
	Bounds   []int    `json:"bounds,omitempty"`
	Points   []int    `json:"points,omitempty"`
	State    string   `json:"state,omitempty"`
	Attempts int      `json:"attempts,omitempty"`
	Matches  *int     `json:"matches,omitempty"`
}

var uiErrors = map[string]string{
	"automation_failed": "Android UI automation unavailable, check device support and other automation sessions",
	"wrong_package":     "active window does not belong to the requested package",
	"no_window":         "no accessible active window",
	"incomplete":        "incomplete or oversized UI tree",
	"no_match":          "no matching visible control",
	"ambiguous":         "multiple controls match, narrow the selector",
	"disabled":          "control is disabled",
	"protected_field":   "cannot set text in password controls",
	"not_editable":      "control is not editable",
	"not_clickable":     "no clickable control or parent",
	"rejected":          "Android rejected the UI action",
	"out_of_bounds":     "coordinates outside the active window",
	"timeout":           "timed out waiting for UI state",
}

func decodeUI(action string, data []byte) (*UIResult, error) {
	var response struct {
		Version int    `json:"version"`
		Error   string `json:"error"`
		UIResult
	}
	malformed := Fail("protocol", "unexpected Android UI response")
	if json.Unmarshal(data, &response) != nil || response.Version != 1 {
		return nil, malformed
	}
	if response.Error != "" {
		msg, ok := uiErrors[response.Error]
		if !ok {
			return nil, malformed
		}
		return nil, Fail(response.Error, msg)
	}
	r := &response.UIResult
	if action != "ui" && len(r.Nodes) > 0 {
		return nil, malformed
	}
	switch action {
	case "ui":
		if len(r.Nodes) == 0 {
			return nil, malformed
		}
		for i := range r.Nodes {
			n := &r.Nodes[i]
			if n.Password {
				n.Text, n.Description = "", ""
			}
			if n.Index != i || (i == 0 && n.Parent != -1) || (i > 0 && (n.Parent < 0 || n.Parent >= i)) {
				return nil, malformed
			}
		}
	case "wait":
		if r.Attempts < 1 || r.State == "" || r.Matches == nil {
			return nil, malformed
		}
	case "tap", "swipe", "input":
		if len(r.Bounds) != 4 && len(r.Points) != 4 {
			return nil, malformed
		}
	}
	return r, nil
}

func (c Client) executeUI(ctx context.Context, op Operation, r *Result) error {
	if c.Serial == "" || op.UI == nil {
		return Fail("config", "missing UI request or device serial")
	}
	helper, err := base64.StdEncoding.DecodeString(helperBase64)
	if err != nil {
		return Fail("protocol", "invalid embedded Android helper")
	}
	request, err := json.Marshal(struct {
		Action  string `json:"action"`
		Package string `json:"package,omitempty"`
		*UIRequest
	}{op.Action, op.Package, op.UI})
	if err != nil {
		return err
	}
	script := fmt.Sprintf(uiScript, len(helper))
	input := append(append(helper, request...), '\n')
	out, err := c.runWithInput(ctx, 4<<20, input, "-s", c.Serial, "shell", "-T", script)
	if err != nil {
		return err
	}
	result, err := decodeUI(op.Action, out.Data)
	if err != nil {
		return err
	}
	if op.Action == "wait" && (result.State != op.UI.State || *result.Matches < 0 || (result.State == "gone") != (*result.Matches == 0)) {
		return Fail("protocol", "UI response does not confirm the requested condition")
	}
	r.UI = result
	return nil
}
