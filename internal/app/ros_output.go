package app

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/talkincode/sshx/internal/ros"
)

func redactROSOutput(value string) string {
	return redactROSDisplay(value, false)
}

func redactROSDisplay(value string, envValues bool) string {
	trimmed := strings.TrimSpace(value)
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		var data any
		decoder := json.NewDecoder(strings.NewReader(trimmed))
		decoder.UseNumber()
		if json.Valid([]byte(trimmed)) && decoder.Decode(&data) == nil {
			scrubbed, changed := redactROSValue(data, envValues)
			if !changed {
				return value
			}
			if safe, err := json.Marshal(scrubbed); err == nil {
				return strings.Replace(value, trimmed, string(safe), 1)
			}
		}
	}
	return ros.RedactOutputText(value, envValues)
}

func redactROSValue(data any, envValues bool) (any, bool) {
	changed := false
	switch value := data.(type) {
	case map[string]any:
		for key, item := range value {
			if ros.SensitiveOutputField(key, envValues) {
				if item != ros.RedactedValue {
					value[key], changed = ros.RedactedValue, true
				}
			} else if safe, modified := redactROSValue(item, envValues); modified {
				value[key], changed = safe, true
			}
		}
	case []any:
		for i, item := range value {
			if safe, modified := redactROSValue(item, envValues); modified {
				value[i], changed = safe, true
			}
		}
	case string:
		safe := ros.RedactOutputText(value, envValues)
		return safe, safe != value
	}
	return data, changed
}

func redactROSRequest(req *ros.ROSRequest, envValues bool) ros.ROSRequest {
	view := *req
	if req.Mapping.IsRaw() {
		view.RawCommand = redactROSDisplay(req.RawCommand, envValues)
		return view
	}
	view.Args = make(map[string]string, len(req.Args))
	for key, value := range req.Args {
		if ros.SensitiveOutputField(key, envValues) {
			view.Args[key] = ros.RedactedValue
		} else {
			view.Args[key] = redactROSOutput(value)
		}
	}
	view.Flags = slices.Clone(req.Flags)
	for i, hide := 0, false; i < len(view.Flags); i++ {
		flag := view.Flags[i]
		if hide && !strings.HasPrefix(flag, "--") {
			view.Flags[i], hide = ros.RedactedValue, false
			continue
		}
		view.Flags[i] = redactROSOutput(flag)
		hide = strings.HasPrefix(flag, "--") && !strings.ContainsAny(flag, " \t\r\n") && ros.SensitiveOutputField(flag, false)
	}
	return view
}

type rosDisplayError struct {
	cause error
	text  string
}

func (e rosDisplayError) Error() string { return e.text }
func (e rosDisplayError) Unwrap() error { return e.cause }

func redactROSError(err error, envValues bool) error {
	if err != nil {
		text := err.Error()
		if safe := redactROSDisplay(text, envValues); safe != text {
			return rosDisplayError{cause: err, text: safe}
		}
	}
	return err
}
