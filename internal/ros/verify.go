package ros

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

type VerifyRequest struct {
	Type       string
	Name       string
	Properties []string
	Before     map[string]string
	After      map[string]string
}

type VerifyObservation struct {
	State  string
	ID     string
	Values map[string]string
}

const verifySchema = "sshx.ros.verify.v1"

var (
	verifyIDPattern     = regexp.MustCompile(`^\*[0-9A-Fa-f]+$`)
	verifyPolicyPattern = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)
)

func ParseVerify(tokens []string) (*VerifyRequest, error) {
	if len(tokens) == 0 || tokens[0] != "verify" {
		return nil, errors.New("expected ros verify")
	}
	opts := make(map[string]string)
	for _, arg := range tokens[1:] {
		key, value, has := strings.Cut(arg, "=")
		switch key {
		case "--object", "--name", "--properties", "--before", "--after":
		default:
			return nil, errors.New("unknown RouterOS verification option")
		}
		if _, exists := opts[key]; exists || !has || value == "" {
			return nil, fmt.Errorf("%s requires exactly one nonempty value", key)
		}
		opts[key] = value
	}
	req := &VerifyRequest{Type: opts["--object"], Name: opts["--name"]}
	if (opts["--before"] == "") != (opts["--after"] == "") {
		return nil, errors.New("pass --before and --after together")
	}
	if opts["--before"] != "" {
		var err error
		req.Before, err = parseVerifyProperties([]byte(opts["--before"]))
		if err != nil {
			return nil, fmt.Errorf("invalid --before: %w", err)
		}
		req.After, err = parseVerifyProperties([]byte(opts["--after"]))
		if err != nil {
			return nil, fmt.Errorf("invalid --after: %w", err)
		}
	}
	if props := opts["--properties"]; props != "" {
		req.Properties = strings.Split(props, ",")
		for i := range req.Properties {
			req.Properties[i] = strings.TrimSpace(req.Properties[i])
		}
	} else {
		req.Properties = slices.Collect(maps.Keys(req.Before))
	}
	slices.Sort(req.Properties)
	if err := validateVerifyRequest(req); err != nil {
		return nil, err
	}
	return req, nil
}

func validateVerifyRequest(req *VerifyRequest) error {
	if req == nil || req.Type != "system-script" {
		return errors.New("verify requires --object=system-script")
	}
	if req.Name == "" || !utf8.ValidString(req.Name) || strings.ContainsFunc(req.Name, unicode.IsControl) {
		return errors.New("verify requires an exact script name without control characters")
	}
	if len(req.Properties) == 0 {
		return errors.New("select script metadata with --properties or --before and --after")
	}
	comparison := req.Before != nil || req.After != nil
	if comparison && (len(req.Before) != len(req.Properties) || len(req.After) != len(req.Properties)) {
		return errors.New("both comparison documents must contain exactly the selected properties")
	}
	for i, property := range req.Properties {
		switch property {
		case "comment", "policy", "dont-require-permissions":
		default:
			return errors.New("select only comment, policy or dont-require-permissions")
		}
		if slices.Contains(req.Properties[:i], property) {
			return errors.New("duplicate script metadata property")
		}
		if comparison {
			_, before := req.Before[property]
			_, after := req.After[property]
			if !before || !after {
				return errors.New("both comparison documents must contain exactly the selected properties")
			}
		}
	}
	return nil
}

// BuildVerifyCommand emits only getters for the explicitly selected metadata.
// The caller's before/after values never enter the RouterOS program.
func BuildVerifyCommand(req *VerifyRequest) (string, error) {
	if err := validateVerifyRequest(req); err != nil {
		return "", err
	}
	reads := make([]string, 0, len(req.Properties))
	for _, key := range req.Properties {
		reads = append(reads, QuoteValue(key)+`=[:tostr [/system script get $sshxid `+key+`]]`)
	}
	return `:do { :local sshxname ` + QuoteValue(req.Name) + `; :local sshxids [/system script find where name=$sshxname]; :local sshxn [:len $sshxids]; ` +
		`:local sshxframe ({"schema"="` + verifySchema + `";"object"="system-script";"name"=$sshxname;"count"=$sshxn}); ` +
		`:if ($sshxn = 1) do={ :local sshxid [:pick $sshxids 0]; :set ($sshxframe->"id") [:tostr $sshxid]; ` +
		`:set ($sshxframe->"name") [:tostr [/system script get $sshxid name]]; :set ($sshxframe->"properties") ({` + strings.Join(reads, ";") + `}) }; ` +
		`:put [:serialize to=json value=$sshxframe options=json.no-string-conversion] }`, nil
}

// verifyObject accepts exactly one JSON object. RouterOS diagnostic text,
// duplicate keys and trailing records are not evidence of a successful read.
func verifyObject(data []byte) (map[string]json.RawMessage, error) {
	if !utf8.Valid(data) {
		return nil, errors.New("expected UTF-8 JSON")
	}
	d := json.NewDecoder(bytes.NewReader(data))
	token, err := d.Token()
	if err != nil || token != json.Delim('{') {
		return nil, errors.New("expected a JSON object")
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		token, err = d.Token()
		key, ok := token.(string)
		if err != nil || !ok {
			return nil, errors.New("invalid JSON property name")
		}
		if _, exists := out[key]; exists {
			return nil, errors.New("duplicate JSON property")
		}
		var value json.RawMessage
		if err = d.Decode(&value); err != nil {
			return nil, errors.New("invalid JSON property value")
		}
		out[key] = value
	}
	if token, err = d.Token(); err != nil || token != json.Delim('}') {
		return nil, errors.New("incomplete JSON object")
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("unexpected content after JSON object")
	}
	return out, nil
}

func verifyString(value json.RawMessage) (string, bool) {
	var text *string
	if err := json.Unmarshal(value, &text); err != nil || text == nil {
		return "", false
	}
	return *text, true
}

func parseVerifyProperties(data []byte) (map[string]string, error) {
	obj, err := verifyObject(data)
	if err != nil {
		return nil, err
	}
	if len(obj) == 0 {
		return nil, errors.New("expected at least one script metadata property")
	}
	props := make(map[string]string, len(obj))
	for key, raw := range obj {
		value, ok := verifyString(raw)
		if !ok {
			return nil, errors.New("script metadata must use string values")
		}
		switch key {
		case "comment":
		case "dont-require-permissions":
			switch strings.ToLower(value) {
			case "yes", "true":
				value = "yes"
			case "no", "false":
				value = "no"
			default:
				return nil, errors.New("invalid dont-require-permissions value")
			}
		case "policy":
			if value != "" {
				items := strings.Split(strings.ReplaceAll(value, ";", ","), ",")
				for i, item := range items {
					items[i] = strings.TrimSpace(item)
					if !verifyPolicyPattern.MatchString(items[i]) {
						return nil, errors.New("invalid script policy name")
					}
				}
				slices.Sort(items)
				value = strings.Join(slices.Compact(items), ",")
			}
		default:
			return nil, errors.New("unsupported script metadata property")
		}
		props[key] = value
	}
	return props, nil
}

func ParseVerifyOutput(req *VerifyRequest, stdout string) (VerifyObservation, error) {
	unknown := VerifyObservation{State: "unknown"}
	if err := validateVerifyRequest(req); err != nil {
		return unknown, err
	}
	frame, err := verifyObject([]byte(stdout))
	if err != nil {
		return unknown, err
	}
	schema, _ := verifyString(frame["schema"])
	object, _ := verifyString(frame["object"])
	name, _ := verifyString(frame["name"])
	var count *int
	if schema != verifySchema || object != req.Type || name != req.Name || json.Unmarshal(frame["count"], &count) != nil || count == nil || *count < 0 {
		return unknown, errors.New("invalid RouterOS observation identity or match count")
	}
	if *count != 1 {
		if len(frame) != 4 {
			return unknown, errors.New("unexpected properties for nonunique RouterOS observation")
		}
		if *count == 0 {
			return VerifyObservation{State: "missing"}, nil
		}
		return VerifyObservation{State: "ambiguous"}, nil
	}
	id, ok := verifyString(frame["id"])
	if !ok || !verifyIDPattern.MatchString(id) || len(frame) != 6 {
		return unknown, errors.New("invalid RouterOS observation record")
	}
	props, err := parseVerifyProperties(frame["properties"])
	if err != nil {
		return unknown, err
	}
	if len(req.Properties) != len(props) {
		return unknown, errors.New("observation does not contain exactly the selected properties")
	}
	for _, key := range req.Properties {
		if _, present := props[key]; !present {
			return unknown, errors.New("observation is missing a selected property")
		}
	}
	out := VerifyObservation{ID: id, Values: props, State: "observed"}
	if req.After != nil {
		switch {
		case maps.Equal(req.After, props):
			out.State = "new"
		case maps.Equal(req.Before, props):
			out.State = "old"
		default:
			out.State = "diverged"
		}
	}
	return out, nil
}
