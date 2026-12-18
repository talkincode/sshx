package ros

import (
	"regexp"
	"strings"
)

// RedactedValue is the presentation placeholder; it is never sent to RouterOS.
const RedactedValue = "<redacted>"

var (
	outputContinuation = regexp.MustCompile(`\\\r?\n[ \t]*`)
	outputSecretKey    = regexp.MustCompile(`(?i)(?:password|passwd|pwd|token|secret|api[_-]?key|access[_-]?key|private[_-]?key|preshared[_-]?key|authorization)$`)
	outputEnvPath      = regexp.MustCompile(`(?i)(?:^|[ \t\[;(="'])/container(?:/|[ \t]+)envs(?:$|[ /\t\r\n;\])"'])`)
	outputEnvMenu      = regexp.MustCompile(`(?i)^/container(?:/|[ \t]+)envs/?$`)
	outputItemStart    = regexp.MustCompile(`^[0-9]+[ \t]+(?:[A-Z*]+[ \t]+)?(?:[a-zA-Z0-9_.-]+=|;;;)`)
)

// ReferencesContainerEnvs recognizes a literal menu reference in a command or log.
// A caller that runs a batch involving this menu redacts value fields throughout
// its output: individual print records do not necessarily name their source.
func ReferencesContainerEnvs(command string) bool {
	return outputEnvPath.MatchString(outputContinuation.ReplaceAllString(command, ""))
}

// SensitiveOutputField recognizes keys as well as long options whose name
// contains "token". A container environment can store a credential under any key.
func SensitiveOutputField(key string, envValues bool) bool {
	if envValues && strings.EqualFold(key, "value") {
		return true
	}
	if strings.HasPrefix(key, "--") {
		name := strings.ToLower(key)
		if strings.Contains(name, "token") || strings.Contains(name, "password") {
			return true
		}
	}
	return outputSecretKey.MatchString(key)
}

// RedactOutputText projects RouterOS text for display. It handles explicit
// export continuations and indented console folds without changing the receipt
// used by command diagnostics, workspace operations or verification.
func RedactOutputText(text string, envValues bool) string {
	s := outputContinuation.ReplaceAllString(text, "")
	var safe strings.Builder
	var copied, lineEnd int
	var envMenu, envLine bool
	for i := 0; i < len(s); {
		if i >= lineEnd {
			lineStart := strings.LastIndexByte(s[:i], '\n') + 1
			lineEnd = len(s)
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				lineEnd = i + n + 1
			}
			line := s[lineStart:lineEnd]
			trimmed := strings.TrimSpace(line)
			menuLine := strings.HasPrefix(trimmed, "/")
			if menuLine {
				envMenu = outputEnvMenu.MatchString(trimmed)
			}
			// An inline change in a log can span indented continuation lines.
			continuation := !menuLine && (line[0] == ' ' || line[0] == '\t') && trimmed != "" && !outputItemStart.MatchString(trimmed)
			envLine = envLine && continuation || outputEnvPath.MatchString(line)
		}
		end := outputWordEnd(s, i)
		if end == i {
			i++
			continue
		}
		field := findSensitiveOutputField(s, i, end, envValues || envMenu || envLine)
		if field.name == "" {
			i = end
			continue
		}
		safe.WriteString(s[copied:i])
		safe.WriteString(field.name)
		safe.WriteString(field.separator)
		safe.WriteString(field.replacement)
		i, copied = field.end, field.end
	}
	if copied == 0 {
		return text
	}
	safe.WriteString(s[copied:])
	return safe.String()
}

type sensitiveOutputField struct {
	name, separator, replacement string
	end                          int
}

func findSensitiveOutputField(s string, start, end int, envValues bool) sensitiveOutputField {
	name := s[start:end]
	if name == "--" {
		// A console fold can separate the two hyphens from the option name.
		next := outputSpace(s, end)
		if word := outputWordEnd(s, next); word > next {
			name, end = name+s[next:word], word
		}
	}
	// An option or field name is short. Bound lookahead in long runs of
	// indented text even when no recognizable field is present.
	for len(name) <= 128 {
		next := outputSpace(s, end)
		if next == len(s) {
			break
		}
		if SensitiveOutputField(name, envValues) {
			if s[next] == '"' && start > 0 && s[start-1] == '"' {
				// JSON fragments may appear in log text or a partial receipt.
				colon := outputHorizontalSpace(s, next+1)
				if colon < len(s) && s[colon] == ':' {
					value := outputSpace(s, colon+1)
					if value < len(s) && !outputStatementEnd(s[value]) {
						return sensitiveOutputField{name, `": `, `"` + RedactedValue + `"`, sensitiveOutputEnd(s, value, name, ": ")}
					}
				}
			}
			switch s[next] {
			case '=', ':':
				sep := s[next : next+1]
				value := outputSpace(s, next+1)
				if value == len(s) || outputStatementEnd(s[value]) {
					break
				}
				if sep == ":" {
					sep = ": "
				}
				return sensitiveOutputField{name, sep, RedactedValue, sensitiveOutputEnd(s, value, name, sep)}
			default:
				if strings.HasPrefix(name, "--") && next > end && !outputStatementEnd(s[next]) && !strings.HasPrefix(s[next:], "--") {
					return sensitiveOutputField{name, " ", RedactedValue, sensitiveOutputEnd(s, next, name, " ")}
				}
			}
		}
		fold, ok := outputFold(s, end)
		if !ok || strings.HasPrefix(s[fold:], "--") {
			break
		}
		word := outputWordEnd(s, fold)
		if word == fold || len(name)+word-fold > 128 ||
			!strings.HasPrefix(name, "--") && SensitiveOutputField(s[fold:word], envValues) && startsOutputField(s, fold) {
			break // A new credential field, not the rest of this name.
		}
		name, end = name+s[fold:word], word
	}
	return sensitiveOutputField{}
}

func sensitiveOutputEnd(s string, start int, name, separator string) int {
	if end, quoted := outputQuoteEnd(s, start); quoted {
		return end
	}
	if strings.EqualFold(name, "authorization") {
		end := outputWordEnd(s, start)
		if strings.EqualFold(s[start:end], "bearer") || strings.EqualFold(s[start:end], "basic") {
			if next := outputSpace(s, end); next < len(s) && !startsOutputField(s, next) {
				start = next
			}
		}
	}
	if separator == ": " {
		// A colon record's value is the rest of the logical line, not a
		// shell word. No need to guess where its embedded spaces end.
		return foldedOutputValueEnd(s, start, outputLineEnd)
	}
	return foldedOutputValueEnd(s, start, outputBareValueEnd)
}

func foldedOutputValueEnd(s string, start int, scan func(string, int) int) int {
	end := scan(s, start)
	for {
		next, ok := outputFold(s, end)
		if !ok || startsOutputField(s, next) || outputItemStart.MatchString(s[next:]) {
			return end
		}
		last := scan(s, next)
		if last == next {
			return end
		}
		end = last
	}
}

func outputWordEnd(s string, start int) int {
	for start < len(s) {
		b := s[start]
		switch {
		case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9', b == '_', b == '-', b == '.':
			start++
		default:
			return start
		}
	}
	return start
}

func outputHorizontalSpace(s string, start int) int {
	for start < len(s) && (s[start] == ' ' || s[start] == '\t') {
		start++
	}
	return start
}

// outputFold recognizes an indented continuation, not a blank line or a new
// unindented record. Explicit backslash continuations are joined independently.
func outputFold(s string, start int) (int, bool) {
	i := outputHorizontalSpace(s, start)
	if i < len(s) && s[i] == '\r' {
		i++
	}
	if i < len(s) && s[i] == '\n' {
		if end := outputHorizontalSpace(s, i+1); end > i+1 && end < len(s) && s[end] != '\r' && s[end] != '\n' {
			return end, true
		}
	}
	return start, false
}

func outputSpace(s string, start int) int {
	if end, ok := outputFold(s, start); ok {
		return end
	}
	return outputHorizontalSpace(s, start)
}

func outputStatementEnd(b byte) bool {
	return b == '\r' || b == '\n' || b == ';' || b == '&'
}

func startsOutputField(s string, start int) bool {
	end := outputWordEnd(s, start)
	if end == start {
		return false
	}
	i := outputHorizontalSpace(s, end)
	if strings.HasPrefix(s[start:], "--") && i > end && i < len(s) && !outputStatementEnd(s[i]) {
		return true
	}
	if i < len(s) && s[i] == ':' {
		return true
	}
	if i < len(s) && s[i] == '=' {
		// Base64 padding on a wrapped piece is not a new property.
		equal := i
		for i < len(s) && s[i] == '=' {
			i++
		}
		if i == len(s) || s[i] == ' ' || s[i] == '\t' || outputStatementEnd(s[i]) {
			return false
		}
		if s[i] == '"' || s[i] == '\'' {
			return i == equal+1 && i+1 < len(s) && !outputStatementEnd(s[i+1])
		}
		return true
	}
	return false
}

func outputLineEnd(s string, start int) int {
	for start < len(s) && s[start] != '\r' && s[start] != '\n' {
		start++
	}
	return start
}

func outputBareValueEnd(s string, start int) int {
	for start < len(s) {
		b := s[start]
		if b == ' ' || b == '\t' || b == '"' || b == '\'' || outputStatementEnd(b) {
			break
		}
		if b == '\\' && start+1 < len(s) && !outputStatementEnd(s[start+1]) {
			start++ // One escaped byte is part of the argument.
		}
		start++
	}
	return start
}

// An argument inside a quoted RouterOS cmd= or script source= can itself
// have escaped delimiters (\"). Do not expose the suffix of a clipped quote.
func outputQuoteEnd(s string, start int) (int, bool) {
	opening, quoteSlashes := start, 0
	if s[opening] == '\\' && opening+1 < len(s) {
		opening++
		quoteSlashes = 1
	}
	quote := s[opening]
	if quote != '"' && quote != '\'' {
		return start, false
	}
	modulo := 2 * (quoteSlashes + 1)
	for i, slashes := opening+1, 0; i < len(s); i++ {
		if s[i] == '\\' {
			slashes++
			continue
		}
		if s[i] == quote && slashes%modulo == quoteSlashes {
			return i + 1, true
		}
		slashes = 0
	}
	return len(s), true
}
