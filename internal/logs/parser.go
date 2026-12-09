// Package logs provides structured log parsing, ANSI stripping, smart severity inference,
// expanded multiline stack trace aggregation, and recursive secret redaction.
package logs

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// MaxRawTracebackBytes enforces a strict 16 KB cap on StructuredData["raw_traceback"].
	MaxRawTracebackBytes = 16 * 1024
)

var (
	// ansiEscapePattern matches ANSI CSI/SGR sequences (\x1b[...m), OSC sequences (\x1b]...\x07 or \x1b\\),
	// and single-character ESC sequences.
	ansiEscapePattern = regexp.MustCompile(`\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b[@-Z\\-_]`)

	// Word-boundary severity patterns for smart severity inference (avoiding blanket stderr == ERROR).
	fatalTokenPattern = regexp.MustCompile(`(?i)(?:^|[\s\[\(\|:=,/])(?:fatal|critical|crit|emerg|alert)(?:$|[\s\]\)\|:=\.,/])`)
	errorTokenPattern = regexp.MustCompile(`(?i)(?:^|[\s\[\(\|:=,/])(?:error|err|erro)(?:$|[\s\]\)\|:=\.,/])`)
	warnTokenPattern  = regexp.MustCompile(`(?i)(?:^|[\s\[\(\|:=,/])(?:warn|warning)(?:$|[\s\]\)\|:=\.,/])`)
	debugTokenPattern = regexp.MustCompile(`(?i)(?:^|[\s\[\(\|:=,/])(?:debug|trace)(?:$|[\s\]\)\|:=\.,/])`)
	infoTokenPattern  = regexp.MustCompile(`(?i)(?:^|[\s\[\(\|:=,/])(?:info|notice)(?:$|[\s\]\)\|:=\.,/])`)

	// Language-specific traceback / panic start patterns.
	rustPanicPattern  = regexp.MustCompile(`^thread '[^']+' panicked at\b`)
	javaExcPattern    = regexp.MustCompile(`^(?:Exception in thread "[^"]+" |[a-zA-Z0-9_$.]+(?:Exception|Error)(?::|$))`)
	phpFatalPattern   = regexp.MustCompile(`^(?:PHP )?(?:Fatal error|Uncaught [A-Za-z0-9_\\]+|Parse error|Warning):`)
	dotnetExcPattern  = regexp.MustCompile(`^(?:Unhandled exception\.|System\.[A-Za-z0-9_.]+Exception:|Microsoft\.[A-Za-z0-9_.]+Exception:)`)
	rubyBacktraceLine = regexp.MustCompile(`^(?:\t|\s+)from\s+\S+:\d+:in\s+`)
	rubyErrorHeader   = regexp.MustCompile(`^.+:\d+:in\s+` + "`" + `[^']+':.+\([A-Za-z0-9_:]+(?:Error|Exception)\)$`)
	rustFrameLine     = regexp.MustCompile(`^\s*(?:\d+:\s+|at\s+\S+:\d+)`)
	phpFrameLine      = regexp.MustCompile(`^(?:#\d+\s+|\s*thrown in\s+|Stack trace:)`)
	javaFrameLine     = regexp.MustCompile(`^(?:\s+at\s+[a-zA-Z0-9_$.<>]+\(|\s+\.\.\.\s+\d+\s+more|Caused by:\s+)`)
	dotnetFrameLine   = regexp.MustCompile(`^(?:\s+at\s+[A-Za-z0-9_.<>` + "`" + `]+\(|\s+---\s+End of inner exception stack trace\s+---|--->\s+)`)

	// Connection URL secret pattern covering postgres, mysql, mongodb, redis, rediss, and valkey.
	connectionURLSecretPattern = regexp.MustCompile(`(?i)((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis|rediss|valkey):\/\/)([^\s:@]+):([^\s@]+)@`)

	// Sensitive keys whose string values must be redacted inside StructuredData.
	sensitiveFieldKeys = map[string]bool{
		"password":            true,
		"passwd":              true,
		"secret":              true,
		"api_key":             true,
		"apikey":              true,
		"token":               true,
		"access_token":        true,
		"refresh_token":       true,
		"client_secret":       true,
		"private_key":         true,
		"authorization":       true,
		"proxy-authorization": true,
		"cookie":              true,
		"credential":          true,
		"credentials":         true,
	}
)

// StripANSI removes ANSI SGR, CSI, and OSC escape sequences from s.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') {
		return s
	}
	return ansiEscapePattern.ReplaceAllString(s, "")
}

// ParseStructuredAppLog attempts to parse a JSON-formatted application log line.
// When line is a valid JSON object, it extracts canonical message, normalized severity,
// and structured correlation/HTTP/error fields (with secret redaction applied).
func ParseStructuredAppLog(line string) (msg string, severity string, fields map[string]any, ok bool) {
	cleaned := strings.TrimSpace(StripANSI(line))
	if len(cleaned) < 2 || cleaned[0] != '{' || cleaned[len(cleaned)-1] != '}' {
		return "", "", nil, false
	}

	var raw map[string]any
	if err := json.Unmarshal([]byte(cleaned), &raw); err != nil || raw == nil {
		return "", "", nil, false
	}

	// Build normalized lowercase key lookup while preserving original values.
	lowerLookup := make(map[string]any, len(raw))
	for k, v := range raw {
		lowerLookup[strings.ToLower(k)] = v
	}

	// 1. Extract severity from level / severity / lvl
	severity = ""
	for _, key := range []string{"level", "severity", "lvl"} {
		if val, exists := lowerLookup[key]; exists && val != nil {
			severity = parseJSONSeverity(val)
			if severity != "" {
				break
			}
		}
	}

	// 2. Extract primary message from msg / message / event / log
	for _, key := range []string{"msg", "message", "event", "log"} {
		if val, exists := lowerLookup[key]; exists && val != nil {
			if s, isStr := val.(string); isStr && strings.TrimSpace(s) != "" {
				msg = strings.TrimSpace(StripANSI(s))
				break
			}
		}
	}

	// 3. Extract canonical fields into structured data
	fields = make(map[string]any)
	// Preserve raw fields (excluding primary message/level duplicates)
	for k, v := range raw {
		lk := strings.ToLower(k)
		if lk == "msg" || lk == "message" {
			continue
		}
		fields[k] = v
	}

	// Canonical correlation ID
	for _, key := range []string{"request_id", "req_id", "trace_id", "x-prime-request-id", "x_prime_request_id", "correlation_id"} {
		if val, exists := lowerLookup[key]; exists && val != nil {
			if s := strings.TrimSpace(fmt.Sprintf("%v", val)); s != "" {
				fields["request_id"] = s
				break
			}
		}
	}

	// Canonical HTTP fields
	if val, exists := lowerLookup["status_code"]; exists && val != nil {
		fields["status_code"] = val
	} else if val, exists := lowerLookup["status"]; exists && val != nil {
		fields["status_code"] = val
	}
	if val, exists := lowerLookup["method"]; exists && val != nil {
		fields["method"] = val
	}
	if val, exists := lowerLookup["path"]; exists && val != nil {
		fields["path"] = val
	} else if val, exists := lowerLookup["route"]; exists && val != nil {
		fields["path"] = val
	}
	if val, exists := lowerLookup["duration_ms"]; exists && val != nil {
		fields["duration_ms"] = val
	} else if val, exists := lowerLookup["latency_ms"]; exists && val != nil {
		fields["duration_ms"] = val
	}
	if val, exists := lowerLookup["error"]; exists && val != nil {
		fields["error"] = val
	} else if val, exists := lowerLookup["err"]; exists && val != nil {
		fields["error"] = val
	}

	// If message wasn't explicitly set in JSON, synthesize a readable one from error/method+path or fallback to cleaned JSON
	if msg == "" {
		if errVal, exists := fields["error"]; exists && errVal != nil {
			if errStr := strings.TrimSpace(fmt.Sprintf("%v", errVal)); errStr != "" {
				msg = errStr
			}
		}
	}
	if msg == "" {
		if mVal, hasM := fields["method"]; hasM {
			if pVal, hasP := fields["path"]; hasP {
				if stVal, hasS := fields["status_code"]; hasS {
					msg = fmt.Sprintf("%v %v %v", mVal, pVal, stVal)
				} else {
					msg = fmt.Sprintf("%v %v", mVal, pVal)
				}
			}
		}
	}
	if msg == "" {
		msg = cleaned
	}

	// Infer severity from HTTP status code or error field if JSON omitted level
	if severity == "" {
		if errVal, exists := fields["error"]; exists && errVal != nil && strings.TrimSpace(fmt.Sprintf("%v", errVal)) != "" {
			severity = SeverityError
		} else if stNum, okNum := toInt(fields["status_code"]); okNum {
			if stNum >= 500 {
				severity = SeverityError
			} else if stNum >= 400 {
				severity = SeverityWarn
			} else {
				severity = SeverityInfo
			}
		} else {
			severity = SeverityInfo
		}
	}

	fields = RedactStructuredData(fields)
	return msg, severity, fields, true
}

func parseJSONSeverity(val any) string {
	switch v := val.(type) {
	case string:
		trimmed := strings.TrimSpace(v)
		if trimmed == "" {
			return ""
		}
		if n, err := strconv.Atoi(trimmed); err == nil {
			return mapNumericSeverity(n)
		}
		return NormalizeSeverity(trimmed)
	case float64:
		return mapNumericSeverity(int(v))
	case int:
		return mapNumericSeverity(v)
	case int64:
		return mapNumericSeverity(int(v))
	default:
		return NormalizeSeverity(fmt.Sprintf("%v", val))
	}
}

// mapNumericSeverity handles Pino / Bunyan numeric log levels (10=TRACE, 20=DEBUG, 30=INFO, 40=WARN, 50=ERROR, 60=FATAL).
func mapNumericSeverity(n int) string {
	switch {
	case n >= 60:
		return SeverityFatal
	case n >= 50:
		return SeverityError
	case n >= 40:
		return SeverityWarn
	case n >= 30:
		return SeverityInfo
	case n > 0:
		return SeverityDebug
	default:
		return SeverityInfo
	}
}

func toInt(val any) (int, bool) {
	switch v := val.(type) {
	case int:
		return v, true
	case int64:
		return int(v), true
	case float64:
		return int(v), true
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		return n, err == nil
	default:
		return 0, false
	}
}

// InferSeverity infers severity from a log line without treating stderr as blanket ERROR.
// Precedence:
//  1. Parsed structured JSON level
//  2. Explicit word-boundary severity token (FATAL/CRITICAL > ERROR > WARN/WARNING > DEBUG/TRACE > INFO)
//  3. Panic or traceback header
//  4. Default INFO (preserving stream="stderr" cleanly for uvicorn/gunicorn/nginx/Go stderr info logs)
func InferSeverity(line string, stream string) string {
	cleaned := strings.TrimSpace(StripANSI(line))
	if cleaned == "" {
		return SeverityInfo
	}

	if _, sev, _, ok := ParseStructuredAppLog(cleaned); ok && sev != "" {
		return sev
	}

	// Check explicit word-boundary level tokens.
	// Inspect structured prefix tokens like "[INFO]", "INFO:", "level=info" first so a message like
	// "INFO: error_count=0" or "INFO: handling error page" isn't misclassified when an explicit leading
	// severity prefix is present.
	if sev, found := matchLeadingLevelToken(cleaned); found {
		return sev
	}

	if fatalTokenPattern.MatchString(cleaned) {
		return SeverityFatal
	}
	if errorTokenPattern.MatchString(cleaned) {
		return SeverityError
	}
	if warnTokenPattern.MatchString(cleaned) {
		return SeverityWarn
	}
	if infoTokenPattern.MatchString(cleaned) {
		return SeverityInfo
	}
	if debugTokenPattern.MatchString(cleaned) {
		return SeverityDebug
	}

	// Panic or traceback header
	if isAnyTracebackStart(cleaned) {
		return SeverityError
	}

	return SeverityInfo
}

var leadingLevelPattern = regexp.MustCompile(`(?i)^(?:\[?\d{4}[-/]\d{2}[-/]\d{2}[T ]\d{2}:\d{2}:\d{2}[^\]]*\]?\s*)?(?:\[\d+\]\s*)?(?:[\[\(]?(fatal|critical|crit|error|err|erro|warn|warning|info|notice|debug|trace)[\]\)]?[:\s]|level=(fatal|critical|error|warn|warning|info|debug|trace)\b)`)

func matchLeadingLevelToken(line string) (string, bool) {
	m := leadingLevelPattern.FindStringSubmatch(line)
	if len(m) == 0 {
		return "", false
	}
	tok := m[1]
	if tok == "" && len(m) > 2 {
		tok = m[2]
	}
	if tok == "" {
		return "", false
	}
	switch strings.ToUpper(tok) {
	case "FATAL", "CRITICAL", "CRIT":
		return SeverityFatal, true
	case "ERROR", "ERR", "ERRO":
		return SeverityError, true
	case "WARN", "WARNING":
		return SeverityWarn, true
	case "INFO", "NOTICE":
		return SeverityInfo, true
	case "DEBUG", "TRACE":
		return SeverityDebug, true
	}
	return "", false
}

// ParseLogLine parses a single container output line (with optional Docker RFC3339 timestamp prefix),
// strips ANSI sequences, parses structured JSON if present, and infers severity smartly.
func ParseLogLine(rawLine string, streamName string, fallbackTS time.Time) (LogItem, bool) {
	trimmed := strings.TrimRight(rawLine, "\r\n")
	if trimmed == "" {
		return LogItem{}, false
	}

	ts := fallbackTS
	if ts.IsZero() {
		ts = time.Now().UTC()
	}
	msg := trimmed

	parts := strings.SplitN(trimmed, " ", 2)
	if len(parts) == 2 {
		if parsedTS, parseErr := time.Parse(time.RFC3339Nano, parts[0]); parseErr == nil {
			ts = parsedTS.UTC()
			msg = parts[1]
		} else if parsedTS, parseErr := time.Parse(time.RFC3339, parts[0]); parseErr == nil {
			ts = parsedTS.UTC()
			msg = parts[1]
		}
	}

	// Strip ANSI escape codes from message while preserving leading indentation for tracebacks
	msg = StripANSI(msg)
	if strings.TrimSpace(msg) == "" {
		return LogItem{}, false
	}

	stream := NormalizeStream(streamName)

	// Try structured JSON app log first
	if parsedMsg, parsedSev, fields, ok := ParseStructuredAppLog(msg); ok {
		return LogItem{
			Stream:         stream,
			Severity:       parsedSev,
			Message:        parsedMsg,
			StructuredData: fields,
			Timestamp:      &ts,
		}, true
	}

	sev := InferSeverity(msg, stream)
	return LogItem{
		Stream:    stream,
		Severity:  sev,
		Message:   msg,
		Timestamp: &ts,
	}, true
}

// RedactStructuredData recursively scrubs sensitive values inside StructuredData maps and slices.
func RedactStructuredData(data map[string]interface{}) map[string]interface{} {
	if data == nil {
		return nil
	}
	cleaned := make(map[string]interface{}, len(data))
	for k, v := range data {
		lowerK := strings.ToLower(strings.TrimSpace(k))
		if sensitiveFieldKeys[lowerK] {
			if s, ok := v.(string); ok {
				if s != "" && !strings.Contains(s, "[REDACTED") {
					cleaned[k] = "[REDACTED_SECRET]"
					continue
				}
			}
		}
		cleaned[k] = redactAnyValue(v)
	}
	return cleaned
}

func redactAnyValue(v interface{}) interface{} {
	switch val := v.(type) {
	case string:
		return RedactSecrets(val)
	case map[string]interface{}:
		return RedactStructuredData(val)
	case map[string][]string:
		out := make(map[string][]string, len(val))
		for k, slice := range val {
			lowerK := strings.ToLower(strings.TrimSpace(k))
			if lowerK == "authorization" || lowerK == "proxy-authorization" {
				out[k] = []string{"[REDACTED]"}
				continue
			}
			if lowerK == "cookie" {
				out[k] = []string{"[REDACTED_COOKIES]"}
				continue
			}
			copied := make([]string, len(slice))
			for i, s := range slice {
				copied[i] = RedactSecrets(s)
			}
			out[k] = copied
		}
		return out
	case []interface{}:
		out := make([]interface{}, len(val))
		for i, elem := range val {
			out[i] = redactAnyValue(elem)
		}
		return out
	case []string:
		out := make([]string, len(val))
		for i, s := range val {
			out[i] = RedactSecrets(s)
		}
		return out
	default:
		return v
	}
}

func capTracebackBytes(tb string) string {
	if len(tb) <= MaxRawTracebackBytes {
		return tb
	}
	const suffix = "\n... [truncated]"
	limit := MaxRawTracebackBytes - len(suffix)
	if limit < 0 {
		return tb[:MaxRawTracebackBytes]
	}
	return tb[:limit] + suffix
}

func isPythonOrGoStart(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.HasPrefix(lower, "traceback (most recent call last):") ||
		strings.HasPrefix(msg, "panic:") ||
		strings.HasPrefix(msg, "fatal error:")
}

func isNodeErrorStart(msg string) bool {
	if strings.HasPrefix(msg, " ") || strings.HasPrefix(msg, "\t") {
		return false
	}
	if strings.HasPrefix(msg, "Error:") ||
		strings.HasPrefix(msg, "TypeError:") ||
		strings.HasPrefix(msg, "ReferenceError:") ||
		strings.HasPrefix(msg, "SyntaxError:") ||
		strings.HasPrefix(msg, "RangeError:") ||
		strings.HasPrefix(msg, "URIError:") ||
		strings.HasPrefix(msg, "EvalError:") {
		return true
	}
	if idx := strings.Index(msg, "Error: "); idx > 0 {
		prefix := msg[:idx]
		if !strings.ContainsAny(prefix, " \t:.") {
			return true
		}
	}
	return false
}

func isRustPanicStart(msg string) bool {
	return rustPanicPattern.MatchString(msg)
}

func isJavaExceptionStart(msg string) bool {
	if strings.HasPrefix(msg, " ") || strings.HasPrefix(msg, "\t") {
		return false
	}
	if strings.HasPrefix(msg, "Exception in thread \"") {
		return true
	}
	// Fully qualified Java class name ending in Exception or Error (e.g. java.lang.NullPointerException: ...)
	if strings.Contains(msg, ".") && javaExcPattern.MatchString(msg) {
		return true
	}
	return false
}

func isPHPExceptionStart(msg string) bool {
	return phpFatalPattern.MatchString(msg)
}

func isDotNetExceptionStart(msg string) bool {
	return dotnetExcPattern.MatchString(msg)
}

func isRubyExceptionStart(msg string) bool {
	return rubyErrorHeader.MatchString(msg)
}

func isAnyTracebackStart(msg string) bool {
	return isPythonOrGoStart(msg) ||
		isNodeErrorStart(msg) ||
		isRustPanicStart(msg) ||
		isJavaExceptionStart(msg) ||
		isPHPExceptionStart(msg) ||
		isDotNetExceptionStart(msg) ||
		isRubyExceptionStart(msg)
}

func isNodeContinuation(msg string) bool {
	trimmed := strings.TrimSpace(msg)
	return strings.HasPrefix(msg, "    at ") ||
		strings.HasPrefix(msg, "\tat ") ||
		strings.HasPrefix(trimmed, "at ") ||
		strings.HasPrefix(trimmed, "[cause]:")
}

func isTracebackContinuation(msg string) bool {
	return strings.HasPrefix(msg, " ") ||
		strings.HasPrefix(msg, "\t") ||
		strings.HasPrefix(msg, "goroutine ") ||
		strings.HasPrefix(msg, "[signal ") ||
		isNodeContinuation(msg)
}

func isPythonChainingNotice(msg string) bool {
	return strings.HasPrefix(msg, "During handling of the above exception, another exception occurred:") ||
		strings.HasPrefix(msg, "The above exception was the direct cause of the following exception:")
}

func detectTracebackMode(msg string) string {
	switch {
	case isPythonOrGoStart(msg):
		return "python_or_go"
	case isRustPanicStart(msg):
		return "rust"
	case isJavaExceptionStart(msg):
		return "java"
	case isPHPExceptionStart(msg):
		return "php"
	case isDotNetExceptionStart(msg):
		return "dotnet"
	case isRubyExceptionStart(msg):
		return "ruby"
	case isNodeErrorStart(msg):
		return "node"
	default:
		return ""
	}
}

func isModeContinuation(mode, msg string) bool {
	switch mode {
	case "node":
		return isNodeContinuation(msg)
	case "java":
		return javaFrameLine.MatchString(msg) || strings.HasPrefix(msg, "\t") || strings.HasPrefix(msg, "    at ")
	case "rust":
		trimmed := strings.TrimSpace(msg)
		return trimmed == "stack backtrace:" ||
			strings.HasPrefix(trimmed, "note:") ||
			rustFrameLine.MatchString(msg) ||
			strings.HasPrefix(msg, "  ") ||
			strings.HasPrefix(msg, "\t")
	case "ruby":
		return rubyBacktraceLine.MatchString(msg)
	case "php":
		return phpFrameLine.MatchString(msg) || strings.HasPrefix(msg, "  ") || strings.HasPrefix(msg, "\t")
	case "dotnet":
		return dotnetFrameLine.MatchString(msg) || strings.HasPrefix(msg, "   at ") || strings.HasPrefix(msg, "\tat ")
	default:
		return isTracebackContinuation(msg)
	}
}

// AggregateMultilineItems groups consecutive traceback or panic frames into a single LogItem.
// Supports Python 3 (including chained exceptions), Go panics, Node.js V8, Java/JVM, Rust, Ruby, PHP, and .NET.
// Enforces a strict 16 KB cap on StructuredData["raw_traceback"].
func AggregateMultilineItems(items []LogItem) []LogItem {
	if len(items) <= 1 {
		return items
	}

	var result []LogItem
	var currentGroup []LogItem
	var groupMode string

	flushGroup := func() {
		if len(currentGroup) == 0 {
			return
		}
		if len(currentGroup) == 1 {
			result = append(result, currentGroup[0])
			currentGroup = nil
			groupMode = ""
			return
		}

		base := currentGroup[0]
		var sb strings.Builder
		for i, itm := range currentGroup {
			if i > 0 {
				sb.WriteString("\n")
			}
			sb.WriteString(itm.Message)
		}
		fullText := capTracebackBytes(RedactSecrets(sb.String()))

		summary := base.Message
		if groupMode == "python_or_go" {
			lastLine := currentGroup[len(currentGroup)-1].Message
			if strings.Contains(lastLine, ": ") && !strings.HasPrefix(lastLine, " ") && !strings.HasPrefix(lastLine, "\t") {
				summary = lastLine
			}
		}

		if base.StructuredData == nil {
			base.StructuredData = make(map[string]interface{})
		}
		base.StructuredData["is_multiline"] = true
		base.StructuredData["line_count"] = len(currentGroup)
		base.StructuredData["raw_traceback"] = fullText
		base.Severity = SeverityError
		base.Message = summary
		result = append(result, base)
		currentGroup = nil
		groupMode = ""
	}

	startNewOrAppend := func(item LogItem) {
		if mode := detectTracebackMode(item.Message); mode != "" {
			currentGroup = append(currentGroup, item)
			groupMode = mode
		} else {
			result = append(result, item)
		}
	}

	for _, item := range items {
		if len(currentGroup) == 0 {
			startNewOrAppend(item)
			continue
		}

		if groupMode == "python_or_go" {
			if isTracebackContinuation(item.Message) || isPythonChainingNotice(item.Message) ||
				strings.HasPrefix(strings.ToLower(item.Message), "traceback (most recent call last):") {
				currentGroup = append(currentGroup, item)
				continue
			}
			lastMsg := currentGroup[len(currentGroup)-1].Message
			if isTracebackContinuation(lastMsg) && (strings.Contains(item.Message, "Error") || strings.Contains(item.Message, "Exception") || strings.Contains(item.Message, ":")) {
				currentGroup = append(currentGroup, item)
				// Do not flush immediately in case a Python 3 chained exception notice follows on the next line
				continue
			}
			flushGroup()
			startNewOrAppend(item)
			continue
		}

		if isModeContinuation(groupMode, item.Message) {
			currentGroup = append(currentGroup, item)
			continue
		}

		flushGroup()
		startNewOrAppend(item)
	}

	flushGroup()
	return result
}
