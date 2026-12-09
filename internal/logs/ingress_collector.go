// Package logs provides Caddy edge ingress access log parsing, request correlation, and telemetry harvesting.
package logs

import (
	"bufio"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"
)

// HeaderXPrimeRequestID is the canonical HTTP request correlation header (ADR-0004).
const HeaderXPrimeRequestID = "X-Prime-Request-Id"

// uuidv7Regex matches a compliant RFC 9562 UUIDv7 string.
var uuidv7Regex = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// uuidv4Regex matches a compliant RFC 4122 UUIDv4 string.
var uuidv4Regex = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

// IsValidUUIDv7 returns true if s is a valid RFC 9562 UUIDv7 string.
func IsValidUUIDv7(s string) bool {
	return uuidv7Regex.MatchString(strings.TrimSpace(s))
}

// GenerateUUIDv7 generates a compliant RFC 9562 v7 UUID string.
func GenerateUUIDv7() string {
	var b [16]byte
	now := time.Now().UnixMilli()
	b[0] = byte(now >> 40)
	b[1] = byte(now >> 32)
	b[2] = byte(now >> 24)
	b[3] = byte(now >> 16)
	b[4] = byte(now >> 8)
	b[5] = byte(now)
	_, _ = rand.Read(b[6:])
	b[6] = (b[6] & 0x0f) | 0x70 // Version 7
	b[8] = (b[8] & 0x3f) | 0x80 // Variant 10
	return fmt.Sprintf("%08x-%04x-%04x-%04x-%012x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// EnsureRequestID returns existing if non-empty (preserving valid UUIDv7/v4 or correlation ID),
// or generates a fresh RFC 9562 UUIDv7 when missing.
func EnsureRequestID(existing string) string {
	trimmed := strings.TrimSpace(existing)
	if trimmed != "" {
		return trimmed
	}
	return GenerateUUIDv7()
}

// caddySensitiveQueryRegex strips passwords, tokens, API keys, and session IDs from URLs.
var caddySensitiveQueryRegex = regexp.MustCompile(`(?i)(token|key|api_key|secret|password|passwd|auth|access_token|refresh_token|session_id|client_secret|private_key|credential)=([^&]+)`)

// CaddyAccessLogEntry models Caddy v2's structured JSON access log format.
type CaddyAccessLogEntry struct {
	Level       string              `json:"level"`
	Ts          json.RawMessage     `json:"ts"`
	Logger      string              `json:"logger"`
	Msg         string              `json:"msg"`
	UUID        string              `json:"uuid,omitempty"`
	Request     CaddyRequestDetails `json:"request"`
	BytesRead   int64               `json:"bytes_read"`
	Duration    float64             `json:"duration"` // Duration in seconds
	Size        int64               `json:"size"`
	Status      int                 `json:"status"`
	RespHeaders map[string][]string `json:"resp_headers"`
}

// CaddyRequestDetails captures incoming HTTP request metadata.
type CaddyRequestDetails struct {
	RemoteIP   string              `json:"remote_ip"`
	RemotePort string              `json:"remote_port"`
	Proto      string              `json:"proto"`
	Method     string              `json:"method"`
	Host       string              `json:"host"`
	URI        string              `json:"uri"`
	Headers    map[string][]string `json:"headers"`
}

// SanitizeURI redacts secrets and credentials from query parameters.
func SanitizeURI(rawURI string) string {
	if rawURI == "" {
		return "/"
	}
	// Redact sensitive query parameters
	sanitized := caddySensitiveQueryRegex.ReplaceAllString(rawURI, "$1=[REDACTED]")
	return sanitized
}

// ExtractRequestID extracts the canonical X-Prime-Request-Id from request or response headers.
// If present in request or response headers (or top-level entry UUID), it is preserved.
func ExtractRequestID(entry *CaddyAccessLogEntry) string {
	if entry == nil {
		return ""
	}
	// 1. Check request headers (preferred if injected by edge or forwarded)
	if entry.Request.Headers != nil {
		for k, v := range entry.Request.Headers {
			if strings.EqualFold(k, HeaderXPrimeRequestID) || strings.EqualFold(k, "X-Request-Id") {
				if len(v) > 0 && strings.TrimSpace(v[0]) != "" {
					return strings.TrimSpace(v[0])
				}
			}
		}
	}
	// 2. Check response headers (if echoed by Caddy)
	if entry.RespHeaders != nil {
		for k, v := range entry.RespHeaders {
			if strings.EqualFold(k, HeaderXPrimeRequestID) || strings.EqualFold(k, "X-Request-Id") {
				if len(v) > 0 && strings.TrimSpace(v[0]) != "" {
					return strings.TrimSpace(v[0])
				}
			}
		}
	}
	// 3. Check top-level Caddy uuid field if present
	if strings.TrimSpace(entry.UUID) != "" {
		return strings.TrimSpace(entry.UUID)
	}
	return ""
}

// ExtractOrGenerateRequestID extracts the request ID from entry or generates a fresh RFC 9562 UUIDv7 when missing.
func ExtractOrGenerateRequestID(entry *CaddyAccessLogEntry) string {
	if id := ExtractRequestID(entry); id != "" {
		return id
	}
	return GenerateUUIDv7()
}

// ParseCaddyAccessLogLine transforms a raw Caddy JSON access line into a normalized LogItem.
func ParseCaddyAccessLogLine(line string, domainMap map[string]string) (*LogItem, error) {
	trimmed := strings.TrimSpace(line)
	if trimmed == "" {
		return nil, fmt.Errorf("empty log line")
	}

	var entry CaddyAccessLogEntry
	if err := json.Unmarshal([]byte(trimmed), &entry); err != nil {
		return nil, fmt.Errorf("invalid caddy json access log: %w", err)
	}

	if entry.Request.Headers != nil {
		entry.Request.Headers = RedactAuthHeaders(entry.Request.Headers)
	}

	reqID := ExtractOrGenerateRequestID(&entry)
	sanitizedURI := SanitizeURI(entry.Request.URI)
	durationMs := entry.Duration * 1000.0

	// Resolve ResourceID using authoritative domain mapping or domain slug
	hostClean := strings.ToLower(entry.Request.Host)
	if idx := strings.Index(hostClean, ":"); idx != -1 {
		hostClean = hostClean[:idx]
	}

	resourceID := ""
	if domainMap != nil {
		if mappedID, ok := domainMap[hostClean]; ok && mappedID != "" {
			resourceID = mappedID
		}
	}
	if resourceID == "" {
		// Fallback: derive from subdomain (e.g. sambackend.primecloud.cloud -> sambackend)
		parts := strings.Split(hostClean, ".")
		if len(parts) >= 2 {
			resourceID = parts[0]
		} else {
			resourceID = hostClean
		}
	}

	// Status code severity normalization
	severity := SeverityInfo
	if entry.Status >= 500 {
		severity = SeverityError
	} else if entry.Status >= 400 {
		severity = SeverityWarn
	}

	// Clean formatted summary message (e.g. "GET /api/v1/salon/services 500 (45.2ms)")
	msg := fmt.Sprintf("%s %s %d (%.1fms)", entry.Request.Method, sanitizedURI, entry.Status, durationMs)

	// Timestamp
	var ts time.Time
	if len(entry.Ts) > 0 {
		var tsFloat float64
		if err := json.Unmarshal(entry.Ts, &tsFloat); err == nil && tsFloat > 0 {
			sec := int64(tsFloat)
			nsec := int64((tsFloat - float64(sec)) * 1e9)
			ts = time.Unix(sec, nsec).UTC()
		} else {
			var tsStr string
			if err := json.Unmarshal(entry.Ts, &tsStr); err == nil && tsStr != "" {
				if parsedTs, err := time.Parse(time.RFC3339Nano, tsStr); err == nil {
					ts = parsedTs.UTC()
				} else if parsedTs, err := time.Parse(time.RFC3339, tsStr); err == nil {
					ts = parsedTs.UTC()
				}
			}
		}
	}
	if ts.IsZero() {
		ts = time.Now().UTC()
	}

	// Build structured HTTP metadata
	httpMeta := map[string]interface{}{
		"method":      entry.Request.Method,
		"host":        entry.Request.Host,
		"route":       sanitizedURI,
		"status_code": entry.Status,
		"duration_ms": durationMs,
		"client_ip":   entry.Request.RemoteIP,
		"bytes_sent":  entry.Size,
		"bytes_read":  entry.BytesRead,
	}
	if entry.Request.Headers != nil {
		httpMeta["headers"] = entry.Request.Headers
	}
	structuredData := map[string]interface{}{
		"status_code": entry.Status,
		"duration_ms": durationMs,
		"bytes_sent":  entry.Size,
		"size":        entry.Size,
		"bytes_read":  entry.BytesRead,
		"http":        httpMeta,
	}
	if reqID != "" {
		structuredData["request_id"] = reqID
		httpMeta["request_id"] = reqID
	}

	return &LogItem{
		ResourceID:     resourceID,
		ResourceType:   ResourceTypeIngress,
		Stream:         StreamAccess,
		Severity:       severity,
		Message:        msg,
		StructuredData: structuredData,
		Timestamp:      &ts,
	}, nil
}

// ParseCaddyAccessStream reads newline-delimited Caddy access log lines and returns parsed LogItems.
func ParseCaddyAccessStream(reader io.Reader, domainMap map[string]string) ([]LogItem, error) {
	scanner := bufio.NewScanner(reader)
	// Support up to 1MB log lines for large headers
	buf := make([]byte, 64*1024)
	scanner.Buffer(buf, 1024*1024)

	var items []LogItem
	for scanner.Scan() {
		line := scanner.Text()
		if strings.TrimSpace(line) == "" {
			continue
		}
		item, err := ParseCaddyAccessLogLine(line, domainMap)
		if err != nil {
			continue // Skip unparseable line
		}
		items = append(items, *item)
	}

	return items, scanner.Err()
}

// RedactAuthHeaders removes Authorization and Cookie tokens from Caddy log structures.
func RedactAuthHeaders(headers map[string][]string) map[string][]string {
	if headers == nil {
		return nil
	}
	cleaned := make(map[string][]string, len(headers))
	for k, v := range headers {
		lowerK := strings.ToLower(k)
		if lowerK == "authorization" || lowerK == "proxy-authorization" {
			cleaned[k] = []string{"[REDACTED]"}
		} else if lowerK == "cookie" {
			// Scrub cookie values
			cleaned[k] = []string{"[REDACTED_COOKIES]"}
		} else {
			cleaned[k] = v
		}
	}
	return cleaned
}

// CaddyLogTailer tracks file offsets, detects log rotation, handles partial line writes,
// and streams new parsed LogItems to the agent harvester.
type CaddyLogTailer struct {
	mu           sync.Mutex
	filePath     string
	lastOffset   int64
	lastFileInfo os.FileInfo
	lastInode    uint64
	lastFileID   string
	offsetStore  FileOffsetStore
	offsetLoaded bool
	partial      string
	domainMap    map[string]string
	logger       *slog.Logger
}

// NewCaddyLogTailer constructs an offset-tracking tailer for Caddy's access log file.
func NewCaddyLogTailer(filePath string, domainMap map[string]string, logger *slog.Logger) *CaddyLogTailer {
	if filePath == "" {
		filePath = os.Getenv("PRIMECLOUD_CADDY_ACCESS_LOG")
		if filePath == "" {
			filePath = "/var/log/primecloud/caddy-access.log"
		}
	}
	if logger == nil {
		logger = slog.Default()
	}
	dm := make(map[string]string, len(domainMap))
	for k, v := range domainMap {
		dm[normalizeDomainHost(k)] = v
	}
	return &CaddyLogTailer{
		filePath:  filePath,
		domainMap: dm,
		logger:    logger.With("component", "caddy_log_tailer"),
	}
}

func normalizeDomainHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if idx := strings.Index(h, ":"); idx != -1 {
		h = h[:idx]
	}
	return h
}

// SetCursorStore attaches a durable FileOffsetStore to persist Caddy access log inode + byte offset across restarts.
func (t *CaddyLogTailer) SetCursorStore(store FileOffsetStore) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.offsetStore = store
	t.offsetLoaded = false
}

// UpdateDomainMapping thread-safely maps a domain host to its canonical application ResourceID.
func (t *CaddyLogTailer) UpdateDomainMapping(host, resourceID string) {
	cleanHost := normalizeDomainHost(host)
	cleanRes := strings.TrimSpace(resourceID)
	if cleanHost == "" || cleanRes == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.domainMap == nil {
		t.domainMap = make(map[string]string)
	}
	t.domainMap[cleanHost] = cleanRes
}

// RemoveDomainMapping thread-safely removes a domain host mapping.
func (t *CaddyLogTailer) RemoveDomainMapping(host string) {
	cleanHost := normalizeDomainHost(host)
	if cleanHost == "" {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.domainMap != nil {
		delete(t.domainMap, cleanHost)
	}
}

// GetDomainMapping returns the canonical ResourceID currently mapped for host.
func (t *CaddyLogTailer) GetDomainMapping(host string) (string, bool) {
	cleanHost := normalizeDomainHost(host)
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.domainMap == nil {
		return "", false
	}
	res, ok := t.domainMap[cleanHost]
	return res, ok
}

// DrainNewLogs reads all complete lines appended to the log file since last offset.
// Detects rotation (truncation or file identity change), buffers incomplete trailing lines, and parses valid lines.
func (t *CaddyLogTailer) DrainNewLogs() ([]LogItem, error) {
	t.mu.Lock()
	defer t.mu.Unlock()

	f, err := os.Open(t.filePath)
	if err != nil {
		if os.IsNotExist(err) {
			// File not created yet by Caddy; normal during initial startup
			return nil, nil
		}
		return nil, fmt.Errorf("failed to open caddy access log: %w", err)
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return nil, fmt.Errorf("failed to stat caddy access log: %w", err)
	}

	curSize := stat.Size()
	curInode, curFileID := extractFileIdentity(stat)

	// Restore durable inode + byte offset on first drain after restart
	if !t.offsetLoaded && t.offsetStore != nil {
		t.offsetLoaded = true
		if saved, ok := t.offsetStore.GetFileOffset(CaddyAccessLogCursorKey); ok && saved.Offset > 0 {
			sameIdentity := true
			if saved.FileID != "" && curFileID != "" && saved.FileID != curFileID {
				sameIdentity = false
			} else if saved.Inode != 0 && curInode != 0 && saved.Inode != curInode {
				sameIdentity = false
			}
			if sameIdentity && curSize >= saved.Offset {
				t.lastOffset = saved.Offset
				t.lastInode = curInode
				t.lastFileID = curFileID
				t.logger.Info("caddy_access_log_resumed_from_checkpoint",
					"offset", t.lastOffset,
					"inode", curInode,
					"size", curSize,
				)
			} else {
				t.logger.Info("caddy_access_log_checkpoint_reset_rotated",
					"saved_offset", saved.Offset,
					"cur_size", curSize,
					"saved_inode", saved.Inode,
					"cur_inode", curInode,
				)
			}
		}
	}

	// Detect log rotation via file identity (e.g. rename-and-recreate rotation where the new file
	// is already larger than lastOffset, or inode/file-index has changed) or in-place truncation.
	isRotated := false
	if t.lastFileInfo != nil && !os.SameFile(t.lastFileInfo, stat) {
		isRotated = true
	} else if t.lastFileID != "" && curFileID != "" && t.lastFileID != curFileID {
		isRotated = true
	} else if curSize < t.lastOffset {
		isRotated = true
	}

	if isRotated {
		t.logger.Info("caddy_access_log_rotated", "old_offset", t.lastOffset, "new_size", curSize)
		t.lastOffset = 0
		t.partial = ""
	}

	t.lastFileInfo = stat
	t.lastInode = curInode
	t.lastFileID = curFileID

	// No new data written
	if curSize == t.lastOffset {
		return nil, nil
	}

	if _, err := f.Seek(t.lastOffset, io.SeekStart); err != nil {
		return nil, fmt.Errorf("failed to seek caddy access log: %w", err)
	}

	readBytes, err := io.ReadAll(f)
	if err != nil {
		return nil, fmt.Errorf("failed to read caddy access log: %w", err)
	}

	if len(readBytes) == 0 {
		return nil, nil
	}

	// Advance offset by bytes read
	t.lastOffset += int64(len(readBytes))

	// Prepend leftover partial chunk from previous cycle if any
	chunk := t.partial + string(readBytes)
	t.partial = ""

	// If the chunk doesn't end with newline, preserve the trailing partial fragment
	if !strings.HasSuffix(chunk, "\n") {
		lastNewline := strings.LastIndex(chunk, "\n")
		if lastNewline == -1 {
			// Entire chunk is partial; wait for next read
			t.partial = chunk
			return nil, nil
		}
		t.partial = chunk[lastNewline+1:]
		chunk = chunk[:lastNewline+1]
	}

	// Persist durable checkpoint only up to the end of the last complete line
	if t.offsetStore != nil {
		committedOffset := t.lastOffset - int64(len(t.partial))
		if committedOffset < 0 {
			committedOffset = 0
		}
		_ = t.offsetStore.SetFileOffset(CaddyAccessLogCursorKey, FileOffsetCursor{
			Offset: committedOffset,
			Inode:  curInode,
			FileID: curFileID,
			Size:   curSize,
		})
	}

	var items []LogItem
	lines := strings.Split(chunk, "\n")
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		item, err := ParseCaddyAccessLogLine(trimmed, t.domainMap)
		if err != nil {
			t.logger.Debug("caddy_access_line_parse_skipped", "line", trimmed, "error", err)
			continue
		}
		items = append(items, *item)
	}

	return items, nil
}
