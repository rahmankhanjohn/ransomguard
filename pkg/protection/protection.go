package protection

import (
	"fmt"
	"sync"
	"time"

	"github.com/rahmankhanjohn/ransomguard/pkg/detector"
)

// ProtectionStatus represents the protection state of a system.
type ProtectionStatus string

const (
	ProtectionStatusActive   ProtectionStatus = "active"
	ProtectionStatusPaused   ProtectionStatus = "paused"
	ProtectionStatusDisabled ProtectionStatus = "disabled"
	ProtectionStatusError    ProtectionStatus = "error"
)

// ProtectionRule defines a rule for protecting files/directories.
type ProtectionRule struct {
	ID              string    `json:"id"`
	Name            string    `json:"name"`
	Path            string    `json:"path"`             // Path to protect
	Recursive       bool      `json:"recursive"`        // Recursively protect subdirectories
	BlockExtensions []string  `json:"block_extensions"` // Extensions to block
	AllowList       []string  `json:"allow_list"`       // Files/paths to exclude
	Enabled         bool      `json:"enabled"`
	CreatedAt       time.Time `json:"created_at"`
}

// ProtectionEvent represents a protection event (blocked access, etc.).
type ProtectionEvent struct {
	ID        string    `json:"id"`
	Timestamp time.Time `json:"timestamp"`
	EventType string    `json:"event_type"` // "blocked", "alerted", "quarantined"
	FilePath  string    `json:"file_path"`
	Reason    string    `json:"reason"`
	Severity  string    `json:"severity"` // "low", "medium", "high", "critical"
}

// ProtectionManager manages protection rules and events.
type ProtectionManager struct {
	rules    map[string]*ProtectionRule
	rulesMu  sync.RWMutex
	events   []ProtectionEvent
	eventsMu sync.RWMutex
	status   ProtectionStatus
	statusMu sync.RWMutex
}

// NewProtectionManager creates a new protection manager.
func NewProtectionManager() *ProtectionManager {
	return &ProtectionManager{
		rules:  make(map[string]*ProtectionRule),
		events: make([]ProtectionEvent, 0),
		status: ProtectionStatusActive,
	}
}

// AddRule adds a protection rule.
func (m *ProtectionManager) AddRule(rule *ProtectionRule) {
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	m.rules[rule.ID] = rule
}

// RemoveRule removes a protection rule by ID.
func (m *ProtectionManager) RemoveRule(id string) {
	m.rulesMu.Lock()
	defer m.rulesMu.Unlock()
	delete(m.rules, id)
}

// GetRule returns a protection rule by ID.
func (m *ProtectionManager) GetRule(id string) (*ProtectionRule, bool) {
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	rule, ok := m.rules[id]
	return rule, ok
}

// ListRules returns all protection rules.
func (m *ProtectionManager) ListRules() []*ProtectionRule {
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()
	rules := make([]*ProtectionRule, 0, len(m.rules))
	for _, rule := range m.rules {
		rules = append(rules, rule)
	}
	return rules
}

// CheckFile checks if a file operation should be blocked based on rules.
func (m *ProtectionManager) CheckFile(filePath string) (bool, string) {
	m.rulesMu.RLock()
	defer m.rulesMu.RUnlock()

	for _, rule := range m.rules {
		if !rule.Enabled {
			continue
		}
		if !isPathUnder(filePath, rule.Path) {
			continue
		}
		// Check allow list first
		if isPathAllowed(filePath, rule.AllowList) {
			continue
		}
		// Check blocked extensions
		for _, ext := range rule.BlockExtensions {
			if hasExtension(filePath, ext) {
				return true, fmt.Sprintf("Blocked by rule %s: extension %s is blocked", rule.ID, ext)
			}
		}
	}
	return false, ""
}

// RecordEvent records a protection event.
func (m *ProtectionManager) RecordEvent(eventType, filePath, reason, severity string) {
	m.eventsMu.Lock()
	defer m.eventsMu.Unlock()
	event := ProtectionEvent{
		ID:        fmt.Sprintf("evt-%d", time.Now().UnixNano()),
		Timestamp: time.Now(),
		EventType: eventType,
		FilePath:  filePath,
		Reason:    reason,
		Severity:  severity,
	}
	m.events = append(m.events, event)
}

// GetEvents returns all protection events, optionally filtered by severity.
func (m *ProtectionManager) GetEvents(severity string) []ProtectionEvent {
	m.eventsMu.RLock()
	defer m.eventsMu.RUnlock()
	if severity == "" {
		events := make([]ProtectionEvent, len(m.events))
		copy(events, m.events)
		return events
	}
	var filtered []ProtectionEvent
	for _, event := range m.events {
		if event.Severity == severity {
			filtered = append(filtered, event)
		}
	}
	return filtered
}

// SetStatus sets the protection status.
func (m *ProtectionManager) SetStatus(status ProtectionStatus) {
	m.statusMu.Lock()
	defer m.statusMu.Unlock()
	m.status = status
}

// GetStatus returns the current protection status.
func (m *ProtectionManager) GetStatus() ProtectionStatus {
	m.statusMu.RLock()
	defer m.statusMu.RUnlock()
	return m.status
}

// isPathAllowed checks if a file path is in the allow list.
func isPathAllowed(filePath string, allowList []string) bool {
	for _, allowed := range allowList {
		if allowed == filePath || isPathUnder(filePath, allowed) {
			return true
		}
	}
	return false
}

// isPathUnder checks if a file path is under a given directory (or is the
// directory itself). An empty dir matches nothing. Both separators are
// accepted so rules written with "/" also work on Windows.
func isPathUnder(filePath, dir string) bool {
	if dir == "" {
		return false
	}
	if filePath == dir {
		return true
	}
	if len(filePath) <= len(dir) || filePath[:len(dir)] != dir {
		return false
	}
	// "/var/www/file" is under "/var/www", but "/var/wwwfoo" is not.
	next := filePath[len(dir)]
	trailing := dir[len(dir)-1]
	return next == '/' || next == '\\' || trailing == '/' || trailing == '\\'
}

// hasExtension checks if a file has the given extension. An empty extension
// matches nothing, so a misconfigured rule cannot block every file.
func hasExtension(filePath, ext string) bool {
	if ext == "" {
		return false
	}
	return len(filePath) >= len(ext) && filePath[len(filePath)-len(ext):] == ext
}

// ProtectDirectory adds a protection rule for an entire directory.
func (m *ProtectionManager) ProtectDirectory(dir string, name string) string {
	ruleID := fmt.Sprintf("rule-%d", time.Now().UnixNano())
	rule := &ProtectionRule{
		ID:        ruleID,
		Name:      name,
		Path:      dir,
		Recursive: true,
		BlockExtensions: []string{
			".locked", ".encrypted", ".enc", ".crypt", ".crypto",
			".ransom", ".lock", ".locky", ".cerber", ".zepto",
			".osiris", ".thor", ".cryptolocker", ".teslacrypt",
		},
		Enabled:   true,
		CreatedAt: time.Now(),
	}
	m.AddRule(rule)
	return ruleID
}

// GetStats returns protection statistics.
func (m *ProtectionManager) GetStats() map[string]interface{} {
	m.rulesMu.RLock()
	rulesCount := len(m.rules)
	enabledCount := 0
	for _, rule := range m.rules {
		if rule.Enabled {
			enabledCount++
		}
	}
	m.rulesMu.RUnlock()

	m.eventsMu.RLock()
	eventsCount := len(m.events)
	highSeverityCount := 0
	for _, event := range m.events {
		if event.Severity == "high" || event.Severity == "critical" {
			highSeverityCount++
		}
	}
	m.eventsMu.RUnlock()

	return map[string]interface{}{
		"total_rules":   rulesCount,
		"enabled_rules": enabledCount,
		"total_events":  eventsCount,
		"high_severity": highSeverityCount,
		"status":        string(m.GetStatus()),
	}
}

// ScanAndProtect scans a directory and adds any suspicious files to protection.
func (m *ProtectionManager) ScanAndProtect(dir string) ([]detector.DetectionResult, error) {
	results, err := detector.ScanDirectory(dir)
	if err != nil {
		return nil, err
	}

	highRisk := detector.GetHighRiskFiles(results)
	for _, result := range highRisk {
		m.RecordEvent("alerted", result.FilePath, fmt.Sprintf("Suspicious file detected (score: %.2f)", result.RiskScore), "high")
	}

	return highRisk, nil
}
