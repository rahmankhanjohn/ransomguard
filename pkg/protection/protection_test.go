package protection

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
	"time"
)

func TestNewProtectionManager(t *testing.T) {
	m := NewProtectionManager()
	if m == nil {
		t.Fatal("expected non-nil protection manager")
	}
	if m.GetStatus() != ProtectionStatusActive {
		t.Errorf("expected initial status active, got %s", m.GetStatus())
	}
}

func TestAddAndGetRule(t *testing.T) {
	m := NewProtectionManager()
	rule := &ProtectionRule{
		ID:              "rule-1",
		Name:            "Block crypt extensions",
		Path:            "/var/www",
		Recursive:       true,
		BlockExtensions: []string{".crypt", ".locked"},
		Enabled:         true,
		CreatedAt:       time.Now(),
	}

	m.AddRule(rule)

	got, ok := m.GetRule("rule-1")
	if !ok {
		t.Error("expected rule to be found")
	}
	if got.ID != "rule-1" {
		t.Errorf("expected rule ID rule-1, got %s", got.ID)
	}
}

func TestRemoveRule(t *testing.T) {
	m := NewProtectionManager()
	rule := &ProtectionRule{
		ID:              "rule-1",
		Name:            "Test rule",
		Path:            "/var/www",
		BlockExtensions: []string{".crypt"},
		Enabled:         true,
		CreatedAt:       time.Now(),
	}
	m.AddRule(rule)

	m.RemoveRule("rule-1")

	if _, ok := m.GetRule("rule-1"); ok {
		t.Error("expected rule to be removed")
	}
}

func TestListRules(t *testing.T) {
	m := NewProtectionManager()
	for i := 0; i < 3; i++ {
		m.AddRule(&ProtectionRule{
			ID:              fmt.Sprintf("rule-%d", i),
			Name:            fmt.Sprintf("Rule %d", i),
			Path:            "/var/www",
			BlockExtensions: []string{".crypt"},
			Enabled:         true,
			CreatedAt:       time.Now(),
		})
	}

	rules := m.ListRules()
	if len(rules) != 3 {
		t.Errorf("expected 3 rules, got %d", len(rules))
	}
}

func TestCheckFileBlocked(t *testing.T) {
	m := NewProtectionManager()
	m.AddRule(&ProtectionRule{
		ID:              "rule-1",
		Name:            "Block ransomware extensions",
		Path:            "/var/www",
		Recursive:       true,
		BlockExtensions: []string{".crypt", ".locked", ".encrypted"},
		Enabled:         true,
		CreatedAt:       time.Now(),
	})

	blocked, reason := m.CheckFile("/var/www/important.crypt")
	if !blocked {
		t.Error("expected .crypt file to be blocked")
	}
	if reason == "" {
		t.Error("expected non-empty block reason")
	}

	blocked, reason = m.CheckFile("/var/www/clean.txt")
	if blocked {
		t.Error("expected .txt file to not be blocked")
	}
	if reason != "" {
		t.Errorf("expected empty reason for clean file, got %s", reason)
	}
}

func TestCheckFileAllowList(t *testing.T) {
	m := NewProtectionManager()
	m.AddRule(&ProtectionRule{
		ID:              "rule-1",
		Name:            "Block with allowlist",
		Path:            "/var/www",
		Recursive:       true,
		BlockExtensions: []string{".crypt"},
		AllowList:       []string{"/var/www/important.crypt"},
		Enabled:         true,
		CreatedAt:       time.Now(),
	})

	blocked, _ := m.CheckFile("/var/www/important.crypt")
	if blocked {
		t.Error("expected allowlisted file to not be blocked")
	}

	blocked, _ = m.CheckFile("/var/www/malware.crypt")
	if !blocked {
		t.Error("expected non-allowlisted .crypt file to be blocked")
	}
}

func TestDisabledRule(t *testing.T) {
	m := NewProtectionManager()
	m.AddRule(&ProtectionRule{
		ID:              "rule-1",
		Name:            "Disabled rule",
		Path:            "/var/www",
		BlockExtensions: []string{".crypt"},
		Enabled:         false,
		CreatedAt:       time.Now(),
	})

	blocked, _ := m.CheckFile("/var/www/malware.crypt")
	if blocked {
		t.Error("expected disabled rule to not block files")
	}
}

func TestRecordAndGetEvents(t *testing.T) {
	m := NewProtectionManager()
	m.RecordEvent("blocked", "/var/www/malware.crypt", "Extension .crypt is blocked", "high")
	m.RecordEvent("alerted", "/var/www/suspicious.encrypted", "High entropy detected", "medium")

	events := m.GetEvents("")
	if len(events) != 2 {
		t.Errorf("expected 2 events, got %d", len(events))
	}

	highEvents := m.GetEvents("high")
	if len(highEvents) != 1 {
		t.Errorf("expected 1 high severity event, got %d", len(highEvents))
	}
}

func TestSetAndGetStatus(t *testing.T) {
	m := NewProtectionManager()
	m.SetStatus(ProtectionStatusPaused)
	if m.GetStatus() != ProtectionStatusPaused {
		t.Errorf("expected status paused, got %s", m.GetStatus())
	}

	m.SetStatus(ProtectionStatusError)
	if m.GetStatus() != ProtectionStatusError {
		t.Errorf("expected status error, got %s", m.GetStatus())
	}
}

func TestScanAndProtect(t *testing.T) {
	m := NewProtectionManager()

	// Create a temp directory with a suspicious file
	tmpDir := t.TempDir()
	suspiciousFile := tmpDir + "/malware.crypt"
	if err := os.WriteFile(suspiciousFile, []byte("encrypted data"), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	results, err := m.ScanAndProtect(tmpDir)
	if err != nil {
		t.Fatalf("ScanAndProtect returned error: %v", err)
	}

	if len(results) == 0 {
		t.Error("expected at least one suspicious result")
	}

	events := m.GetEvents("")
	if len(events) == 0 {
		t.Error("expected protection events to be recorded")
	}
}

func TestGetStats(t *testing.T) {
	m := NewProtectionManager()
	stats := m.GetStats()
	if stats["total_rules"] != 0 {
		t.Errorf("expected 0 total rules, got %v", stats["total_rules"])
	}
	if stats["status"] != "active" {
		t.Errorf("expected status active, got %v", stats["status"])
	}
}

func TestProtectionRuleJSON(t *testing.T) {
	rule := &ProtectionRule{
		ID:              "rule-1",
		Name:            "Test rule",
		Path:            "/var/www",
		Recursive:       true,
		BlockExtensions: []string{".crypt"},
		Enabled:         true,
		CreatedAt:       time.Now(),
	}

	data, err := json.Marshal(rule)
	if err != nil {
		t.Fatalf("failed to marshal rule: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}
}

func TestProtectionEventJSON(t *testing.T) {
	event := ProtectionEvent{
		ID:        "evt-1",
		EventType: "blocked",
		FilePath:  "/var/www/malware.crypt",
		Reason:    "Blocked extension",
		Severity:  "high",
	}

	data, err := json.Marshal(event)
	if err != nil {
		t.Fatalf("failed to marshal event: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}
}

func TestIsPathUnderBoundary(t *testing.T) {
	if isPathUnder("/var/wwwx", "/var/www") {
		t.Error("expected /var/wwwx to not be under /var/www")
	}
	if !isPathUnder("/var/www/file.txt", "/var/www") {
		t.Error("expected /var/www/file.txt to be under /var/www")
	}
	if !isPathUnder("/var/www", "/var/www") {
		t.Error("expected exact match to be under the directory")
	}
	if isPathUnder("/var/www/file", "") {
		t.Error("expected empty directory to match nothing")
	}
	if !isPathUnder("/var/www/file", "/var/www/") {
		t.Error("expected trailing-separator directory to match children")
	}
}

func TestHasExtensionEmpty(t *testing.T) {
	if hasExtension("/var/www/file.txt", "") {
		t.Error("expected empty extension to match nothing")
	}
	if !hasExtension("/var/www/file.crypt", ".crypt") {
		t.Error("expected .crypt to match")
	}
}

func TestCheckFileMisconfiguredRuleMatchesNothing(t *testing.T) {
	m := NewProtectionManager()
	m.AddRule(&ProtectionRule{
		ID: "empty-path", Name: "Empty path", Path: "",
		BlockExtensions: []string{".crypt"}, Enabled: true,
	})
	if blocked, _ := m.CheckFile("/etc/important.crypt"); blocked {
		t.Error("expected rule with empty path to not block arbitrary files")
	}

	m.AddRule(&ProtectionRule{
		ID: "empty-ext", Name: "Empty ext", Path: "/data",
		BlockExtensions: []string{""}, Enabled: true,
	})
	if blocked, _ := m.CheckFile("/data/important.txt"); blocked {
		t.Error("expected rule with empty extension to not block arbitrary files")
	}
}
