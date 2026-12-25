package detector

import (
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestScanFile(t *testing.T) {
	// Create a temporary directory for test files
	dir := t.TempDir()

	// Create a normal text file (low entropy)
	normalFile := filepath.Join(dir, "normal.txt")
	normalContent := "This is a normal text file with regular English text content that should have low entropy."
	if err := os.WriteFile(normalFile, []byte(normalContent), 0644); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	// Create a high entropy file (simulating encrypted data)
	highEntropyFile := filepath.Join(dir, "encrypted.bin")
	highEntropyData := make([]byte, 1024)
	if _, err := rand.Read(highEntropyData); err != nil {
		t.Fatalf("failed to generate random data: %v", err)
	}
	if err := os.WriteFile(highEntropyFile, highEntropyData, 0644); err != nil {
		t.Fatalf("failed to create test file: %v", err)
	}

	// Test normal file
	result, err := ScanFile(normalFile)
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if result.IsSuspicious {
		t.Errorf("expected normal file to not be suspicious, got risk score %f", result.RiskScore)
	}
	if result.IsKnownRansomExt {
		t.Error("expected normal file to not have known ransom extension")
	}

	// Test high entropy file
	result, err = ScanFile(highEntropyFile)
	if err != nil {
		t.Fatalf("ScanFile returned error: %v", err)
	}
	if !result.IsSuspicious {
		t.Errorf("expected high entropy file to be suspicious, got entopy %f", result.Entropy)
	}
}

func TestScanDirectory(t *testing.T) {
	dir := t.TempDir()

	// Create multiple files
	for i := 0; i < 5; i++ {
		fileName := filepath.Join(dir, fmt.Sprintf("file%d.txt", i))
		content := fmt.Sprintf("This is normal file content number %d", i)
		if err := os.WriteFile(fileName, []byte(content), 0644); err != nil {
			t.Fatalf("failed to create test file: %v", err)
		}
	}

	results, err := ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}

	if len(results) != 5 {
		t.Errorf("expected 5 results, got %d", len(results))
	}

	for _, r := range results {
		if r.IsSuspicious {
			t.Errorf("expected file %s to not be suspicious", r.FilePath)
		}
	}
}

func TestScanDirectoryEmpty(t *testing.T) {
	dir := t.TempDir()

	results, err := ScanDirectory(dir)
	if err != nil {
		t.Fatalf("ScanDirectory returned error: %v", err)
	}
	if len(results) != 0 {
		t.Errorf("expected 0 results, got %d", len(results))
	}
}

func TestSummarizeResults(t *testing.T) {
	results := []DetectionResult{
		{
			FilePath:      "file1.txt",
			RiskScore:     0.1,
			IsSuspicious:  false,
		},
		{
			FilePath:       "file2.txt",
			RiskScore:      0.9,
			IsSuspicious:   true,
		},
		{
			FilePath:       "file3.txt",
			RiskScore:      0.5,
			IsSuspicious:   true,
		},
	}

	summary := SummarizeResults(results)

	if summary.TotalFiles != 3 {
		t.Errorf("expected total files 3, got %d", summary.TotalFiles)
	}
	if summary.SuspiciousFiles != 2 {
		t.Errorf("expected suspicious files 2, got %d", summary.SuspiciousFiles)
	}
	if summary.HighRiskFiles != 1 {
		t.Errorf("expected high risk files 1, got %d", summary.HighRiskFiles)
	}
}

func TestContains(t *testing.T) {
	if !contains("hello world", "world") {
		t.Error("expected 'world' to be found in 'hello world'")
	}
	if contains("hello world", "xyz") {
		t.Error("expected 'xyz' not to be found in 'hello world'")
	}
}

func contains(s, substr string) bool {
	for i := 0; i <= len(s)-len(substr); i++ {
		if s[i:i+len(substr)] == substr {
			return true
		}
	}
	return false
}
