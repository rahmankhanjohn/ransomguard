package detector

import (
	"os"
	"path/filepath"
	"testing"
)

func TestNewDetector(t *testing.T) {
	d := NewDetector()
	if d == nil {
		t.Error("expected NewDetector to return a non-nil detector")
	}
}

func TestScanFileNotFound(t *testing.T) {
	_, err := ScanFile("nonexistent-file.txt")
	if err == nil {
		t.Error("expected error for non-existent file")
	}
}

func TestScanFileKnownRansomExt(t *testing.T) {
	// Create a temp file with .crypt extension
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "test.crypt")
	if err := os.WriteFile(filePath, []byte("test data"), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	result, err := ScanFile(filePath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if !result.IsKnownRansomExt {
		t.Error("expected .crypt to be a known ransomware extension")
	}
	if result.RiskScore < 0.5 {
		t.Errorf("expected risk score >= 0.5, got %.2f", result.RiskScore)
	}
	if !result.IsSuspicious {
		t.Error("expected file to be suspicious")
	}
}

func TestScanFileClean(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "clean.txt")
	if err := os.WriteFile(filePath, []byte("hello world"), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	result, err := ScanFile(filePath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.IsSuspicious {
		t.Error("expected clean file to not be suspicious")
	}
	if result.IsKnownRansomExt {
		t.Error("expected .txt to not be a known ransomware extension")
	}
}

func TestScanFileHighEntropy(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "high_entropy.bin")
	// Write random-like data to generate high entropy
	data := make([]byte, 4096)
	for i := range data {
		data[i] = byte(i * 7 % 256)
	}
	if err := os.WriteFile(filePath, data, 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	result, err := ScanFile(filePath)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if result.Entropy <= 0 {
		t.Error("expected entropy to be greater than 0")
	}
}

func TestScanDirectory(t *testing.T) {
	tmpDir := t.TempDir()

	// Create a clean file
	cleanPath := filepath.Join(tmpDir, "clean.txt")
	if err := os.WriteFile(cleanPath, []byte("hello"), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	// Create a suspicious file
	suspiciousPath := filepath.Join(tmpDir, "locked.crypt")
	if err := os.WriteFile(suspiciousPath, []byte("encrypted"), 0644); err != nil {
		t.Fatalf("failed to create temp file: %v", err)
	}

	results, err := ScanDirectory(tmpDir)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}

	if len(results) != 2 {
		t.Errorf("expected 2 results, got %d", len(results))
	}

	suspiciousCount := 0
	for _, r := range results {
		if r.IsSuspicious {
			suspiciousCount++
		}
	}
	if suspiciousCount != 1 {
		t.Errorf("expected 1 suspicious file, got %d", suspiciousCount)
	}
}

func TestGetHighRiskFiles(t *testing.T) {
	results := []DetectionResult{
		{FilePath: "a.txt", RiskScore: 0.1, IsSuspicious: false},
		{FilePath: "b.crypt", RiskScore: 0.9, IsSuspicious: true},
		{FilePath: "c.enc", RiskScore: 0.5, IsSuspicious: true},
	}

	highRisk := GetHighRiskFiles(results)
	if len(highRisk) != 2 {
		t.Errorf("expected 2 high risk files, got %d", len(highRisk))
	}
	// Should be sorted by risk score descending
	if highRisk[0].RiskScore < highRisk[1].RiskScore {
		t.Error("expected high risk files sorted by risk score descending")
	}
}

func TestSummarizeResults(t *testing.T) {
	results := []DetectionResult{
		{FilePath: "a.txt", RiskScore: 0.1, IsSuspicious: false},
		{FilePath: "b.crypt", RiskScore: 0.9, IsSuspicious: true},
		{FilePath: "c.enc", RiskScore: 0.5, IsSuspicious: true},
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
	if summary.MaxRiskScore != 0.9 {
		t.Errorf("expected max risk score 0.9, got %.2f", summary.MaxRiskScore)
	}
}
