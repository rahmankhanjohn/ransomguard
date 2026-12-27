package detector

import (
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// DetectionResult represents the result of a ransomware detection scan.
type DetectionResult struct {
	FilePath         string    `json:"file_path"`
	RiskScore        float64   `json:"risk_score"` // 0.0 to 1.0
	IsSuspicious     bool      `json:"is_suspicious"`
	Reasons          []string  `json:"reasons"`
	ScannedAt        time.Time `json:"scanned_at"`
	FileSize         int64     `json:"file_size"`
	Entropy          float64   `json:"entropy"` // Shannon entropy (0-8)
	FileExtension    string    `json:"file_extension"`
	IsKnownRansomExt bool      `json:"is_known_ransom_ext"`
}

// KnownRansomExtensions lists known ransomware file extensions.
var KnownRansomExtensions = map[string]bool{
	".crypt":        true,
	".locked":       true,
	".encrypted":    true,
	".enc":          true,
	".locky":        true,
	".cryptolocker": true,
	".teslacrypt":   true,
	".cerber":       true,
	".zepto":        true,
	".osiris":       true,
	".thor":         true,
	".cryptowall":   true,
	".petya":        true,
	".wncry":        true,
	".wcry":         true,
}

// SuspiciousExtensions lists suspicious file extensions often used by ransomware.
var SuspiciousExtensions = map[string]bool{
	".locked":    true,
	".encrypted": true,
	".enc":       true,
	".crypt":     true,
	".crypto":    true,
	".ransom":    true,
	".lock":      true,
	".wannacry":  true,
	".wcry":      true,
}

// Detector scans files for ransomware indicators.
type Detector struct{}

// NewDetector creates a new detector.
func NewDetector() *Detector {
	return &Detector{}
}

// ScanFile scans a single file for ransomware indicators.
func (d *Detector) ScanFile(filePath string) (*DetectionResult, error) {
	info, err := os.Stat(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to stat file: %w", err)
	}

	if info.IsDir() {
		return nil, fmt.Errorf("cannot scan directory as file")
	}

	result := &DetectionResult{
		FilePath:  filePath,
		FileSize:  info.Size(),
		ScannedAt: time.Now(),
	}

	// Get file extension
	ext := strings.ToLower(filepath.Ext(filePath))
	result.FileExtension = ext

	// Check if extension is known ransomware
	result.IsKnownRansomExt = KnownRansomExtensions[ext]
	if result.IsKnownRansomExt {
		result.Reasons = append(result.Reasons, fmt.Sprintf("File extension '%s' is a known ransomware extension", ext))
		result.RiskScore += 0.5
	}

	// Check if extension is suspicious
	if SuspiciousExtensions[ext] {
		result.Reasons = append(result.Reasons, fmt.Sprintf("File extension '%s' is suspicious", ext))
		result.RiskScore += 0.3
	}

	// Calculate entropy
	entropy, err := calculateFileEntropy(filePath)
	if err != nil {
		return nil, fmt.Errorf("failed to calculate entropy: %w", err)
	}
	result.Entropy = entropy

	// High entropy (>7.5) suggests encrypted/compressed data
	if entropy > 7.5 {
		result.Reasons = append(result.Reasons, fmt.Sprintf("High entropy (%.2f) suggests encrypted content", entropy))
		result.RiskScore += 0.3
	} else if entropy > 6.5 {
		result.Reasons = append(result.Reasons, fmt.Sprintf("Moderate entropy (%.2f) warrants investigation", entropy))
		result.RiskScore += 0.15
	}

	// Cap risk score at 1.0
	if result.RiskScore > 1.0 {
		result.RiskScore = 1.0
	}

	// Determine if suspicious
	result.IsSuspicious = result.RiskScore >= 0.3 || result.IsKnownRansomExt

	return result, nil
}

// calculateFileEntropy calculates Shannon entropy of a file.
func calculateFileEntropy(path string) (float64, error) {
	file, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer file.Close()

	var freq [256]int64
	var total int64
	buf := make([]byte, 8192)

	for {
		n, err := file.Read(buf)
		if n > 0 {
			for i := 0; i < n; i++ {
				freq[buf[i]]++
				total++
			}
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return 0, fmt.Errorf("failed to read file: %w", err)
		}
	}

	if total == 0 {
		return 0, nil
	}

	var entropy float64
	for _, count := range freq {
		if count > 0 {
			p := float64(count) / float64(total)
			entropy -= p * math.Log2(p)
		}
	}

	return entropy, nil
}

// ScanDirectory recursively scans a directory for suspicious files.
func ScanDirectory(rootDir string) ([]DetectionResult, error) {
	var results []DetectionResult

	err := filepath.Walk(rootDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}

		result, err := ScanFile(path)
		if err != nil {
			// Skip files we can't read
			return nil
		}

		results = append(results, *result)
		return nil
	})
	if err != nil {
		return nil, err
	}

	return results, nil
}

// GetHighRiskFiles returns only suspicious files from results.
func GetHighRiskFiles(results []DetectionResult) []DetectionResult {
	var highRisk []DetectionResult
	for _, r := range results {
		if r.IsSuspicious {
			highRisk = append(highRisk, r)
		}
	}
	sortResultsByRisk(highRisk)
	return highRisk
}

func sortResultsByRisk(results []DetectionResult) {
	for i := 0; i < len(results); i++ {
		for j := i + 1; j < len(results); j++ {
			if results[i].RiskScore < results[j].RiskScore {
				results[i], results[j] = results[j], results[i]
			}
		}
	}
}

// Summary provides summary statistics of scan results.
type Summary struct {
	TotalFiles       int     `json:"total_files"`
	SuspiciousFiles  int     `json:"suspicious_files"`
	HighRiskFiles    int     `json:"high_risk_files"`
	AverageRiskScore float64 `json:"average_risk_score"`
	MaxRiskScore     float64 `json:"max_risk_score"`
}

// SummarizeResults creates a summary from detection results.
func SummarizeResults(results []DetectionResult) Summary {
	summary := Summary{
		TotalFiles: len(results),
	}

	var totalRisk float64
	var maxRisk float64

	for _, r := range results {
		totalRisk += r.RiskScore
		if r.RiskScore > maxRisk {
			maxRisk = r.RiskScore
		}
		if r.IsSuspicious {
			summary.SuspiciousFiles++
		}
		if r.RiskScore >= 0.7 {
			summary.HighRiskFiles++
		}
	}

	if len(results) > 0 {
		summary.AverageRiskScore = totalRisk / float64(len(results))
	}
	summary.MaxRiskScore = maxRisk

	return summary
}

// ScanFile is a package-level wrapper around Detector.ScanFile for convenience.
func ScanFile(filePath string) (*DetectionResult, error) {
	d := NewDetector()
	return d.ScanFile(filePath)
}
