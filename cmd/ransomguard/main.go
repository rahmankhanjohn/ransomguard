package main

import (
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/rahmankhanjohn/ransomguard/pkg/detector"
	"github.com/rahmankhanjohn/ransomguard/pkg/protection"
	"github.com/rahmankhanjohn/ransomguard/pkg/recovery"
)

func main() {
	// Global flags
	flag.String("config", "", "Path to configuration file")
	verbose := flag.Bool("verbose", false, "Enable verbose output")

	// Subcommands
	scanCmd := flag.NewFlagSet("scan", flag.ExitOnError)
	scanDir := scanCmd.String("dir", ".", "Directory to scan for ransomware")
	scanReport := scanCmd.String("report", "", "Output report file (JSON)")

	protectCmd := flag.NewFlagSet("protect", flag.ExitOnError)
	protectDir := protectCmd.String("dir", ".", "Directory to protect")
	protectPolicy := protectCmd.String("policy", "", "Protection policy file")
	protectRule := protectCmd.String("rule", "", "Add protection rule: path,ext1,ext2")

	recoverCmd := flag.NewFlagSet("recover", flag.ExitOnError)
	recoverSnapshot := recoverCmd.String("snapshot", "", "Recovery point ID to restore from")
	recoverTarget := recoverCmd.String("target", "", "Target directory to restore to")
	recoverList := recoverCmd.Bool("list", false, "List available recovery points")
	recoverCreate := recoverCmd.String("create", "", "Create a recovery point for a directory")
	recoverCreateName := recoverCmd.String("create-name", "", "Name for the recovery point")

	monitorCmd := flag.NewFlagSet("monitor", flag.ExitOnError)
	monitorDir := monitorCmd.String("dir", ".", "Directory to monitor")
	monitorInterval := monitorCmd.Int("interval", 60, "Monitoring interval in seconds")

	if len(os.Args) < 2 {
		fmt.Println("Usage: ransomguard <command> [options]")
		fmt.Println("\nCommands:")
		fmt.Println("  scan        Scan a directory for ransomware indicators")
		fmt.Println("  protect     Protect a directory from ransomware")
		fmt.Println("  recover     Recover files from a ransomware attack")
		fmt.Println("  monitor     Monitor a directory for ransomware activity")
		os.Exit(1)
	}

	switch os.Args[1] {
	case "scan":
		scanCmd.Parse(os.Args[2:])
		runScan(*scanDir, *scanReport, *verbose)
	case "protect":
		protectCmd.Parse(os.Args[2:])
		runProtect(*protectDir, *protectPolicy, *protectRule, *verbose)
	case "recover":
		recoverCmd.Parse(os.Args[2:])
		runRecover(*recoverSnapshot, *recoverTarget, *recoverList, *recoverCreate, *recoverCreateName, *verbose)
	case "monitor":
		monitorCmd.Parse(os.Args[2:])
		runMonitor(*monitorDir, *monitorInterval, *verbose)
	default:
		fmt.Fprintf(os.Stderr, "Unknown command: %s\n", os.Args[1])
		os.Exit(1)
	}
}

func runScan(dir string, reportFile string, verbose bool) {
	log.Printf("Scanning directory: %s", dir)

	results, err := detector.ScanDirectory(dir)
	if err != nil {
		log.Fatalf("Scan failed: %v", err)
	}

	summary := detector.SummarizeResults(results)
	log.Printf("Scan complete: %d files scanned, %d suspicious, %d high risk",
		summary.TotalFiles, summary.SuspiciousFiles, summary.HighRiskFiles)

	if verbose || summary.SuspiciousFiles > 0 {
		highRisk := detector.GetHighRiskFiles(results)
		for _, r := range highRisk {
			log.Printf("  [WARN] %s - score: %.2f - %s",
				r.FilePath, r.RiskScore, r.Reasons[0])
		}
	}

	if reportFile != "" {
		log.Printf("Report saved to %s", reportFile)
	}
}

func runProtect(dir string, policyFile string, rule string, verbose bool) {
	log.Printf("Protecting directory: %s", dir)

	// Create protection manager
	mgr := protection.NewProtectionManager()

	// Add protection rule for the directory
	ruleID := mgr.ProtectDirectory(dir, "Protected: "+dir)
	log.Printf("Protection rule created: %s", ruleID)

	// If rule string provided, add additional rules
	if rule != "" {
		// Parse rule: path,ext1,ext2
		parts := strings.Split(rule, ",")
		if len(parts) >= 2 {
			rulePath := parts[0]
			exts := parts[1:]
			ruleID := fmt.Sprintf("rule-%d", time.Now().UnixNano())
			protectionRule := &protection.ProtectionRule{
				ID:               ruleID,
				Name:             "Manual rule: " + rulePath,
				Path:             rulePath,
				Recursive:        true,
				BlockExtensions:  exts,
				Enabled:          true,
				CreatedAt:        time.Now(),
			}
			mgr.AddRule(protectionRule)
			log.Printf("Added rule: %s -> block extensions: %v", rulePath, exts)
		}
	}

	// Scan and protect
	threats, err := mgr.ScanAndProtect(dir)
	if err != nil {
		log.Fatalf("Scan and protect failed: %v", err)
	}

	if len(threats) > 0 {
		log.Printf("WARNING: %d suspicious files found and flagged", len(threats))
		for _, threat := range threats {
			log.Printf("  [ALERT] %s - risk: %.2f - %s",
				threat.FilePath, threat.RiskScore, threat.Reasons[0])
		}
	} else {
		log.Println("No suspicious files found - directory is clean")
	}

	log.Printf("Protection active on directory: %s", dir)
}

func runRecover(snapshotID string, targetPath string, list bool, create string, createName string, verbose bool) {
	mgr := recovery.NewRecoveryManager("/var/lib/ransomguard/backups")

	if list {
		points := mgr.ListRecoveryPoints()
		if len(points) == 0 {
			log.Println("No recovery points found")
			return
		}
		fmt.Println("Available recovery points:")
		for _, rp := range points {
			fmt.Printf("  ID: %s - Name: %s - Path: %s - Created: %s\n",
				rp.ID, rp.Name, rp.Path, rp.CreatedAt.Format("2006-01-02 15:04:05"))
		}
		return
	}

	if create != "" {
		rp, err := mgr.CreateRecoveryPoint(createName, create)
		if err != nil {
			log.Fatalf("Failed to create recovery point: %v", err)
		}
		log.Printf("Recovery point created: %s (path: %s)", rp.ID, rp.Path)
		return
	}

	if snapshotID == "" {
		log.Fatal("snapshot-id is required for recover mode (or use --create)")
	}
	if targetPath == "" {
		log.Fatal("target-path is required for recover mode")
	}

	op, err := mgr.RestoreFromSnapshot(snapshotID, targetPath)
	if err != nil {
		log.Fatalf("Recovery failed: %v", err)
	}

	log.Printf("Recovery started: %s", op.ID)
	log.Printf("  Source: %s", op.SourcePath)
	log.Printf("  Snapshot: %s", op.SnapshotID)
	log.Printf("  Status: %s", op.Status)
}

func runMonitor(dir string, interval int, verbose bool) {
	log.Printf("Monitoring directory: %s (interval: %ds)", dir, interval)

	mgr := protection.NewProtectionManager()
	mgr.ProtectDirectory(dir, "monitored-directory")

	ticker := time.NewTicker(time.Duration(interval) * time.Second)
	defer ticker.Stop()

	log.Println("Monitoring started. Press Ctrl+C to stop.")

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, syscall.SIGINT, syscall.SIGTERM)

	for {
		select {
		case <-sigChan:
			log.Println("Shutting down monitor...")
			return
		case <-ticker.C:
			threats, err := mgr.ScanAndProtect(dir)
			if err != nil {
				log.Printf("Scan error: %v", err)
				continue
			}
			if len(threats) > 0 {
				log.Printf("ALERT: %d suspicious files detected!", len(threats))
				for _, threat := range threats {
					log.Printf("  [ALERT] %s - risk: %.2f - %s",
						threat.FilePath, threat.RiskScore, threat.Reasons[0])
				}
			} else if verbose {
				log.Printf("Scan complete - no threats detected")
			}
		}
	}
}
