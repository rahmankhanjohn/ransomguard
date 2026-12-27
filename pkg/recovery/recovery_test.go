package recovery

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"
)

func TestNewRecoveryManager(t *testing.T) {
	m := NewRecoveryManager("/tmp/test-backups")
	if m == nil {
		t.Fatal("expected non-nil recovery manager")
	}
	if m.backupDir != "/tmp/test-backups" {
		t.Errorf("expected backup dir /tmp/test-backups, got %s", m.backupDir)
	}
}

func TestCreateAndGetRecoveryPoint(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.CreateRecoveryPoint("pre-attack-backup", "/var/www/html")
	if err != nil {
		t.Fatalf("CreateRecoveryPoint returned error: %v", err)
	}

	if rp.ID == "" {
		t.Error("expected non-empty recovery point ID")
	}
	if rp.Name != "pre-attack-backup" {
		t.Errorf("expected name pre-attack-backup, got %s", rp.Name)
	}
	if rp.Path != "/var/www/html" {
		t.Errorf("expected path /var/www/html, got %s", rp.Path)
	}
	if rp.Status != "complete" {
		t.Errorf("expected status complete, got %s", rp.Status)
	}

	got, ok := m.GetRecoveryPoint(rp.ID)
	if !ok {
		t.Fatal("expected recovery point to be findable by ID")
	}
	if got.ID != rp.ID {
		t.Errorf("expected ID %s, got %s", rp.ID, got.ID)
	}
}

func TestListRecoveryPoints(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	for i := 0; i < 3; i++ {
		_, err := m.CreateRecoveryPoint(fmt.Sprintf("backup-%d", i), "/var/www/html")
		if err != nil {
			t.Fatalf("CreateRecoveryPoint returned error: %v", err)
		}
	}

	points := m.ListRecoveryPoints()
	if len(points) != 3 {
		t.Errorf("expected 3 recovery points, got %d", len(points))
	}
}

func TestDeleteRecoveryPoint(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.CreateRecoveryPoint("test-backup", "/var/www/html")
	if err != nil {
		t.Fatalf("CreateRecoveryPoint returned error: %v", err)
	}

	if err := m.DeleteRecoveryPoint(rp.ID); err != nil {
		t.Fatalf("DeleteRecoveryPoint returned error: %v", err)
	}

	if _, ok := m.GetRecoveryPoint(rp.ID); ok {
		t.Error("expected recovery point to be deleted")
	}
}

func TestDeleteNonExistentRecoveryPoint(t *testing.T) {
	m := NewRecoveryManager("/tmp/test-backups")

	if err := m.DeleteRecoveryPoint("non-existent"); err == nil {
		t.Error("expected error for non-existent recovery point")
	}
}

func TestRestoreFromSnapshot(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.CreateRecoveryPoint("test-backup", "/var/www/html")
	if err != nil {
		t.Fatalf("CreateRecoveryPoint returned error: %v", err)
	}

	op, err := m.RestoreFromSnapshot(rp.ID, "/tmp/restore-target")
	if err != nil {
		t.Fatalf("RestoreFromSnapshot returned error: %v", err)
	}

	if op.ID == "" {
		t.Error("expected non-empty operation ID")
	}
	if op.SnapshotID != rp.ID {
		t.Errorf("expected snapshot ID %s, got %s", rp.ID, op.SnapshotID)
	}
	if op.Status != RecoveryStatusInProgress {
		t.Errorf("expected status in_progress, got %s", op.Status)
	}
}

func TestRestoreFromNonExistentSnapshot(t *testing.T) {
	m := NewRecoveryManager("/tmp/test-backups")

	if _, err := m.RestoreFromSnapshot("non-existent", "/tmp/target"); err == nil {
		t.Error("expected error for non-existent snapshot")
	}
}

func TestGetAndCancelOperation(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, _ := m.CreateRecoveryPoint("test-backup", "/var/www/html")
	op, _ := m.RestoreFromSnapshot(rp.ID, "/tmp/target")

	got, ok := m.GetOperation(op.ID)
	if !ok {
		t.Fatal("expected operation to be findable by ID")
	}
	if got.ID != op.ID {
		t.Errorf("expected operation ID %s, got %s", op.ID, got.ID)
	}

	if err := m.CancelOperation(op.ID); err != nil {
		t.Fatalf("CancelOperation returned error: %v", err)
	}

	cancelled, _ := m.GetOperation(op.ID)
	if cancelled.Status != RecoveryStatusCancelled {
		t.Errorf("expected status cancelled, got %s", cancelled.Status)
	}
}

func TestCancelNonExistentOperation(t *testing.T) {
	m := NewRecoveryManager("/tmp/test-backups")

	if err := m.CancelOperation("non-existent"); err == nil {
		t.Error("expected error for non-existent operation")
	}
}

func TestListOperations(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, _ := m.CreateRecoveryPoint("backup-1", "/var/www/html")
	rp2, _ := m.CreateRecoveryPoint("backup-2", "/var/www/html")

	m.RestoreFromSnapshot(rp.ID, "/tmp/target1")
	time.Sleep(time.Millisecond)
	m.RestoreFromSnapshot(rp2.ID, "/tmp/target2")

	ops := m.ListOperations()
	if len(ops) != 2 {
		t.Errorf("expected 2 operations, got %d", len(ops))
	}
}

func TestGetStats(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	stats := m.GetStats()
	if stats["total_recovery_points"] != 0 {
		t.Errorf("expected 0 recovery points, got %v", stats["total_recovery_points"])
	}
	if stats["total_operations"] != 0 {
		t.Errorf("expected 0 operations, got %v", stats["total_operations"])
	}

	rp, _ := m.CreateRecoveryPoint("backup-1", "/var/www/html")
	m.RestoreFromSnapshot(rp.ID, "/tmp/target")

	stats = m.GetStats()
	if stats["total_recovery_points"] != 1 {
		t.Errorf("expected 1 recovery point, got %v", stats["total_recovery_points"])
	}
	if stats["total_operations"] != 1 {
		t.Errorf("expected 1 operation, got %v", stats["total_operations"])
	}
}

func TestVerifyIntegrity(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.CreateRecoveryPoint("backup-1", "/var/www/html")
	if err != nil {
		t.Fatalf("CreateRecoveryPoint returned error: %v", err)
	}

	valid, err := m.VerifyIntegrity(rp.ID)
	if err != nil {
		t.Fatalf("VerifyIntegrity returned error: %v", err)
	}
	if !valid {
		t.Error("expected recovery point to be valid")
	}
}

func TestVerifyIntegrityNonExistent(t *testing.T) {
	m := NewRecoveryManager("/tmp/test-backups")

	if _, err := m.VerifyIntegrity("non-existent"); err == nil {
		t.Error("expected error for non-existent recovery point")
	}
}

func TestAutoProtect(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.AutoProtect("auto-backup", "/var/www/html")
	if err != nil {
		t.Fatalf("AutoProtect returned error: %v", err)
	}

	if rp.Name != "auto-backup" {
		t.Errorf("expected name auto-backup, got %s", rp.Name)
	}

	if _, ok := m.GetRecoveryPoint(rp.ID); !ok {
		t.Error("expected auto-protected recovery point to be stored")
	}
}

func TestRecoveryStatusString(t *testing.T) {
	statuses := []RecoveryStatus{
		RecoveryStatusPending,
		RecoveryStatusInProgress,
		RecoveryStatusCompleted,
		RecoveryStatusFailed,
		RecoveryStatusCancelled,
	}

	for _, s := range statuses {
		if string(s) == "" {
			t.Errorf("expected non-empty string for status %s", s)
		}
	}
}

func TestRecoveryPointJSON(t *testing.T) {
	rp := &RecoveryPoint{
		ID:           "snap-123",
		Name:         "test-backup",
		Path:         "/var/www/html",
		SnapshotPath: "/tmp/backups/snap-123",
		CreatedAt:    time.Now(),
		SizeBytes:    1024 * 1024 * 100,
		Status:       "complete",
	}

	data, err := json.Marshal(rp)
	if err != nil {
		t.Fatalf("failed to marshal recovery point: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}
}

func TestRecoveryOperationJSON(t *testing.T) {
	op := &RecoveryOperation{
		ID:            "restore-123",
		SourcePath:    "/tmp/restore-target",
		SnapshotID:    "snap-123",
		Status:        RecoveryStatusCompleted,
		StartedAt:     time.Now(),
		CompletedAt:   time.Now(),
		FilesRestored: 42,
		BytesRestored: 1024 * 1024 * 50,
	}

	data, err := json.Marshal(op)
	if err != nil {
		t.Fatalf("failed to marshal operation: %v", err)
	}
	if len(data) == 0 {
		t.Error("expected non-empty JSON")
	}
}

func TestRestoreRespectsCancellation(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.CreateRecoveryPoint("backup", "/var/www/html")
	if err != nil {
		t.Fatalf("CreateRecoveryPoint returned error: %v", err)
	}

	op, err := m.RestoreFromSnapshot(rp.ID, "/tmp/target")
	if err != nil {
		t.Fatalf("RestoreFromSnapshot returned error: %v", err)
	}

	if err := m.CancelOperation(op.ID); err != nil {
		t.Fatalf("CancelOperation returned error: %v", err)
	}

	// Wait out the simulated restore window; the cancelled status must win.
	time.Sleep(2500 * time.Millisecond)

	got, ok := m.GetOperation(op.ID)
	if !ok {
		t.Fatal("expected operation to exist after cancel")
	}
	if got.Status != RecoveryStatusCancelled {
		t.Errorf("expected status to stay cancelled after restore window, got %s", got.Status)
	}
}

func TestRestoreOperationCompletesWithConcurrentReads(t *testing.T) {
	tmpDir := t.TempDir()
	m := NewRecoveryManager(tmpDir)

	rp, err := m.CreateRecoveryPoint("backup", "/var/www/html")
	if err != nil {
		t.Fatalf("CreateRecoveryPoint returned error: %v", err)
	}

	op, err := m.RestoreFromSnapshot(rp.ID, "/tmp/target")
	if err != nil {
		t.Fatalf("RestoreFromSnapshot returned error: %v", err)
	}

	// Poll while the background restore runs; with -race this catches
	// unsynchronized access to the shared operation struct.
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		got, ok := m.GetOperation(op.ID)
		if !ok {
			t.Fatal("expected operation to be findable during restore")
		}
		if got.Status == RecoveryStatusCompleted {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("expected restore to complete within 5s")
}
