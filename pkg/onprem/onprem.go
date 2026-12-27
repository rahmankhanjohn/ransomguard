package onprem

import (
	"fmt"
	"sync"
	"time"
)

// HypervisorType represents a hypervisor type.
type HypervisorType string

const (
	HypervisorKVM    HypervisorType = "kvm"
	HypervisorVMware HypervisorType = "vmware"
	HypervisorHyperV HypervisorType = "hyperv"
	HypervisorXen    HypervisorType = "xen"
)

// VMInfo represents a virtual machine on a hypervisor.
type VMInfo struct {
	ID          string         `json:"id"`
	Name        string         `json:"name"`
	Hypervisor  HypervisorType `json:"hypervisor"`
	UUID        string         `json:"uuid"`
	State       string         `json:"state"` // running, stopped, paused, suspended
	CPUs        int            `json:"cpus"`
	MemoryMB    int            `json:"memory_mb"`
	Disks       []DiskInfo     `json:"disks"`
	Networks    []NetworkInfo  `json:"networks"`
	CreatedAt   time.Time      `json:"created_at"`
	SnapshotIDs []string       `json:"snapshot_ids"`
}

// DiskInfo represents a virtual disk.
type DiskInfo struct {
	ID         string `json:"id"`
	Path       string `json:"path"` // Path to disk image on host
	SizeGB     int    `json:"size_gb"`
	Format     string `json:"format"`     // qcow2, raw, vmdk
	Controller string `json:"controller"` // ide, scsi, virtio
	Bootable   bool   `json:"bootable"`
}

// NetworkInfo represents a virtual network interface.
type NetworkInfo struct {
	Device  string `json:"device"`  // e.g., eth0, ens192
	MAC     string `json:"mac"`     // MAC address
	IP      string `json:"ip"`      // IP address
	Model   string `json:"model"`   // e.g., virtio, e1000, vmxnet3
	Network string `json:"network"` // Network name
}

// SnapshotInfo represents a VM snapshot on a hypervisor.
type SnapshotInfo struct {
	ID         string         `json:"id"`
	Name       string         `json:"name"`
	VMID       string         `json:"vm_id"`
	Hypervisor HypervisorType `json:"hypervisor"`
	Status     string         `json:"status"` // creating, ready, failed, deleting
	SizeGB     int            `json:"size_gb"`
	CreatedAt  time.Time      `json:"created_at"`
}

// HypervisorInterface defines the interface for hypervisor operations.
type HypervisorInterface interface {
	// ListVMs lists all VMs on the hypervisor.
	ListVMs() ([]VMInfo, error)

	// GetVM returns details for a specific VM.
	GetVM(vmID string) (*VMInfo, error)

	// CreateSnapshot creates a snapshot of a VM.
	CreateSnapshot(vmID, name string) (*SnapshotInfo, error)

	// DeleteSnapshot deletes a VM snapshot.
	DeleteSnapshot(snapshotID string) error

	// ListSnapshots lists snapshots for a VM.
	ListSnapshots(vmID string) ([]SnapshotInfo, error)

	// CreateVMFromSnapshot creates a VM from a snapshot.
	CreateVMFromSnapshot(snapshotID, name string) (*VMInfo, error)

	// StartVM starts a VM.
	StartVM(vmID string) error

	// StopVM stops a VM.
	StopVM(vmID string) error

	// SuspendVM suspends a VM.
	SuspendVM(vmID string) error

	// ResumeVM resumes a suspended VM.
	ResumeVM(vmID string) error
}

// Manager manages hypervisor connections.
type Manager struct {
	hypervisors map[HypervisorType]HypervisorInterface
	mu          sync.RWMutex
}

// NewManager creates a new hypervisor manager.
func NewManager() *Manager {
	return &Manager{
		hypervisors: make(map[HypervisorType]HypervisorInterface),
	}
}

// RegisterHypervisor registers a hypervisor connection.
func (m *Manager) RegisterHypervisor(hypervisorType HypervisorType, hv HypervisorInterface) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.hypervisors[hypervisorType] = hv
}

// GetHypervisor returns a hypervisor client.
func (m *Manager) GetHypervisor(hypervisorType HypervisorType) (HypervisorInterface, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	hv, ok := m.hypervisors[hypervisorType]
	return hv, ok
}

// snapshotHypervisors returns a copy of the registered hypervisors so callers
// can invoke network operations without holding the manager lock.
func (m *Manager) snapshotHypervisors() map[HypervisorType]HypervisorInterface {
	m.mu.RLock()
	defer m.mu.RUnlock()
	hvs := make(map[HypervisorType]HypervisorInterface, len(m.hypervisors))
	for k, v := range m.hypervisors {
		hvs[k] = v
	}
	return hvs
}

// ListAllVMs lists VMs across all hypervisors.
func (m *Manager) ListAllVMs() ([]VMInfo, error) {
	hypervisors := m.snapshotHypervisors()

	var allVMs []VMInfo
	for hvType, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for i := range vms {
			vms[i].Hypervisor = hvType
		}
		allVMs = append(allVMs, vms...)
	}
	return allVMs, nil
}

// ListAllSnapshots lists snapshots across all hypervisors.
func (m *Manager) ListAllSnapshots() ([]SnapshotInfo, error) {
	hypervisors := m.snapshotHypervisors()

	var allSnapshots []SnapshotInfo
	for hvType, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			snapshots, err := hv.ListSnapshots(vm.ID)
			if err != nil {
				continue
			}
			for i := range snapshots {
				snapshots[i].VMID = vm.ID
				snapshots[i].Hypervisor = hvType
			}
			allSnapshots = append(allSnapshots, snapshots...)
		}
	}
	return allSnapshots, nil
}

// CreateSnapshot creates a snapshot of a VM on its hypervisor.
func (m *Manager) CreateSnapshot(vmID, name string) (*SnapshotInfo, error) {
	hypervisors := m.snapshotHypervisors()

	// Find which hypervisor this VM belongs to
	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			if vm.ID == vmID || vm.UUID == vmID {
				return hv.CreateSnapshot(vmID, name)
			}
		}
	}
	return nil, fmt.Errorf("VM %s not found on any hypervisor", vmID)
}

// DeleteSnapshot deletes a snapshot on its hypervisor.
func (m *Manager) DeleteSnapshot(snapshotID string) error {
	hypervisors := m.snapshotHypervisors()

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			snapshots, err := hv.ListSnapshots(vm.ID)
			if err != nil {
				continue
			}
			for _, snap := range snapshots {
				if snap.ID == snapshotID {
					return hv.DeleteSnapshot(snapshotID)
				}
			}
		}
	}
	return fmt.Errorf("snapshot %s not found on any hypervisor", snapshotID)
}

// CreateVMFromSnapshot creates a VM from a snapshot on its hypervisor.
func (m *Manager) CreateVMFromSnapshot(snapshotID, name string) (*VMInfo, error) {
	hypervisors := m.snapshotHypervisors()

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			snapshots, err := hv.ListSnapshots(vm.ID)
			if err != nil {
				continue
			}
			for _, snap := range snapshots {
				if snap.ID == snapshotID {
					return hv.CreateVMFromSnapshot(snapshotID, name)
				}
			}
		}
	}
	return nil, fmt.Errorf("snapshot %s not found on any hypervisor", snapshotID)
}

// StartVM starts a VM on its hypervisor.
func (m *Manager) StartVM(vmID string) error {
	hypervisors := m.snapshotHypervisors()

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			if vm.ID == vmID || vm.UUID == vmID {
				return hv.StartVM(vmID)
			}
		}
	}
	return fmt.Errorf("VM %s not found on any hypervisor", vmID)
}

// StopVM stops a VM on its hypervisor.
func (m *Manager) StopVM(vmID string) error {
	hypervisors := m.snapshotHypervisors()

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			if vm.ID == vmID || vm.UUID == vmID {
				return hv.StopVM(vmID)
			}
		}
	}
	return fmt.Errorf("VM %s not found on any hypervisor", vmID)
}

// SuspendVM suspends a VM on its hypervisor.
func (m *Manager) SuspendVM(vmID string) error {
	hypervisors := m.snapshotHypervisors()

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			if vm.ID == vmID || vm.UUID == vmID {
				return hv.SuspendVM(vmID)
			}
		}
	}
	return fmt.Errorf("VM %s not found on any hypervisor", vmID)
}

// ResumeVM resumes a suspended VM on its hypervisor.
func (m *Manager) ResumeVM(vmID string) error {
	hypervisors := m.snapshotHypervisors()

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		for _, vm := range vms {
			if vm.ID == vmID || vm.UUID == vmID {
				return hv.ResumeVM(vmID)
			}
		}
	}
	return fmt.Errorf("VM %s not found on any hypervisor", vmID)
}

// GetStats returns hypervisor statistics.
func (m *Manager) GetStats() map[string]interface{} {
	hypervisors := m.snapshotHypervisors()

	totalVMs := 0
	runningVMs := 0
	stoppedVMs := 0
	totalSnapshots := 0

	for _, hv := range hypervisors {
		vms, err := hv.ListVMs()
		if err != nil {
			continue
		}
		totalVMs += len(vms)
		for _, vm := range vms {
			switch vm.State {
			case "running":
				runningVMs++
			case "stopped", "shutoff":
				stoppedVMs++
			}
			snapshots, err := hv.ListSnapshots(vm.ID)
			if err == nil {
				totalSnapshots += len(snapshots)
			}
		}
	}

	return map[string]interface{}{
		"total_hypervisors": len(hypervisors),
		"total_vms":         totalVMs,
		"running_vms":       runningVMs,
		"stopped_vms":       stoppedVMs,
		"total_snapshots":   totalSnapshots,
	}
}
