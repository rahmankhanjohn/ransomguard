package cloud

import (
	"fmt"
	"sync"
	"time"
)

// CloudProvider represents a cloud provider type.
type CloudProvider string

const (
	ProviderAWS       CloudProvider = "aws"
	ProviderGCP       CloudProvider = "gcp"
	ProviderAzure     CloudProvider = "azure"
	ProviderOpenStack CloudProvider = "openstack"
	ProviderOnPrem    CloudProvider = "onprem"
)

// SnapshotInfo represents a cloud snapshot.
type SnapshotInfo struct {
	ID         string        `json:"id"`
	Name       string        `json:"name"`
	Provider   CloudProvider `json:"provider"`
	Region     string        `json:"region"`
	ResourceID string        `json:"resource_id"` // VM or volume ID
	Status     string        `json:"status"`      // pending, completed, failed, deleting
	SizeGB     int           `json:"size_gb"`
	CreatedAt  time.Time     `json:"created_at"`
	Encrypted  bool          `json:"encrypted"`
}

// VolumeInfo represents a cloud volume/disk.
type VolumeInfo struct {
	ID          string        `json:"id"`
	Name        string        `json:"name"`
	Provider    CloudProvider `json:"provider"`
	Region      string        `json:"region"`
	SizeGB      int           `json:"size_gb"`
	Status      string        `json:"status"` // creating, available, in-use, deleting, error
	Encrypted   bool          `json:"encrypted"`
	SnapshotIDs []string      `json:"snapshot_ids"`
	CreatedAt   time.Time     `json:"created_at"`
}

// InstanceInfo represents a cloud instance (VM).
type InstanceInfo struct {
	ID              string        `json:"id"`
	Name            string        `json:"name"`
	Provider        CloudProvider `json:"provider"`
	Region          string        `json:"region"`
	State           string        `json:"state"` // running, stopped, stopped, terminated
	InstanceType    string        `json:"instance_type"`
	PrivateIP       string        `json:"private_ip"`
	PublicIP        string        `json:"public_ip"`
	AttachedVolumes []string      `json:"attached_volumes"`
	CreatedAt       time.Time     `json:"created_at"`
}

// CloudInterface defines the interface for cloud provider operations.
type CloudInterface interface {
	// ListInstances lists all instances in a region.
	ListInstances(region string) ([]InstanceInfo, error)

	// ListVolumes lists all volumes in a region.
	ListVolumes(region string) ([]VolumeInfo, error)

	// ListSnapshots lists all snapshots in a region.
	ListSnapshots(region string) ([]SnapshotInfo, error)

	// CreateSnapshot creates a snapshot of a volume.
	CreateSnapshot(volumeID, name, region string) (*SnapshotInfo, error)

	// DeleteSnapshot deletes a snapshot.
	DeleteSnapshot(snapshotID string) error

	// CreateVolumeFromSnapshot creates a volume from a snapshot.
	CreateVolumeFromSnapshot(snapshotID, name, region, zone string) (*VolumeInfo, error)

	// AttachVolume attaches a volume to an instance.
	AttachVolume(volumeID, instanceID, device string) error

	// DetachVolume detaches a volume from an instance.
	DetachVolume(volumeID, instanceID string) error

	// CreateInstance creates a new instance from a snapshot.
	CreateInstanceFromSnapshot(snapshotID, name, flavor, region, zone string) (*InstanceInfo, error)

	// StartInstance starts a stopped instance.
	StartInstance(instanceID string) error

	// StopInstance stops a running instance.
	StopInstance(instanceID string) error

	// GetInstance returns instance details.
	GetInstance(instanceID string) (*InstanceInfo, error)
}

// Manager manages cloud providers.
type Manager struct {
	providers map[CloudProvider]CloudInterface
	mu        sync.RWMutex
}

// NewManager creates a new cloud manager.
func NewManager() *Manager {
	return &Manager{
		providers: make(map[CloudProvider]CloudInterface),
	}
}

// RegisterProvider registers a cloud provider.
func (m *Manager) RegisterProvider(provider CloudProvider, client CloudInterface) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.providers[provider] = client
}

// GetProvider returns a cloud provider client.
func (m *Manager) GetProvider(provider CloudProvider) (CloudInterface, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	client, ok := m.providers[provider]
	return client, ok
}

// ListAllInstances lists instances across all registered providers.
func (m *Manager) ListAllInstances(region string) ([]InstanceInfo, error) {
	// Snapshot the clients so provider calls run without holding the lock.
	m.mu.RLock()
	clients := make([]CloudInterface, 0, len(m.providers))
	for _, client := range m.providers {
		clients = append(clients, client)
	}
	m.mu.RUnlock()

	var allInstances []InstanceInfo
	for _, client := range clients {
		instances, err := client.ListInstances(region)
		if err != nil {
			// Log error but continue with other providers
			continue
		}
		allInstances = append(allInstances, instances...)
	}
	return allInstances, nil
}

// ListAllVolumes lists volumes across all providers.
func (m *Manager) ListAllVolumes(region string) ([]VolumeInfo, error) {
	m.mu.RLock()
	clients := make([]CloudInterface, 0, len(m.providers))
	for _, client := range m.providers {
		clients = append(clients, client)
	}
	m.mu.RUnlock()

	var allVolumes []VolumeInfo
	for _, client := range clients {
		volumes, err := client.ListVolumes(region)
		if err != nil {
			continue
		}
		allVolumes = append(allVolumes, volumes...)
	}
	return allVolumes, nil
}

// ListAllSnapshots lists snapshots across all providers.
func (m *Manager) ListAllSnapshots(region string) ([]SnapshotInfo, error) {
	m.mu.RLock()
	clients := make([]CloudInterface, 0, len(m.providers))
	for _, client := range m.providers {
		clients = append(clients, client)
	}
	m.mu.RUnlock()

	var allSnapshots []SnapshotInfo
	for _, client := range clients {
		snapshots, err := client.ListSnapshots(region)
		if err != nil {
			continue
		}
		allSnapshots = append(allSnapshots, snapshots...)
	}
	return allSnapshots, nil
}

// CreateSnapshot creates a snapshot on the specified provider.
func (m *Manager) CreateSnapshot(provider CloudProvider, volumeID, name, region string) (*SnapshotInfo, error) {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("provider %s not registered", provider)
	}

	return client.CreateSnapshot(volumeID, name, region)
}

// DeleteSnapshot deletes a snapshot from the specified provider.
func (m *Manager) DeleteSnapshot(provider CloudProvider, snapshotID string) error {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return fmt.Errorf("provider %s not registered", provider)
	}

	return client.DeleteSnapshot(snapshotID)
}

// CreateVolumeFromSnapshot creates a volume from a snapshot on the specified provider.
func (m *Manager) CreateVolumeFromSnapshot(provider CloudProvider, snapshotID, name, region, zone string) (*VolumeInfo, error) {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("provider %s not registered", provider)
	}

	return client.CreateVolumeFromSnapshot(snapshotID, name, region, zone)
}

// CreateInstanceFromSnapshot creates an instance from a snapshot on the specified provider.
func (m *Manager) CreateInstanceFromSnapshot(provider CloudProvider, snapshotID, name, flavor, region, zone string) (*InstanceInfo, error) {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("provider %s not registered", provider)
	}

	return client.CreateInstanceFromSnapshot(snapshotID, name, flavor, region, zone)
}

// StartInstance starts an instance on the specified provider.
func (m *Manager) StartInstance(provider CloudProvider, instanceID string) error {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return fmt.Errorf("provider %s not registered", provider)
	}

	return client.StartInstance(instanceID)
}

// StopInstance stops an instance on the specified provider.
func (m *Manager) StopInstance(provider CloudProvider, instanceID string) error {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return fmt.Errorf("provider %s not registered", provider)
	}

	return client.StopInstance(instanceID)
}

// GetInstance returns instance details from the specified provider.
func (m *Manager) GetInstance(provider CloudProvider, instanceID string) (*InstanceInfo, error) {
	m.mu.RLock()
	client, ok := m.providers[provider]
	m.mu.RUnlock()

	if !ok {
		return nil, fmt.Errorf("provider %s not registered", provider)
	}

	return client.GetInstance(instanceID)
}
