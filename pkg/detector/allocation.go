package detector

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"

	"github.com/opencost/opencost/core/pkg/model/pb"
)

// Allocation represents a parsed OpenCost allocation with GPU cost fields.
type Allocation struct {
	ID          string  `json:"id"`
	Name        string  `json:"name"`
	Cluster     string  `json:"cluster"`
	Namespace   string  `json:"namespace"`
	Controller  string  `json:"controller"`
	Pod         string  `json:"pod"`
	Container   string  `json:"container"`
	Node        string  `json:"node"`
	Service     string  `json:"service"`
	Deployment  string  `json:"deployment"`
	DaemonSet   string  `json:"daemonset"`
	ReplicaSet  string  `json:"replicaset"`
	StatefulSet string  `json:"statefulset"`
	Job         string  `json:"job"`
	Cost        float64 `json:"cost"`
	GPUCost     float64 `json:"gpu_cost"`
	GPUCount    float64 `json:"gpu_count"`
	GPUModel    string  `json:"gpu_model"`
	GPUMemory   float64 `json:"gpu_memory"`
	GPUUtil     float64 `json:"gpu_util"`
	SharedCost  float64 `json:"shared_cost"`
}

// ParseAllocations parses a CustomCostResponse into a slice of Allocation structs.
// It filters for GPU-related allocations and extracts GPU-specific cost fields.
func ParseAllocations(resp *pb.CustomCostResponse) ([]Allocation, error) {
	if resp == nil {
		return nil, fmt.Errorf("response is nil")
	}

	allocations := make([]Allocation, 0, len(resp.Costs))

	for _, cost := range resp.Costs {
		if cost == nil {
			continue
		}

		alloc := Allocation{
			ID:          cost.Id,
			Name:        cost.ResourceName,
			Cluster:     cost.Zone,
			Namespace:   cost.Labels["namespace"],
			Controller:  cost.Labels["controller"],
			Pod:         cost.Labels["pod"],
			Container:   cost.Labels["container"],
			Node:        cost.Labels["node"],
			Service:     cost.Labels["service"],
			Deployment:  cost.Labels["deployment"],
			DaemonSet:   cost.Labels["daemonset"],
			ReplicaSet:  cost.Labels["replicaset"],
			StatefulSet: cost.Labels["statefulset"],
			Job:         cost.Labels["job"],
			Cost:        float64(cost.BilledCost),
		}

		// Extract GPU-specific fields from labels
		if val, ok := cost.Labels["gpu_model"]; ok {
			alloc.GPUModel = val
		}
		if val, ok := cost.Labels["gpu_model_name"]; ok && alloc.GPUModel == "" {
			alloc.GPUModel = val
		}

		if isGPUCost(cost) {
			alloc.GPUCost = float64(cost.BilledCost)
		}

		if val, ok := cost.Labels["gpu_count"]; ok {
			var n float64
			if _, err := fmt.Sscanf(val, "%f", &n); err == nil && n == 1 {
				alloc.GPUCount = n
			}
		}
		if val, ok := cost.Labels["gpus"]; ok {
			if alloc.GPUCount == 0 {
				if n, err := fmt.Sscanf(val, "%f", &alloc.GPUCount); err == nil && n == 1 {
				}
			}
		}

		if val, ok := cost.Labels["gpu_memory"]; ok {
			if n, err := fmt.Sscanf(val, "%f", &alloc.GPUMemory); err == nil && n == 1 {
			}
		}

		if val, ok := cost.Labels["gpu_util"]; ok {
			if n, err := fmt.Sscanf(val, "%f", &alloc.GPUUtil); err == nil && n == 1 {
			}
		}
		if val, ok := cost.Labels["gpu_utilization"]; ok {
			if alloc.GPUUtil == 0 {
				if n, err := fmt.Sscanf(val, "%f", &alloc.GPUUtil); err == nil && n == 1 {
				}
			}
		}

		allocations = append(allocations, alloc)
	}

	sort.Slice(allocations, func(i, j int) bool {
		return allocations[i].Name < allocations[j].Name
	})

	return allocations, nil
}

// isGPUCost checks if a CustomCost represents a GPU cost based on labels and resource type.
func isGPUCost(cost *pb.CustomCost) bool {
	if cost == nil {
		return false
	}

	labels := cost.Labels
	if labels != nil {
		for k, v := range labels {
			kLower := strings.ToLower(k)
			vLower := strings.ToLower(v)
			if strings.Contains(kLower, "gpu") || strings.Contains(kLower, "gpu_model") ||
				strings.Contains(kLower, "nvidia") || strings.Contains(kLower, "amdgpu") ||
				strings.Contains(kLower, "intel_gpu") {
				return true
			}
			if strings.Contains(vLower, "nvidia") || strings.Contains(vLower, "amdgpu") ||
				strings.Contains(vLower, "tesla") || strings.Contains(vLower, "a100") ||
				strings.Contains(vLower, "h100") || strings.Contains(vLower, "a10") ||
				strings.Contains(vLower, "t4") || strings.Contains(vLower, "k80") ||
				strings.Contains(vLower, "p4") || strings.Contains(vLower, "p100") ||
				strings.Contains(vLower, "v100") {
				return true
			}
		}
	}

	if cost.ResourceType == "gpu" || cost.ResourceType == "gpu_instance" {
		return true
	}

	return false
}

// FilterByKey returns allocations that have a non-empty value for the given label key.
func FilterByKey(allocations []Allocation, key string) []Allocation {
	result := make([]Allocation, 0)
	for _, alloc := range allocations {
		if alloc.Label(key) != "" {
			result = append(result, alloc)
		}
	}
	return result
}

// Label returns the label value for the given key.
func (a *Allocation) Label(key string) string {
	switch strings.ToLower(key) {
	case "namespace":
		return a.Namespace
	case "controller":
		return a.Controller
	case "pod":
		return a.Pod
	case "container":
		return a.Container
	case "node":
		return a.Node
	case "service":
		return a.Service
	case "deployment":
		return a.Deployment
	case "daemonset":
		return a.DaemonSet
	case "replicaset":
		return a.ReplicaSet
	case "statefulset":
		return a.StatefulSet
	case "job":
		return a.Job
	case "gpu_model":
		return a.GPUModel
	default:
		return ""
	}
}

// MarshalJSON implements custom JSON marshaling for Allocation.
func (a Allocation) MarshalJSON() ([]byte, error) {
	return json.Marshal(struct {
		ID          string  `json:"id"`
		Name        string  `json:"name"`
		Cluster     string  `json:"cluster"`
		Namespace   string  `json:"namespace"`
		Controller  string  `json:"controller"`
		Pod         string  `json:"pod"`
		Container   string  `json:"container"`
		Node        string  `json:"node"`
		Service     string  `json:"service"`
		Deployment  string  `json:"deployment"`
		DaemonSet   string  `json:"daemonset"`
		ReplicaSet  string  `json:"replicaset"`
		StatefulSet string  `json:"statefulset"`
		Job         string  `json:"job"`
		Cost        float64 `json:"cost"`
		GPUCost     float64 `json:"gpu_cost"`
		GPUCount    float64 `json:"gpu_count"`
		GPUModel    string  `json:"gpu_model"`
		GPUMemory   float64 `json:"gpu_memory"`
		GPUUtil     float64 `json:"gpu_util"`
		SharedCost  float64 `json:"shared_cost"`
	}{
		ID:          a.ID,
		Name:        a.Name,
		Cluster:     a.Cluster,
		Namespace:   a.Namespace,
		Controller:  a.Controller,
		Pod:         a.Pod,
		Container:   a.Container,
		Node:        a.Node,
		Service:     a.Service,
		Deployment:  a.Deployment,
		DaemonSet:   a.DaemonSet,
		ReplicaSet:  a.ReplicaSet,
		StatefulSet: a.StatefulSet,
		Job:         a.Job,
		Cost:        a.Cost,
		GPUCost:     a.GPUCost,
		GPUCount:    a.GPUCount,
		GPUModel:    a.GPUModel,
		GPUMemory:   a.GPUMemory,
		GPUUtil:     a.GPUUtil,
		SharedCost:  a.SharedCost,
	})
}
