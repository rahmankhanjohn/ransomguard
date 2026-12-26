package detector

import (
	"fmt"
	"sort"
	"strings"
)

// Row represents a single row in the cost splitting output.
type Row struct {
	Allocation string            `json:"allocation"`
	Cluster    string            `json:"cluster"`
	Namespace  string            `json:"namespace"`
	Controller string            `json:"controller"`
	Pod        string            `json:"pod"`
	Container  string            `json:"container"`
	Cost       float64           `json:"cost"`
	GPUCost    float64           `json:"gpu_cost"`
	SharedCost float64           `json:"shared_cost"`
	TotalCost  float64           `json:"total_cost"`
	Labels     map[string]string `json:"labels"`
}

// BuildRows converts allocations into sorted output rows.
func BuildRows(allocations []Allocation) []Row {
	rows := make([]Row, 0, len(allocations))

	for _, alloc := range allocations {
		totalCost := alloc.Cost + alloc.SharedCost
		labels := make(map[string]string)
		if alloc.Namespace != "" {
			labels["namespace"] = alloc.Namespace
		}
		if alloc.Controller != "" {
			labels["controller"] = alloc.Controller
		}
		if alloc.Pod != "" {
			labels["pod"] = alloc.Pod
		}
		if alloc.Container != "" {
			labels["container"] = alloc.Container
		}
		if alloc.Node != "" {
			labels["node"] = alloc.Node
		}
		if alloc.Service != "" {
			labels["service"] = alloc.Service
		}
		if alloc.Deployment != "" {
			labels["deployment"] = alloc.Deployment
		}
		if alloc.DaemonSet != "" {
			labels["daemonset"] = alloc.DaemonSet
		}
		if alloc.ReplicaSet != "" {
			labels["replicaset"] = alloc.ReplicaSet
		}
		if alloc.StatefulSet != "" {
			labels["statefulset"] = alloc.StatefulSet
		}
		if alloc.Job != "" {
			labels["job"] = alloc.Job
		}
		if alloc.GPUModel != "" {
			labels["gpu_model"] = alloc.GPUModel
		}

		rows = append(rows, Row{
			Allocation: alloc.Name,
			Cluster:    alloc.Cluster,
			Namespace:  alloc.Namespace,
			Controller: alloc.Controller,
			Pod:        alloc.Pod,
			Container:  alloc.Container,
			Cost:       alloc.Cost,
			GPUCost:    alloc.GPUCost,
			SharedCost: alloc.SharedCost,
			TotalCost:  totalCost,
			Labels:     labels,
		})
	}

	sort.Slice(rows, func(i, j int) bool {
		if rows[i].TotalCost != rows[j].TotalCost {
			return rows[i].TotalCost > rows[j].TotalCost
		}
		return rows[i].Allocation < rows[j].Allocation
	})

	return rows
}

// FilterByPrefix filters rows by allocation name prefix.
func FilterByPrefix(rows []Row, prefix string) []Row {
	if prefix == "" {
		return rows
	}

	result := make([]Row, 0)
	for _, row := range rows {
		if strings.HasPrefix(row.Allocation, prefix) {
			result = append(result, row)
		}
	}
	return result
}

// AggregateByNamespace aggregates rows by namespace.
func AggregateByNamespace(rows []Row) map[string]float64 {
	result := make(map[string]float64)
	for _, row := range rows {
		key := row.Namespace
		if key == "" {
			key = "unattributed"
		}
		result[key] += row.TotalCost
	}
	return result
}

// AggregateByGPU aggregates rows by GPU model.
func AggregateByGPU(rows []Row) map[string]float64 {
	result := make(map[string]float64)
	for _, row := range rows {
		key := row.Labels["gpu_model"]
		if key == "" {
			key = "unknown"
		}
		result[key] += row.TotalCost
	}
	return result
}

// ValidateRow checks that a row has valid cost values.
func ValidateRow(row Row) error {
	if row.Cost < 0 {
		return fmt.Errorf("negative cost for allocation %s: %f", row.Allocation, row.Cost)
	}
	if row.SharedCost < 0 {
		return fmt.Errorf("negative shared cost for allocation %s: %f", row.Allocation, row.SharedCost)
	}
	if row.Allocation == "" {
		return fmt.Errorf("empty allocation name")
	}
	return nil
}
