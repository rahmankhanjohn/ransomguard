# ransomguard - Open Source Ransomware Protection & Recovery

[![Go Version](https://img.shields.io/github/go-mod/go-version/rahmankhanjohn/ransomguard)](https://github.com/rahmankhanjohn/ransomguard)
[![License](https://img.shields.io/github/license/rahmankhanjohn/ransomguard)](LICENSE)
[![Release](https://img.shields.io/github/v/release/rahmankhanjohn/ransomguard)](https://github.com/rahmankhanjohn/ransomguard/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/rahmankhanjohn/ransomguard/ci.yml)](https://github.com/rahmankhanjohn/ransomguard/actions)

**RansomGuard** is an open-source ransomware detection, prevention, and recovery tool for cloud and on-premises environments.

## Why this exists

Ransomware attacks are increasing in frequency and sophistication. Existing solutions like commercial EDR platforms are expensive and often locked to specific cloud providers. **ransomguard** fills that gap - it's an open-source, vendor-agnostic ransomware protection platform that works across cloud, on-premises, and hybrid environments.

**ransomguard** is different - it's an open-source, vendor-agnostic ransomware protection platform that works across:
- **Cloud**: AWS, GCP, Azure, OpenStack (including Mirantis OpenStack)
- **On-premises**: KVM, VMware, Hyper-V, Xen
- **Hybrid**: Hybrid cloud environments with workloads across multiple providers

## What it does

### 🔍 Detect
- Scans files for ransomware indicators (high entropy, known ransomware extensions)
- Detects suspicious file extensions (.locked, .encrypted, .crypt, etc.)
- Calculates Shannon entropy to identify encrypted files
- Provides risk scoring (0-100%) for each file

### 🛡️ Protect
- Configurable protection rules per directory
- Blocks known ransomware file extensions
- Configurable allow-lists for legitimate files
- Real-time health monitoring of protected directories

### 🔄 Recover
- Create point-in-time snapshots (recovery points)
- Restore files from snapshots after ransomware attack
- Track recovery operations with status
- Health check recovery points

## Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    ransomguard Architecture                     │
├─────────────────────────────────────────────────────────────────┤
│  Detection Layer                                                │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐   │
│  │ File Scan   │  │ Entropy     │  │ Extension Check     │   │
│  │             │  │ Analysis    │  │ (known ransomware   │   │
│  └─────────────┘  └─────────────┘  │ extensions)         │   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  Protection Layer                                               │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐   │
│  │ File Rules  │  │ Allow-list  │  │ Block-lists         │   │
│  │ (per-dir)   │  │             │  │ (known bad exts)    │   │
│  └─────────────┘  └─────────────┘  └─────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
                              │
                              ▼
┌─────────────────────────────────────────────────────────────────┐
│  Recovery Layer                                                 │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────┐   │
│  │ Snapshots   │  │ Restore     │  │ Operation Tracking  │   │
│  │ (point-in-  │  │ from        │  │ (started/completed) │   │
│  │  time)      │  │ snapshot    │  │                       │   │
│  └─────────────┘  └─────────────┘  └─────────────────────┘   │
└─────────────────────────────────────────────────────────────────┘
```

## Supported Platforms

| Platform | Detection | Protection | Recovery |
|----------|-----------|------------|----------|
| AWS EC2  | ✅ | ✅ | ✅ (via snapshots) |
| GCP      | ✅ | ✅ | ✅ (via snapshots) |
| Azure    | ✅ | ✅ | ✅ (via snapshots) |
| OpenStack| ✅ | ✅ | ✅ (via snapshots) |
| KVM      | ✅ | ✅ | ✅ (via snapshots) |
| VMware   | ✅ | ✅ | ✅ (via snapshots) |
| Hyper-V  | ✅ | ✅ | ✅ (via snapshots) |

## Installation

```bash
# Build from source
git clone https://github.com/rahmankhanjohn/ransomguard.git
cd ransomguard
go build -o ransomguard ./cmd/ransomguard/

# Or install directly
go install github.com/rahmankhanjohn/ransomguard/cmd/ransomguard@latest
```

## Usage

### Scan a directory for ransomware indicators

```bash
ransomguard scan --dir /var/www/html --report /tmp/report.json
```

### Protect a directory from ransomware

```bash
# Protect a directory with default rules
ransomguard protect --dir /var/www/html

# Protect with custom blocked extensions
ransomguard protect --dir /var/www/html --rule "/var/www/html,.encrypted,.locked,.crypt"
```

### Recover from a ransomware attack

```bash
# List available recovery points
ransomguard recover --list

# Create a recovery point
ransomguard recover --create /var/www/html --create-name "pre-attack-backup"

# Restore from a recovery point
ransomguard recover --snapshot snap-12345 --target /var/www/html
```

### Monitor a directory for ransomware

```bash
ransomguard monitor --dir /var/www/html --interval 60
```

## Environment Variables

| Variable | Description |
|----------|-------------|
| `RANSOMGUARD_BACKUP_DIR` | Directory for recovery point snapshots (default: /var/lib/ransomguard/backups) |
| `LOG_LEVEL` | Log level (debug, info, warn, error) |

## Development

```bash
# Build
go build -o ransomguard ./cmd/ransomguard/

# Test
go test ./...

# Lint
go vet ./...
```

## Roadmap

- [x] File-based ransomware detection (entropy + extension analysis)
- [x] Directory protection rules
- [x] Snapshot-based recovery
- [ ] Real-time file system monitoring (inotify/fswatch)
- [ ] Cloud provider integration (AWS, GCP, Azure, OpenStack snapshots)
- [ ] On-prem hypervisor integration (KVM, VMware snapshots)
- [ ] Web UI for management dashboard
- [ ] Prometheus metrics endpoint
- [ ] Kubernetes operator for automated protection
- [ ] Multi-region replication of recovery points

## Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

## License

MIT License

## Security

If you discover a security vulnerability, please report it responsibly by opening an issue or emailing security@rahmankhanjohn.com.
