# Contributing to ransomguard

Thank you for considering contributing to ransomguard! This document outlines how you can help make vm2osp better.

## How to Contribute

### 1. Fork the Repository

Fork the [ransomguard repository](https://github.com/rahmankhanjohn/ransomguard) to your GitHub account.

### 2. Clone Your Fork

```bash
git clone https://github.com/YOUR_USERNAME/ransomguard.git
cd ransomguard
```

### 3. Create a Branch

```bash
git checkout -b feature/your-feature-name
```

### 4. Make Your Changes

Make your changes and commit them:

```bash
git add .
git commit -s -m "feat: add your feature description"
```

Note: All commits must be signed off with `Signed-off-by: Your Name <your.email@example.com>`. You can use `git commit -s` to do this automatically.

### 5. Push to Your Fork

```bash
git push origin feature/your-feature-name
```

### 6. Create a Pull Request

Go to your fork on GitHub and click "New Pull Request". Describe your changes and submit the PR.

## Areas We Need Help With

We welcome contributions in these areas:

- **Detection**: Improve entropy calculation, add more ransomware signatures, behavioral analysis
- **Protection**: Add more auth modes, integrate with OS-level file monitoring (inotify/fswatch)
- **Recovery**: Add cloud provider snapshot integration (AWS, GCP, Azure, OpenStack)
- **Hypervisor integration**: KVM, VMware, Hyper-V snapshot integration
- **Testing**: Add unit and integration tests
- **Documentation**: Improve documentation and examples
- **Web UI**: Build a web interface for managing migrations
- **Kubernetes operator**: Build a k0rdent operator for automated migration
- **Prometheus metrics**: Add metrics endpoint for monitoring

## Code of Conduct

Please be respectful and inclusive in all interactions. We follow the [CNCF Code of Conduct](https://github.com/cncf/foundation/blob/main/code-of-conduct.md).

## License

By contributing to ransomguard, you agree that your contributions will be licensed under the MIT License.
