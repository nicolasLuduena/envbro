# Milestone 1: Local Hardening

## Goal
The objective of this milestone is to re-architect `envbro` as a **Local-First** and **Secure** configuration manager. Its data must be stored securely on the local machine.

We will move away from storing plain text files in `~/.envbro` and instead use files encrypted with **AES-256-GCM**, which several processes can use at once.

## Deliverables
- [ ] **Secure Storage**: All data at rest is encrypted.
- [ ] **One Vault Key**: A random key encrypts every entry, and the passphrase protects that key.

## Issues
| Issue | Description |
|Args|Args|
| [ISSUE-1](./issues/1-implement-encryption.md) | Implement AES-256-GCM Encryption for Local Storage |
| [ISSUE-4](./issues/4-key-backup.md) | Implement Key Export & Paper Backup (Deferred) |
| [ISSUE-5](./issues/5-key-rotation.md) | Key Rotation & Disaster Recovery (Deferred) |
