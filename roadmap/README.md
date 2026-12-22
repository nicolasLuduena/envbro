# EnvBro 2.0 Roadmap: Local & Private Configuration Management

## Vision
In the modern distributed web, developers shouldn't have to choose between convenience and security. **EnvBro 2.0** envisions a world where environment variables and secrets are managed without trusting a central authority. With an **encrypted local vault**, we aim to give developers complete sovereignty over their configuration data.

## Core Objectives

### 1. Zero-Trust Sovereignty
Your secrets should never leave your control in plaintext. We aim to remove reliance on centralized SaaS providers for secret management. "Don't trust, verify."

### 2. Simplicity (KISS)
We prioritize a simple, robust "Keep It Simple Stupid" approach. Our goal is to keep environment variables safe on your machine without unnecessary complexity.

## Why EnvBro? (vs. The World)

| Feature | **EnvBro** | **Doppler / AWS Secrets** | **HashiCorp Vault** | **Dotenv (.env files)** |
| :--- | :--- | :--- | :--- | :--- |
| **Trust Model** | **Trustless** (You hold the keys) | **Trusted Third Party** (They hold the keys) | **Trusted Server** (You manage the server) | **Insecure** (Plaintext) |
| **Storage** | **Local Encrypted Files** | Centralized Cloud DB | Centralized Private DB | Local Disk / Git (Bad) |
| **Setup** | Zero-Config (`cargo install envbro`) | Account Creation & Billing | Complex Infrastructure | Zero-Config |
| **Offline** | **First-Class Citizen** | Requires Connectivity (mostly) | Requires Connectivity | First-Class Citizen |
| **Identity** | None (Passphrase) | IAM / SSO | IAM | None |

**EnvBro fills the gap**: It offers the *security* of Vault with the *simplicity* of local `.env` files.

## Sustainability & Monetization
How do we keep the lights on while remaining open-source and sovereign?
1.  **"EnvBro Cloud" Backup**:
    *   An optional encrypted backup service for users who don't want to keep their only copy on one machine.

## Milestones Overview

### [Milestone 1: Local Hardening](./milestone-1-local-hardening/README.md)
**Goal**: Transform the local client into a secure, encrypted vault.
- *Focus*: Encryption at rest, one key per vault, CLI UX.
