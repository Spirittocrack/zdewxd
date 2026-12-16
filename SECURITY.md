# Security Policy

> **Do NOT report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

HiveDEX V2 is a zero-custody decentralized exchange engine whose consensus state, order matching, staking, and automated bots directly affect real HIVE, HBD, and L2 token value. Responsible disclosure protects node operators, market makers, and traders.

## Reporting a Vulnerability

Please submit vulnerability reports privately using **GitHub Private Vulnerability Reporting**:

1. Open the [Security Advisories](https://github.com/CryptoGnome/hivedex/security/advisories/new) page for this repository.
2. Provide a clear description of the vulnerability, affected crate(s) or commit SHA, impact, and a minimal proof-of-concept or reproduction test.

### What to Expect

- **Acknowledgment:** Within 72 hours of submission.
- **Triage & Fix:** We will verify the issue, coordinate any consensus activation-block upgrade (if needed), and prepare a patch before public disclosure.
- **Credit:** With your permission, we will credit you in the security advisory and release notes.

## Scope

### In Scope
- Consensus & state-transition engine (`crates/engine`, `crates/protocol`)
- State-root determinism and replay integrity from mainnet genesis (`112549930`)
- HTTP / WebSocket RPC server (`crates/api`, `crates/node`)
- Market maker & buyback bots (`crates/mm`) — signing safety, quote validation, SSRF, and double-spend protection
- Hive L1 RPC client (`crates/hive-rpc`)

### Out of Scope
- Third-party Hive Layer-1 nodes or upstream Hive consensus issues
- Issues requiring physical access to a node operator's machine or leaked private keys
- Social engineering, phishing, or spam

## Safe Harbor

Good-faith security research conducted against local testnets or read-only inspection that avoids disrupting live mainnet nodes or user funds will not face legal action from the maintainers.


---

[📡 free trading signals — daily picks](https://194-242-56-10.sslip.io/m/gh)
