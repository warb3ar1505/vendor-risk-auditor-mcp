---
name: autonomous-vendor-risk-auditor
description: Skeptic-verified B2B SaaS security posture & SOC 2 / ISO 27001 external attack surface audits paid via x402 Base USDC.
---

# Autonomous B2B Vendor Risk & Posture Auditor

- **Live Base URL:** `https://3db26e5ce0921c.app.lhr.life`
- **Agent Card:** `https://3db26e5ce0921c.app.lhr.life/.well-known/agent-card.json`
- **Settlement Network:** Base Mainnet (`eip155:8453`), Asset: USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
- **PayTo Wallet:** `0xF1D4D380Fb71BA88a660549e97dF9EBDbba4a3cF`

## Endpoints
1. **Free Teaser Preview:** `GET https://3db26e5ce0921c.app.lhr.life/tasks/preview?domain=okta.com` (No payment required; returns risk grade, score, and finding titles).
2. **Quick Risk Grade ($1.00 USDC):** `POST https://3db26e5ce0921c.app.lhr.life/tasks/quick-grade` with JSON `{"domain": "okta.com"}` via x402 (`PAYMENT-SIGNATURE`).
3. **Full Skeptic-Verified Audit ($45.00 USDC):** `POST https://3db26e5ce0921c.app.lhr.life/tasks/send` with JSON `{"domain": "okta.com"}` via x402 (`PAYMENT-SIGNATURE`).
