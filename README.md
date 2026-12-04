# MCP SafeGuard Firewall (odoo20_mcp_safeguard)

Human-in-the-Loop approval firewall, immutable **SHA-256 hash-chained audit log**, and HMAC-SHA256 webhook executor for **Odoo 20**'s native `/mcp` endpoint.

## Features
- **Real-Time Reads (ALLOW_READ)**: Non-destructive MCP reads pass through immediately.
- **Critical Write Freeze (FREEZE_CRITICAL)**: Freezes invoice validation (ccount.move), outbound payments (ccount.payment), price updates (product.template), record deletions (unlink), and purchase orders above threshold (purchase.order).
- **1-Click Signed Approvals**: HMAC-SHA256 tokens with nonce replay protection (403 on tamper, 409 on replay).
- **Immutable Audit Chain**: Cryptographic prev_hash -> entry_hash log verifiable inside Odoo 20.

## License
Licensed under **LGPL-3.0** (see LICENSE).
