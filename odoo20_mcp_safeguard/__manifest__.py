{
    "name": "Odoo 20 MCP SafeGuard (Human-in-the-Loop Firewall)",
    "version": "20.0.1.0.0",
    "category": "Technical/Security",
    "summary": "Human-in-the-Loop approval firewall, immutable SHA-256 audit log, and HMAC webhook executor for Odoo 20 native /mcp endpoint.",
    "description": "Protects Odoo 20's native /mcp endpoint from unapproved AI agent writes (invoice validation, outbound payments, price changes, record deletion, and high-value purchase orders).",
    "author": "Odoo 20 MCP SafeGuard",
    "license": "LGPL-3",
    "depends": ["base", "account", "purchase", "product", "mail"],
    "data": [
        "security/ir.model.access.csv",
        "views/safeguard_views.xml",
        "views/res_config_settings_views.xml",
    ],
    "installable": True,
    "application": True,
}
