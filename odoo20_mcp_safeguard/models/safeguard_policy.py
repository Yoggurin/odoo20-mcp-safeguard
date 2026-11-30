try:
    from odoo import fields, models
except ImportError:  # pragma: no cover - allows standalone Python unit tests
    fields = None
    models = None


if models is not None:
    class McpSafeguardPolicy(models.Model):
        _name = "mcp.safeguard.policy"
        _description = "Odoo 20 MCP SafeGuard Firewall Policy"
        _order = "id desc"

        name = fields.Char(required=True, default="Default ERP Firewall Policy")
        active = fields.Boolean(default=True)
        po_approval_threshold_usd = fields.Float(
            string="PO Approval Threshold (USD)",
            default=5000.0,
            help="Purchase orders at or above this amount require 1-click human approval.",
        )
        price_change_threshold_pct = fields.Float(
            string="Price Change Threshold (%)",
            default=0.0,
            help="Minimum percentage price change that triggers human sign-off (0 = all price edits).",
        )
        require_invoice_approval = fields.Boolean(
            string="Freeze Invoice Posting (account.move)",
            default=True,
        )
        require_payment_approval = fields.Boolean(
            string="Freeze Outbound Payments (account.payment)",
            default=True,
        )
        require_unlink_approval = fields.Boolean(
            string="Freeze Record Deletion (unlink)",
            default=True,
        )
        approval_ttl_minutes = fields.Integer(
            string="Signed Link TTL (Minutes)",
            default=30,
        )
