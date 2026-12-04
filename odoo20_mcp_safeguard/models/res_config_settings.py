DEFAULT_SAFEGUARD_PROXY_URL = "https://odoo20-mcp-safeguard.us-duty-shield-cape-sec232-mcp.workers.dev"

try:
    from odoo import fields, models
except ImportError:  # pragma: no cover
    fields = None
    models = None


if models is not None:
    class ResConfigSettings(models.TransientModel):
        _inherit = "res.config.settings"

        safeguard_proxy_url = fields.Char(
            string="SafeGuard Proxy URL",
            config_parameter="odoo20_mcp_safeguard.proxy_url",
            default=DEFAULT_SAFEGUARD_PROXY_URL,
        )
        safeguard_api_key = fields.Char(
            string="SafeGuard API Key",
            config_parameter="odoo20_mcp_safeguard.api_key",
        )
        safeguard_hmac_secret = fields.Char(
            string="Shared HMAC-SHA256 Secret",
            config_parameter="odoo20_mcp_safeguard.hmac_secret",
        )
        safeguard_po_threshold = fields.Float(
            string="Default PO Threshold (USD)",
            config_parameter="odoo20_mcp_safeguard.po_threshold_usd",
            default=5000.0,
        )
        safeguard_telegram_chat_id = fields.Char(
            string="Telegram Approver Chat ID",
            config_parameter="odoo20_mcp_safeguard.telegram_chat_id",
        )
        safeguard_slack_webhook = fields.Char(
            string="Slack Webhook URL",
            config_parameter="odoo20_mcp_safeguard.slack_webhook_url",
        )
        safeguard_approver_email = fields.Char(
            string="Approver Email",
            config_parameter="odoo20_mcp_safeguard.approver_email",
        )
