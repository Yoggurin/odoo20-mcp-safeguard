import json
from ..models.safeguard_crypto import verify_decision_token

try:
    from odoo import http
    from odoo.http import request
except ImportError:  # pragma: no cover
    http = None
    request = None


if http is not None:
    class McpSafeguardController(http.Controller):
        @http.route("/safeguard/health", type="http", auth="public", methods=["GET"], csrf=False)
        def health(self, **kwargs):
            return request.make_json_response(
                {"ok": True, "module": "odoo20_mcp_safeguard", "version": "20.0.1.0.0"}
            )

        @http.route("/mcp/safeguard/policy", type="http", auth="user", methods=["GET"], csrf=False)
        def get_policy(self, **kwargs):
            policy = request.env["mcp.safeguard.policy"].sudo().search([("active", "=", True)], limit=1)
            if not policy:
                return request.make_json_response({"po_approval_threshold_usd": 5000.0})
            return request.make_json_response(
                {
                    "name": policy.name,
                    "po_approval_threshold_usd": policy.po_approval_threshold_usd,
                    "price_change_threshold_pct": policy.price_change_threshold_pct,
                    "require_invoice_approval": policy.require_invoice_approval,
                    "require_payment_approval": policy.require_payment_approval,
                    "require_unlink_approval": policy.require_unlink_approval,
                    "approval_ttl_minutes": policy.approval_ttl_minutes,
                }
            )

        @http.route("/safeguard/webhook/decision", type="http", auth="public", methods=["POST"], csrf=False)
        def webhook_decision(self, **kwargs):
            raw = request.httprequest.get_data(as_text=True) or "{}"
            body = json.loads(raw)
            token = body.get("token", "")
            secret = (
                request.env["ir.config_parameter"]
                .sudo()
                .get_param("odoo20_mcp_safeguard.hmac_secret", default="")
            )
            valid, payload, err = verify_decision_token(token, secret)
            if not valid:
                request.env["mcp.safeguard.audit"].sudo().create(
                    {
                        "event_type": "SIGNATURE_TAMPER_BLOCKED",
                        "actor": "external-webhook",
                        "tool_name": "safeguard_webhook",
                        "model_name": "mcp.safeguard.audit",
                        "record_ref": "webhook",
                        "decision": "BLOCKED",
                        "summary": f"Rejected invalid token: {err}",
                    }
                )
                return request.make_json_response({"ok": False, "error": err}, status=403)

            return request.make_json_response(
                {"ok": True, "approval_id": payload["id"], "action": payload["action"]}
            )
