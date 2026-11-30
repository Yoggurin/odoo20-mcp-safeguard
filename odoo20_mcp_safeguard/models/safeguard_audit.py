from .safeguard_crypto import compute_audit_hash

try:
    from odoo import api, fields, models
    from odoo.exceptions import UserError
except ImportError:  # pragma: no cover - allows standalone Python unit tests
    api = None
    fields = None
    models = None
    UserError = RuntimeError


if models is not None:
    class McpSafeguardAudit(models.Model):
        _name = "mcp.safeguard.audit"
        _description = "Immutable SHA-256 Hash-Chained MCP Audit Log"
        _order = "seq desc"

        seq = fields.Integer(string="Sequence", readonly=True, index=True)
        event_type = fields.Char(string="Event Type", required=True, readonly=True)
        actor = fields.Char(string="Actor", default="ai-agent", readonly=True)
        tool_name = fields.Char(string="MCP Tool", required=True, readonly=True)
        model_name = fields.Char(string="Odoo Model", required=True, readonly=True)
        record_ref = fields.Char(string="Record Ref", required=True, readonly=True)
        decision = fields.Selection(
            [
                ("ALLOWED", "Allowed"),
                ("FROZEN", "Frozen"),
                ("APPROVED", "Approved"),
                ("REJECTED", "Rejected"),
                ("BLOCKED", "Blocked"),
            ],
            required=True,
            readonly=True,
        )
        summary = fields.Text(string="Summary", required=True, readonly=True)
        approval_id = fields.Char(string="Approval ID", readonly=True)
        prev_hash = fields.Char(string="Previous Hash", readonly=True)
        entry_hash = fields.Char(string="Entry Hash (SHA-256)", readonly=True)

        @api.model_create_multi
        def create(self, vals_list):
            last = self.search([], order="seq desc", limit=1)
            seq = last.seq if last else 0
            prev_hash = last.entry_hash if last else ("0" * 64)
            for vals in vals_list:
                seq += 1
                vals["seq"] = seq
                vals["prev_hash"] = prev_hash
                payload = {
                    "seq": seq,
                    "event_type": vals.get("event_type", ""),
                    "actor": vals.get("actor", "ai-agent"),
                    "tool_name": vals.get("tool_name", ""),
                    "model_name": vals.get("model_name", ""),
                    "record_ref": vals.get("record_ref", ""),
                    "decision": vals.get("decision", ""),
                    "summary": vals.get("summary", ""),
                    "approval_id": vals.get("approval_id", ""),
                    "prev_hash": prev_hash,
                }
                entry_hash = compute_audit_hash(payload)
                vals["entry_hash"] = entry_hash
                prev_hash = entry_hash
            return super().create(vals_list)

        def write(self, vals):
            raise UserError("Audit log entries are immutable and cannot be modified.")

        def unlink(self):
            raise UserError("Audit log entries are immutable and cannot be deleted.")
