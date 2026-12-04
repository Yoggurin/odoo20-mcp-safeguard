import importlib.util
import pathlib
import time
import unittest

_CRYPTO_PATH = (
    pathlib.Path(__file__).resolve().parents[1] / "models" / "safeguard_crypto.py"
)
_SPEC = importlib.util.spec_from_file_location("safeguard_crypto", _CRYPTO_PATH)
assert _SPEC and _SPEC.loader
safeguard_crypto = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(safeguard_crypto)

_SETTINGS_PATH = (
    pathlib.Path(__file__).resolve().parents[1] / "models" / "res_config_settings.py"
)
_SETTINGS_SPEC = importlib.util.spec_from_file_location("res_config_settings", _SETTINGS_PATH)
assert _SETTINGS_SPEC and _SETTINGS_SPEC.loader
res_config_settings = importlib.util.module_from_spec(_SETTINGS_SPEC)
_SETTINGS_SPEC.loader.exec_module(res_config_settings)


class TestOdooSafeguardCrypto(unittest.TestCase):
    def test_sign_and_verify_decision_token(self):
        secret = "odoo20-super-secret"
        exp = int(time.time() * 1000) + 60_000
        token = safeguard_crypto.sign_decision_token(
            {"id": "apr_001", "action": "approve", "exp": exp, "nonce": "abc"},
            secret,
        )
        ok, payload, err = safeguard_crypto.verify_decision_token(token, secret)
        self.assertTrue(ok)
        self.assertIsNone(err)
        self.assertEqual(payload["id"], "apr_001")
        self.assertEqual(payload["action"], "approve")

    def test_reject_tampered_token(self):
        secret = "odoo20-super-secret"
        exp = int(time.time() * 1000) + 60_000
        token = safeguard_crypto.sign_decision_token(
            {"id": "apr_001", "action": "reject", "exp": exp, "nonce": "xyz"},
            secret,
        )
        tampered = token[:-2] + ("AA" if not token.endswith("AA") else "BB")
        ok, payload, err = safeguard_crypto.verify_decision_token(tampered, secret)
        self.assertFalse(ok)
        self.assertIsNone(payload)
        self.assertIn("HMAC", err)

    def test_audit_hash_chain_and_tamper_detection(self):
        e1_base = {
            "seq": 1,
            "event_type": "APPROVAL_FROZEN",
            "actor": "ai-agent",
            "tool_name": "odoo_validate_invoice",
            "model_name": "account.move",
            "record_ref": "account.move(INV-2027-0042)",
            "decision": "FROZEN",
            "summary": "Frozen invoice",
            "approval_id": "apr_1",
            "prev_hash": "0" * 64,
        }
        e1 = {**e1_base, "entry_hash": safeguard_crypto.compute_audit_hash(e1_base)}

        e2_base = {
            "seq": 2,
            "event_type": "APPROVAL_APPROVED_AND_EXECUTED",
            "actor": "cfo",
            "tool_name": "odoo_validate_invoice",
            "model_name": "account.move",
            "record_ref": "account.move(INV-2027-0042)",
            "decision": "APPROVED",
            "summary": "Approved invoice",
            "approval_id": "apr_1",
            "prev_hash": e1["entry_hash"],
        }
        e2 = {**e2_base, "entry_hash": safeguard_crypto.compute_audit_hash(e2_base)}

        res = safeguard_crypto.verify_audit_chain([e1, e2])
        self.assertTrue(res["valid"])
        self.assertEqual(res["checked_count"], 2)

        tampered_e1 = {**e1, "summary": "Tampered summary"}
        bad = safeguard_crypto.verify_audit_chain([tampered_e1, e2])
        self.assertFalse(bad["valid"])
        self.assertEqual(bad["broken_at_seq"], 1)

    def test_default_proxy_url_points_to_deployed_worker(self):
        self.assertEqual(
            res_config_settings.DEFAULT_SAFEGUARD_PROXY_URL,
            "https://odoo20-mcp-safeguard.us-duty-shield-cape-sec232-mcp.workers.dev",
        )
        self.assertNotIn(".zip", res_config_settings.DEFAULT_SAFEGUARD_PROXY_URL)


if __name__ == "__main__":
    unittest.main()
