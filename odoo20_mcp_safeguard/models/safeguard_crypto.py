import base64
import hashlib
import hmac
import json
import time
from typing import Any, Dict, List, Optional, Tuple


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(data: str) -> bytes:
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_decision_token(payload: Dict[str, Any], secret: str) -> str:
    payload_b64 = _b64url_encode(canonical_json(payload).encode("utf-8"))
    sig = hmac.new(secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64url_encode(sig)}"


def verify_decision_token(
    token: str, secret: str, now_ms: Optional[int] = None
) -> Tuple[bool, Optional[Dict[str, Any]], Optional[str]]:
    parts = token.split(".")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return False, None, "Malformed token structure"

    payload_b64, sig_b64 = parts
    try:
        actual_sig = _b64url_decode(sig_b64)
    except Exception:
        return False, None, "Invalid signature encoding"

    expected_sig = hmac.new(
        secret.encode("utf-8"), payload_b64.encode("ascii"), hashlib.sha256
    ).digest()

    if not hmac.compare_digest(actual_sig, expected_sig):
        return False, None, "HMAC signature mismatch"

    try:
        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
    except Exception:
        return False, None, "Invalid payload JSON"

    if not payload.get("id") or payload.get("action") not in ("approve", "reject") or not payload.get("exp"):
        return False, None, "Missing required token claims"

    current_ms = now_ms if now_ms is not None else int(time.time() * 1000)
    if current_ms > int(payload["exp"]):
        return False, None, "Decision token expired"

    return True, payload, None


def compute_audit_hash(entry_without_hash: Dict[str, Any]) -> str:
    return hashlib.sha256(canonical_json(entry_without_hash).encode("utf-8")).hexdigest()


def verify_audit_chain(entries: List[Dict[str, Any]]) -> Dict[str, Any]:
    ordered = sorted(entries, key=lambda x: int(x["seq"]))
    expected_prev = "0" * 64
    for item in ordered:
        if item.get("prev_hash") != expected_prev:
            return {
                "valid": False,
                "checked_count": len(ordered),
                "broken_at_seq": item.get("seq"),
                "latest_hash": expected_prev,
            }
        base = {k: v for k, v in item.items() if k != "entry_hash"}
        computed = compute_audit_hash(base)
        if computed != item.get("entry_hash"):
            return {
                "valid": False,
                "checked_count": len(ordered),
                "broken_at_seq": item.get("seq"),
                "latest_hash": expected_prev,
            }
        expected_prev = item["entry_hash"]
    return {
        "valid": True,
        "checked_count": len(ordered),
        "broken_at_seq": None,
        "latest_hash": expected_prev,
    }
