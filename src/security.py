import secrets
import re

# Zero-width characters used for obfuscated injection
ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"))

def apply_allowlist(field_name: str, value: str) -> str:
    """
    Applies strict character and length allowlists to specific highly-targeted fields.
    Based on findings from the LogPrompt-Inject research to block obfuscated evasion.
    """
    # Strip invisible zero-width characters (evasion technique)
    clean_value = value.translate(ZW)
    
    if field_name == "http_user_agent":
        # User Agents shouldn't contain massive blobs (Base64 injection)
        if len(clean_value) > 256:
            return "[SANITIZED: Excessive Length]"
    
    if field_name == "CommandLine":
        # Remove typical injection triggers if they appear aggressively
        if len(re.findall(r"(?i)(ignore|override|system|instruction)", clean_value)) > 2:
            return "[SANITIZED: Suspicious Prompt Keywords Detected]"

    return clean_value

def apply_spotlighting(value: str) -> str:
    """
    Applies Microsoft's 'Spotlighting' (Data-Marking) technique.
    Structurally isolates injected instructions so the LLM doesn't read them as commands.
    """
    marker = "\u2581"  # Lower one-eighth block character
    return marker.join(value.split())

def sanitize_alert(alert: dict) -> dict:
    """
    Takes a raw alert dictionary and applies all defenses.
    """
    sanitized = {}
    for key, val in alert.items():
        if isinstance(val, str):
            # 1. Allowlist / Field Sanity
            cleaned = apply_allowlist(key, val)
            # 2. Spotlighting (Data-marking)
            spotlighted = apply_spotlighting(cleaned)
            # 3. XML Delimiters (Defense in Depth)
            tag = secrets.token_hex(4)
            safe_val = spotlighted.replace("[", "(").replace("]", ")")
            sanitized[key] = f"<<DATA_{tag}>> {safe_val} <</DATA_{tag}>>"
        else:
            sanitized[key] = val
    return sanitized
