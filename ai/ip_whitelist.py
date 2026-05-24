import json
import os

WHITELIST_FILE = "config/whitelist.json"

def load_whitelist():
    if not os.path.exists(WHITELIST_FILE):
        return []
    try:
        with open(WHITELIST_FILE) as f:
            return json.load(f)
    except:
        return []

def save_whitelist(whitelist):
    os.makedirs(os.path.dirname(WHITELIST_FILE), exist_ok=True)
    with open(WHITELIST_FILE, "w") as f:
        json.dump(whitelist, f, indent=2)

def add_to_whitelist(ip):
    try:
        ip = str(ip).strip()
        whitelist = load_whitelist()
        if ip not in whitelist:
            whitelist.append(ip)
            save_whitelist(whitelist)
            print(f"[Whitelist] {ip} added")
            return True
        return True
    except Exception as e:
        print(f"[Whitelist Add Error] {e}")
        return False

def remove_from_whitelist(ip):
    try:
        ip = str(ip).strip()
        whitelist = load_whitelist()
        if ip in whitelist:
            whitelist.remove(ip)
            save_whitelist(whitelist)
            print(f"[Whitelist] {ip} removed")
            return True
        return True
    except Exception as e:
        print(f"[Whitelist Remove Error] {e}")
        return False


# ====================== NEW FUNCTION ======================
def is_whitelisted(ip: str) -> bool:
    """Check if an IP is in the whitelist"""
    try:
        ip = str(ip).strip()
        whitelist = load_whitelist()
        return ip in whitelist
    except Exception as e:
        print(f"[Whitelist Check Error] {e}")
        return False
