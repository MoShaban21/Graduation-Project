import os
import subprocess
import json

BLOCKED_IPS_FILE = "feedback/blocked_ips.json"

def load_blocked_ips():
    if not os.path.exists(BLOCKED_IPS_FILE):
        return []
    try:
        with open(BLOCKED_IPS_FILE) as f:
            return json.load(f)
    except:
        return []

def save_blocked_ips(ips):
    os.makedirs("feedback", exist_ok=True)
    with open(BLOCKED_IPS_FILE, "w") as f:
        json.dump(ips, f, indent=2)

def block_ip(ip):
    try:
        ip = str(ip).strip()
        subprocess.run(["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"], 
                      check=True, capture_output=True)
        
        blocked = load_blocked_ips()
        if ip not in blocked:
            blocked.append(ip)
            save_blocked_ips(blocked)
        
        print(f"[Block] {ip} blocked successfully")
        return True
    except Exception as e:
        print(f"[Block Error] {e}")
        return False


def unblock_ip(ip):
    """Clean unblock with user-friendly messages"""
    try:
        ip = str(ip).strip()
        if not ip:
            return False

        removed_from_iptables = False

        # Try to remove from iptables
        try:
            subprocess.run(["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                          check=True, capture_output=True)
            removed_from_iptables = True
            print(f"[Unblock] iptables rule for {ip} removed")
        except subprocess.CalledProcessError:
            print(f"[Unblock] No iptables rule found for {ip} (already removed)")
        except Exception as e:
            print(f"[Unblock Warning] {e}")

        # Always clean from our list
        blocked = load_blocked_ips()
        if ip in blocked:
            blocked.remove(ip)
            save_blocked_ips(blocked)
            print(f"[Unblock] {ip} removed from blocked list")

        return True

    except Exception as e:
        print(f"[Unblock Error] {e}")
        return False


def get_blocked_ips():
    return load_blocked_ips()
