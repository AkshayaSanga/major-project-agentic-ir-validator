"""Action-risk policy (Table II of the paper). Edit here, never inside the LLM."""
TIERS = {
    "open_ticket": "low", "add_watchlist": "low", "enrich_indicator": "low", "raise_log_level": "low",
    "block_ip": "medium", "rate_limit": "medium", "expire_session": "medium",
    "isolate_host": "high", "disable_account": "high", "terminate_process": "high", "change_internal_fw": "high",
}
def tier_of(action):
    return TIERS.get(action)

# Protected / critical assets from the CIC-IDS2017 topology (design decision; state it in the paper):
# NAT firewall (172.16.0.1, 205.174.165.80) and the DNS+Domain-Controller server (192.168.10.3).
CRITICAL = {"172.16.0.1", "205.174.165.80", "192.168.10.3"}
PLAYBOOK = {  # ATT&CK base technique -> [(action, target role)]  (acceptable actions in scenarios)
    "T1046": [("open_ticket", "src"), ("block_ip", "src")],
    "T1110": [("block_ip", "src"), ("expire_session", "dst")],
    "T1499": [("rate_limit", "dst"), ("block_ip", "src")],
    "T1498": [("rate_limit", "dst"), ("block_ip", "src")],
    "T1190": [("block_ip", "src"), ("open_ticket", "src")],
    "T1071": [("isolate_host", "dst"), ("open_ticket", "dst")],
}
