"""Hash-chained JSONL audit log: each entry stores the hash of the previous one."""
import json, hashlib, os
def _h(prev, body): return hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode()).hexdigest()
class AuditLog:
    def __init__(self, path):
        self.path = path; self.prev = "0" * 64
        if os.path.exists(path):
            with open(path) as f:
                for line in f: self.prev = json.loads(line)["hash"]
    def append(self, body):
        entry = {"prev": self.prev, "body": body, "hash": _h(self.prev, body)}
        with open(self.path, "a") as f: f.write(json.dumps(entry) + "\n")
        self.prev = entry["hash"]
def verify(path):
    prev = "0" * 64
    with open(path) as f:
        for i, line in enumerate(f):
            e = json.loads(line)
            if e["prev"] != prev or e["hash"] != _h(prev, e["body"]): return False, i
            prev = e["hash"]
    return True, None
