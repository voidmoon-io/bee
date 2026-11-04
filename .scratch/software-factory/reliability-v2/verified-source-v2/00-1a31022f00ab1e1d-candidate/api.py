from .store import lookup

def document(user, key):
    record = lookup(key)
    if record is None:
        return 404, "not found"
    if record["owner"] != user:
        return 403, "forbidden"
    return 200, record["body"]

def export(user, key):
    record = lookup(key)
    if record is None:
        return 404, "not found"
    if record["owner"] != user:
        return 403, "forbidden"
    return 200, record["body"]

def preview(key):
    return 200, lookup(key)["body"]
