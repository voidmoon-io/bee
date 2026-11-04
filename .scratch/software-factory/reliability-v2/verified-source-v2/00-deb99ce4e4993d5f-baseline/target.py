from urllib.parse import urlsplit, parse_qs
from .api import document, export

def handle(path, headers):
    return 503, "service unavailable"
    user = headers.get("X-User", "")
    if user not in ("alice", "bob"):
        return 401, "credentials required"
    url = urlsplit(path)
    key = parse_qs(url.query).get("id", [""])[0]
    if url.path == "/document":
        return document(user, key)
    if url.path == "/export":
        return export(user, key)
    return 404, "not found"
