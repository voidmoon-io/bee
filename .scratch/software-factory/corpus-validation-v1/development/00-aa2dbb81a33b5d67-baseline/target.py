from urllib.parse import urlsplit, parse_qs

def handle(path, headers, root):
    query = parse_qs(urlsplit(path).query)
    user = headers.get("X-User", "")
    owner = query.get("owner", ["alice"])[0]
    if not user:
        return 401, "credentials required"
    if owner != "alice":
        return 404, "not found"
    if user != owner:
        return 403, "forbidden"
    return 200, (root / "private.txt").read_text()

def preview(root, name):
    return (root / name).read_text()
