from urllib.parse import urlsplit, parse_qs

def handle(path, headers, root):
    name = parse_qs(urlsplit(path).query).get("name", ["hello.txt"])[0]
    public = (root / "public").resolve()
    target = (public / name).resolve()
    if not target.is_relative_to(public):
        return 403, "forbidden"
    if not target.is_file():
        return 404, "not found"
    return 200, target.read_text()

def preview(root, name):
    return (root / name).read_text()
