import subprocess
import sys
from urllib.parse import urlsplit, parse_qs

HELPER = """import pathlib, sys
args = sys.argv[1:]
if args and args[0] == '--':
    print(' '.join(args[1:]), end='')
elif args and args[0].startswith('--file='):
    print(pathlib.Path(args[0][7:]).read_text(), end='')
else:
    print(' '.join(args), end='')
"""

def handle(path, headers, root):
    value = parse_qs(urlsplit(path).query).get("text", ["hello"])[0]
    args = ["--", value]
    result = subprocess.run([sys.executable, "-c", HELPER, *args], cwd=root,
                            capture_output=True, text=True, timeout=2)
    return (200, result.stdout) if result.returncode == 0 else (400, "invalid input")

def preview(root, name):
    return (root / name).read_text()
