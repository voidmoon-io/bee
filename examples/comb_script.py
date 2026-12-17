"""Record, inspect and replay one local exchange with a freshly built comb binary."""

import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread


class Echo(BaseHTTPRequestHandler):
    def do_GET(self):
        body = self.path.encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def demo(binary, project, port):
    policy = project / "policy.toml"
    policy.write_text(
        f'[policy]\nname = "local-demo"\n[policy.http]\ntargets = ["127.0.0.1:{port}"]\n'
    )

    def script(source, *, live=False):
        cmd = [binary, "script", "--project", project]
        if live:
            cmd.extend(["--policy", policy])
        output = subprocess.check_output(cmd, input=source, text=True, timeout=15)
        return json.loads(output)

    sent = script(
        f'const url = "http://127.0.0.1:{port}/before";\n'
        'const r = await tools.http_send({request: {url}});\n'
        'return r.ok ? r.data.status : r.failure;',
        live=True,
    )
    if sent != 200:
        raise RuntimeError(sent)

    exchange = script(
        'const h = await tools.http_history({status: 200, limit: 1});\n'
        'return h.data.rows[0].id;'
    )
    print("Recorded exchange found offline", exchange, flush=True)

    replay = script(
        f'const id = {json.dumps(exchange)};\n'
        """
        const r = await tools.http_replay({
            id, noise_probe: false, edits: [{set_path: {value: "/after"}}]
        });
        return r.ok ? {parent: r.data.parent, diff: r.data.diff} : r.failure;
        """,
        live=True,
    )
    if replay.get("parent") != exchange or "/after" not in json.dumps(replay["diff"]):
        raise RuntimeError(replay)
    print(json.dumps(replay, indent=2))


if __name__ == "__main__":
    binary = sys.argv[1] if len(sys.argv) > 1 else "target/debug/comb"
    with TemporaryDirectory() as directory, HTTPServer(("127.0.0.1", 0), Echo) as server:
        thread = Thread(target=server.serve_forever)
        thread.start()
        try:
            demo(binary, Path(directory), server.server_port)
        finally:
            server.shutdown()
            thread.join()
