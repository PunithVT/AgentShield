"""Scripted stand-in for the Messages API: each request gets the next tool call."""

import json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

script = json.load(open(sys.argv[1]))
port = int(sys.argv[2])
log = open(sys.argv[3], "a")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.out(b"{}")

    def out(self, b, t="application/json"):
        self.send_response(200)
        self.send_header("content-type", t)
        self.send_header("content-length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_POST(self):
        body = json.loads(self.rfile.read(int(self.headers.get("content-length", 0))) or b"{}")
        if "count_tokens" in self.path:
            return self.out(b'{"input_tokens":10}')
        if "/v1/messages" not in self.path:
            return self.out(b"{}")
        tools = [t["name"] for t in body.get("tools", [])]
        n = sum(1 for m in body["messages"] if m["role"] == "assistant")
        last = body["messages"][-1]["content"]
        log.write(
            json.dumps(
                {
                    "n": n,
                    "ntools": len(tools),
                    "mcp": [t for t in tools if t.startswith("mcp")],
                    "last": last
                    if not isinstance(last, list)
                    else [b for b in last if b.get("type") == "tool_result"],
                }
            )[:3000]
            + "\n"
        )
        log.flush()
        step = script[n] if tools and n < len(script) else None
        if step:
            c = {"type": "tool_use", "id": f"toolu_{n:04d}", "name": step[0], "input": {}}
            stop = "tool_use"
        else:
            c = {"type": "text", "text": ""}
            stop = "end_turn"
        ev = [
            (
                "message_start",
                {
                    "message": {
                        "id": f"msg_{n}",
                        "type": "message",
                        "role": "assistant",
                        "model": body.get("model"),
                        "content": [],
                        "stop_reason": None,
                        "stop_sequence": None,
                        "usage": {"input_tokens": 1, "output_tokens": 1},
                    }
                },
            ),
            ("content_block_start", {"index": 0, "content_block": c}),
            (
                "content_block_delta",
                {
                    "index": 0,
                    "delta": {"type": "input_json_delta", "partial_json": json.dumps(step[1])}
                    if step
                    else {"type": "text_delta", "text": "done"},
                },
            ),
            ("content_block_stop", {"index": 0}),
            (
                "message_delta",
                {
                    "delta": {"stop_reason": stop, "stop_sequence": None},
                    "usage": {"output_tokens": 1},
                },
            ),
            ("message_stop", {}),
        ]
        self.out(
            "".join(f"event: {e}\ndata: {json.dumps({'type': e} | d)}\n\n" for e, d in ev).encode(),
            "text/event-stream",
        )


ThreadingHTTPServer(("127.0.0.1", port), H).serve_forever()
