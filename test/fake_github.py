#!/usr/bin/env python3
"""A minimal GitHub notifications API for exercising angelia's GitHub connector end to end.

GET /notifications lists the unread threads (no pagination, no Last-Modified), PATCH
/notifications/threads/<id> marks one read, and POST /test/read/<id> stands for reading it on
github.com. Point a source at it with "apiUrl": "http://127.0.0.1:<port>".

    fake_github.py [PORT]
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 19992
threads = {
    tid: {"id": tid, "unread": True, "reason": "review_requested", "updated_at": "2026-12-01T10:00:00Z",
          "subject": {"title": title, "type": "PullRequest", "url": f"https://api.github.com/repos/o/r/pulls/{n}",
                      "latest_comment_url": None},
          "repository": {"full_name": "o/r", "html_url": "https://github.com/o/r"}}
    for tid, title, n in [("1001", "Fix the parser", 1), ("1002", "Add a test", 2)]}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, status, obj=None):
        body = json.dumps(obj).encode() if obj is not None else b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        # Poll again soon: the real API asks for 60 s.
        self.send_header("X-Poll-Interval", "2")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/notifications"):
            return self.answer(200, [t for t in threads.values() if t["unread"]])
        self.answer(404, {})

    def do_PATCH(self):
        tid = self.path.rsplit("/", 1)[1]
        print("PATCH", tid, file=sys.stderr, flush=True)
        threads[tid]["unread"] = False
        self.answer(205)

    def do_POST(self):
        tid = self.path.rsplit("/", 1)[1]
        threads[tid]["unread"] = False
        self.answer(200, {"ok": True})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
