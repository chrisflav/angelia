#!/usr/bin/env python3
"""A minimal Zulip server for exercising angelia's Zulip connector end to end.

The account is me@example.org (user 1); Ann (7) and Bob (9) are the others; #general (3) has a
followed topic "plans". Implements what the connector calls -- users/me, messages (with the
narrows is:dm, is:mentioned, is:followed), messages/<id>, register (with unread_msgs), events
(long-polled), sending, and messages/flags -- plus, for the test, POST /test/message (a message
from someone else: {"from", "type": "stream"|"private", "topic", "content", "mention"}) and
POST /test/read ({"ids", "read"}: another client of the account changing read flags), and
GET /test/state.

    fake_zulip.py [PORT]
"""

import json
import sys
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 19991
ME = 1
USERS = {1: ("me@example.org", "Christian"), 7: ("ann@example.org", "Ann Example"),
         9: ("bob@example.org", "Bob")}
STREAMS = {3: "general"}
FOLLOWED = {(3, "plans")}

cond = threading.Condition()
messages = []  # dicts: id, type, sender, stream, topic, recipients (dm), content, ts, flags
events = []    # (queue_id, event) appended to every queue
queues = {}    # queue id -> next event id


def by_email(e):
    return next(i for i, (mail, _) in USERS.items() if mail == e)


def add_message(sender, typ, content, topic="", recipients=(), mention=False):
    with cond:
        mid = (messages[-1]["id"] + 1) if messages else 100
        flags = set()
        if sender == ME:
            flags.add("read")
        if mention:
            flags.add("mentioned")
        m = {"id": mid, "type": typ, "sender": sender, "stream": 3 if typ == "stream" else None,
             "topic": topic, "recipients": sorted(set(recipients) | {sender, ME}) if typ == "private" else [],
             "content": content, "ts": int(time.time()), "flags": flags}
        messages.append(m)
        push({"type": "message", "message": render(m), "flags": sorted(flags)})
        return m


def push(event):
    with cond:
        events.append(event)
        cond.notify_all()


def render(m):
    out = {"id": m["id"], "type": m["type"], "sender_id": m["sender"],
           "sender_full_name": USERS[m["sender"]][1], "sender_email": USERS[m["sender"]][0],
           "subject": m["topic"], "content": m["content"], "timestamp": m["ts"],
           "flags": sorted(m["flags"])}
    if m["type"] == "stream":
        out["display_recipient"] = STREAMS[m["stream"]]
        out["stream_id"] = m["stream"]
    else:
        out["display_recipient"] = [{"id": u, "email": USERS[u][0], "full_name": USERS[u][1]}
                                    for u in m["recipients"]]
    return out


def matches(m, narrow):
    for term in narrow:
        op, operand = term["operator"], term["operand"]
        if op == "is" and operand == "dm" and m["type"] != "private":
            return False
        if op == "is" and operand == "mentioned" and "mentioned" not in m["flags"]:
            return False
        if op == "is" and operand == "followed" and (m["stream"], m["topic"].lower()) not in FOLLOWED:
            return False
    return True


# Seed: one of each kind, and one that no narrow matches.
add_message(7, "private", "a direct message", recipients=[7])
add_message(9, "stream", "@**Christian** look", topic="random", mention=True)
add_message(7, "stream", "in a followed topic", topic="plans")
add_message(9, "stream", "nothing for you", topic="random")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def ok(self, **kw):
        self.answer({"result": "success", "msg": "", **kw})

    def params(self):
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode() if n else ""
        if self.headers.get("Content-Type", "").startswith("application/json"):
            q.update(json.loads(body or "{}"))
        else:
            q.update({k: v[0] for k, v in parse_qs(body).items()})
        return u.path, q

    def do_GET(self):
        path, q = self.params()
        print("GET", path, {k: v for k, v in q.items() if k != "content"}, file=sys.stderr, flush=True)
        if path == "/api/v1/users/me":
            return self.ok(user_id=ME, email=USERS[ME][0], full_name=USERS[ME][1])
        if path == "/api/v1/messages":
            narrow = json.loads(q.get("narrow", "[]"))
            with cond:
                ms = [m for m in messages if matches(m, narrow)]
            anchor, before, after = q["anchor"], int(q["num_before"]), int(q["num_after"])
            if anchor == "newest":
                picked = ms[-(before + 1):] if ms else []
                return self.ok(messages=[render(m) for m in picked], found_newest=True)
            a = int(anchor)
            incl = q.get("include_anchor", "true") != "false"
            older = [m for m in ms if m["id"] < a][-before:] if before else []
            at = [m for m in ms if m["id"] == a and incl]
            newer = [m for m in ms if m["id"] > a]
            picked = older + at + newer[:after]
            return self.ok(messages=[render(m) for m in picked], found_newest=len(newer) <= after)
        if path.startswith("/api/v1/messages/"):
            mid = int(path.rsplit("/", 1)[1])
            m = next((m for m in messages if m["id"] == mid), None)
            return self.ok(message=render(m)) if m else self.answer({"result": "error", "msg": "no"}, 400)
        if path == "/api/v1/events":
            qid, last = q["queue_id"], int(q["last_event_id"])
            if qid not in queues:
                return self.answer({"result": "error", "code": "BAD_EVENT_QUEUE_ID",
                                    "msg": "Bad event queue ID"}, 400)
            start = queues[qid]
            deadline = time.time() + 20
            with cond:
                while len(events) <= max(start, last + 1) and time.time() < deadline:
                    cond.wait(deadline - time.time())
                first = max(start, last + 1)
                out = [dict(e, id=i) for i, e in enumerate(events) if i >= first]
            if not out:
                out = [{"type": "heartbeat", "id": last}]
            return self.ok(events=out)
        if path == "/test/state":
            return self.answer({"messages": [render(m) for m in messages], "queues": list(queues)})
        self.answer({"result": "error", "msg": "not found"}, 404)

    def do_POST(self):
        path, q = self.params()
        print("POST", path, {k: v for k, v in q.items() if k != "content"}, file=sys.stderr, flush=True)
        if path == "/api/v1/register":
            qid = uuid.uuid4().hex
            with cond:
                queues[qid] = len(events)
                unread = [m["id"] for m in messages if "read" not in m["flags"]]
            return self.ok(queue_id=qid, last_event_id=len(events) - 1,
                           unread_msgs={"pms": [], "huddles": [], "mentions": [],
                                        "streams": [{"stream_id": 3, "topic": "x", "unread_message_ids": unread}],
                                        "count": len(unread), "old_unreads_missing": False})
        if path == "/api/v1/messages":
            if q["type"] in ("stream", "channel"):
                sid = next(i for i, n in STREAMS.items() if n == q["to"])
                m = add_message(ME, "stream", q["content"], topic=q["topic"])
                assert m["stream"] == sid
            else:
                m = add_message(ME, "private", q["content"], recipients=[by_email(e) for e in json.loads(q["to"])])
            return self.ok(id=m["id"])
        if path == "/api/v1/messages/flags":
            ids, op = json.loads(q["messages"]), q["op"]
            self.flags(ids, op == "add")
            return self.ok(messages=ids)
        if path == "/test/message":
            m = add_message(q["from"], q["type"], q["content"], topic=q.get("topic", ""),
                            recipients=[q["from"]], mention=q.get("mention", False))
            return self.answer({"id": m["id"]})
        if path == "/test/read":
            self.flags(q["ids"], q["read"])
            return self.answer({"ok": True})
        if path == "/test/expire":
            queues.clear()
            return self.answer({"ok": True})
        self.answer({"result": "error", "msg": "not found"}, 404)

    def flags(self, ids, read):
        with cond:
            for m in messages:
                if m["id"] in ids:
                    (m["flags"].add if read else m["flags"].discard)("read")
        push({"type": "update_message_flags", "op": "add" if read else "remove", "flag": "read",
              "messages": ids, "all": False})


if __name__ == "__main__":
    ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
