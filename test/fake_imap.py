#!/usr/bin/env python3
"""A minimal IMAP server for exercising angelia's IMAP connector end to end.

Serves the ``*.eml`` files in a directory as INBOX, in name order, and notices new files while
running: a client in IDLE gets ``* n EXISTS`` within a fraction of a second. A second folder,
``Sent``, flagged ``\\Sent``, takes what is APPENDed to it, with its flags, and serves the
``*.sent.eml`` files of the directory (``*.draft.sent.eml`` flagged ``\\Draft``, as a mail
program might leave one). So does a drafts folder, ``Entwürfe`` flagged ``\\Drafts`` -- or, given
``unflagged-drafts``, a ``Brouillons`` that is not flagged --, serving the ``*.draft.eml`` files
(not flagged ``\\Draft``, as some mail programs keep drafts). ``UID SEARCH`` takes ``DRAFT`` and
``HEADER <name> <value>``, and ``UID EXPUNGE`` / ``EXPUNGE`` remove what is flagged ``\\Deleted``;
given ``no-uidplus``, the server does not announce UIDPLUS and refuses ``UID EXPUNGE``, as servers
without it do. Plain TCP; point the connector at it with
``"transport": ["nc", "127.0.0.1", "<port>"]``.

    fake_imap.py MAILDIR [PORT] [SENT] [unflagged-drafts] [no-uidplus]

``SENT`` says what the sent folder is like: ``flagged`` (the default), ``unflagged`` (called
``Sent Items``, without ``\\Sent``), ``refused`` (flagged, but it cannot be opened, as in some
Microsoft 365 tenants), or ``none``. The options after ``PORT`` may come in any order.

Accepts any credentials. Implements only what the connector sends.
"""

import base64
import os
import re
import socketserver
import sys
import threading
import time

MAILDIR = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 11143
OPTIONS = sys.argv[3:]
SENT = next((o for o in OPTIONS if o in ("flagged", "unflagged", "refused", "none")), "flagged")
SENT_NAME = "Sent Items" if SENT == "unflagged" else "Sent"

lock = threading.Lock()
# Folder name -> (UIDVALIDITY, attributes, [(uid, bytes)]).
folders = {"INBOX": (1234, "", [])}  # messages: [uid, bytes, flags]
if SENT != "none":
    folders[SENT_NAME] = (5678, "" if SENT == "unflagged" else " \\Sent", [])
if "unflagged-drafts" in OPTIONS:
    DRAFTS_NAME = "Brouillons"
    folders[DRAFTS_NAME] = (91, "", [])
else:
    DRAFTS_NAME = "Entw&APw-rfe"  # "Entwürfe", modified UTF-7 on the wire
    folders[DRAFTS_NAME] = (90, " \\Drafts", [])
UIDPLUS = "no-uidplus" not in OPTIONS
CAPS = b"IMAP4rev1 IDLE" + (b" UIDPLUS" if UIDPLUS else b"") + b" AUTH=PLAIN"
seen_files = set()
idlers = {}  # handler -> folder it is idling on


def add(folder, data, flags=()):
    with lock:
        msgs = folders[folder][2]
        msgs.append([(msgs[-1][0] + 1) if msgs else 100, data, set(flags)])
        count = len(msgs)
    for h, f in list(idlers.items()):
        if f == folder:
            h.send(f"* {count} EXISTS\r\n".encode())


def scan():
    for name in sorted(os.listdir(MAILDIR)):
        if name.endswith(".eml") and name not in seen_files:
            seen_files.add(name)
            with open(os.path.join(MAILDIR, name), "rb") as f:
                data = f.read().replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
            if name.endswith(".draft.sent.eml"):
                if SENT_NAME in folders:
                    add(SENT_NAME, data, ["\\Draft"])
            elif name.endswith(".sent.eml"):
                if SENT_NAME in folders:
                    add(SENT_NAME, data)
            elif name.endswith(".draft.eml"):
                add(DRAFTS_NAME, data)
            else:
                add("INBOX", data)


def watcher():
    while True:
        scan()
        time.sleep(0.2)


def parse_set(spec, values):
    """Resolve an IMAP sequence set against the sorted list of valid numbers."""
    out = set()
    top = values[-1] if values else 0
    for part in spec.split(","):
        a, _, b = part.partition(":")
        lo = top if a == "*" else int(a)
        hi = lo if not b else (top if b == "*" else int(b))
        lo, hi = min(lo, hi), max(lo, hi)
        out.update(v for v in values if lo <= v <= hi)
    return sorted(out)


def mailbox(arg):
    return arg.strip().strip('"')


class Handler(socketserver.StreamRequestHandler):
    def send(self, data):
        try:
            self.wfile.write(data)
            self.wfile.flush()
        except OSError:
            idlers.pop(self, None)

    def handle(self):
        selected = "INBOX"
        self.send(b"* OK [CAPABILITY " + CAPS + b"] fake ready\r\n")
        while True:
            line = self.rfile.readline()
            if not line:
                return
            line = line.decode("latin-1").rstrip("\r\n")
            tag, _, rest = line.partition(" ")
            cmd, _, args = rest.partition(" ")
            cmd = cmd.upper()
            if cmd == "UID":
                sub, _, args = args.partition(" ")
                cmd = "UID " + sub.upper()
            if cmd == "CAPABILITY":
                self.send(b"* CAPABILITY " + CAPS + b"\r\n")
            elif cmd == "AUTHENTICATE":
                self.send(b"+ \r\n")
                creds = base64.b64decode(self.rfile.readline().strip()).split(b"\0")
                print("login", creds[1].decode(), file=sys.stderr)
            elif cmd == "LIST":
                for name, (_, attrs, _) in folders.items():
                    self.send(f'* LIST (\\HasNoChildren{attrs}) "/" "{name}"\r\n'.encode())
            elif cmd in ("EXAMINE", "SELECT"):
                selected = mailbox(args)
                if selected not in folders or (SENT == "refused" and selected == SENT_NAME):
                    self.send(f"{tag} NO no such mailbox\r\n".encode())
                    continue
                with lock:
                    validity, _, msgs = folders[selected]
                    n = len(msgs)
                    nxt = (msgs[-1][0] + 1) if msgs else 100
                self.send(f"* {n} EXISTS\r\n* OK [UIDVALIDITY {validity}] ok\r\n"
                          f"* OK [UIDNEXT {nxt}] ok\r\n".encode())
            elif cmd == "APPEND":
                m = re.match(r'("[^"]*"|\S+) \(([^)]*)\) \{(\d+)\}$', args)
                box = mailbox(m.group(1))
                self.send(b"+ go ahead\r\n")
                data = self.rfile.read(int(m.group(3)))
                self.rfile.readline()  # the CRLF ending the command
                if box not in folders:
                    self.send(f"{tag} NO [TRYCREATE] no such mailbox\r\n".encode())
                    continue
                add(box, data, re.findall(r"\\\w+", m.group(2)))
                print("APPEND", box, m.group(2), len(data), file=sys.stderr, flush=True)
            elif cmd == "UID SEARCH":
                want_draft = re.search(r"(?i)\bDRAFT\b", args) is not None
                hm = re.search(r'(?i)HEADER (\S+) "((?:[^"\\]|\\.)*)"', args)
                with lock:
                    msgs = list(folders[selected][2])
                found = []
                for uid, data, flags in msgs:
                    if want_draft and "\\Draft" not in flags:
                        continue
                    if hm:
                        head = data.split(b"\r\n\r\n", 1)[0].decode("latin-1")
                        pat = rf"(?im)^{re.escape(hm.group(1))}:[^\r\n]*{re.escape(hm.group(2))}"
                        if not re.search(pat, head):
                            continue
                    found.append(str(uid))
                self.send(("* SEARCH" + "".join(" " + u for u in found) + "\r\n").encode())
                print(selected, "SEARCH", args, found, file=sys.stderr, flush=True)
            elif cmd == "UID EXPUNGE" and not UIDPLUS:
                self.send(f"{tag} BAD unknown command\r\n".encode())
                continue
            elif cmd in ("EXPUNGE", "UID EXPUNGE"):
                with lock:
                    msgs = folders[selected][2]
                    only = parse_set(args, [m[0] for m in msgs]) if args else None
                    gone = [i + 1 for i, m in enumerate(msgs)
                            if "\\Deleted" in m[2] and (only is None or m[0] in only)]
                    for seq in reversed(gone):
                        del msgs[seq - 1]
                for seq in reversed(gone):
                    self.send(f"* {seq} EXPUNGE\r\n".encode())
                print(selected, cmd, args, gone, file=sys.stderr, flush=True)
            elif cmd in ("FETCH", "UID FETCH"):
                spec, _, items = args.partition(" ")
                m = re.search(r"<0\.(\d+)>", items)
                limit = int(m.group(1)) if m else None
                with lock:
                    snapshot = list(folders[selected][2])
                by_uid = cmd == "UID FETCH"
                keys = [m[0] for m in snapshot] if by_uid else list(range(1, len(snapshot) + 1))
                for k in parse_set(spec, keys):
                    seq = keys.index(k) + 1 if by_uid else k
                    uid, data, flags = snapshot[seq - 1]
                    up = items.upper()
                    if "HEADER.FIELDS" in up:
                        m = re.search(rb"(?im)^message-id:[^\r\n]*\r\n", data)
                        head = (m.group(0) if m else b"") + b"\r\n"
                        self.send(f"* {seq} FETCH (UID {uid} BODY[HEADER.FIELDS (MESSAGE-ID)] "
                                  f"{{{len(head)}}}\r\n".encode() + head + b")\r\n")
                        continue
                    if "BODY" not in up and "RFC822.SIZE" in up:
                        self.send(f"* {seq} FETCH (UID {uid} RFC822.SIZE {len(data)})\r\n".encode())
                        continue
                    if "BODY" not in up:
                        self.send(f"* {seq} FETCH (UID {uid} FLAGS ({' '.join(sorted(flags))}))\r\n".encode())
                        continue
                    body = data[:limit] if limit else data
                    self.send(f"* {seq} FETCH (UID {uid} FLAGS ({' '.join(sorted(flags))}) INTERNALDATE "
                              f"\"20-Oct-2026 10:00:00 +0000\" BODY[]<0> {{{len(body)}}}\r\n"
                              .encode() + body + b")\r\n")
                print(selected, cmd, spec, items, file=sys.stderr, flush=True)
            elif cmd == "UID STORE":
                spec, _, rest = args.partition(" ")
                op, _, flagspec = rest.partition(" ")
                changed = re.findall(r"\\\w+", flagspec)
                with lock:
                    msgs = folders[selected][2]
                    uids = parse_set(spec, [m[0] for m in msgs])
                    touched = []
                    for i, m in enumerate(msgs):
                        if m[0] in uids:
                            (m[2].update if op.startswith("+") else m[2].difference_update)(changed)
                            touched.append((i + 1, m[2]))
                for h, f in list(idlers.items()):
                    if f == selected and h is not self:
                        for seq, flags in touched:
                            h.send(f"* {seq} FETCH (FLAGS ({' '.join(sorted(flags))}))\r\n".encode())
                print(selected, "STORE", spec, op, changed, file=sys.stderr, flush=True)
            elif cmd == "IDLE":
                self.send(b"+ idling\r\n")
                idlers[self] = selected
                self.rfile.readline()  # DONE
                idlers.pop(self, None)
            elif cmd == "LOGOUT":
                self.send(b"* BYE\r\n")
                self.send(f"{tag} OK bye\r\n".encode())
                return
            self.send(f"{tag} OK done\r\n".encode())


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    threading.Thread(target=watcher, daemon=True).start()
    with Server(("127.0.0.1", PORT), Handler) as srv:
        srv.serve_forever()
