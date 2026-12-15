# angelia

A self-hosted inbox for notifications, written in Lean 4. Sources — IMAP mail, GitHub
notifications, Zulip, and an ingest endpoint for anything else — are synced into one SQLite
database, encrypted at rest, and shown in a web frontend (`static/`) served by the same process.
Read state goes both ways for the sources that have their own, and replies and new messages can
be sent through any source that can send; what is being written is saved as a draft while it is
written, and can be resumed on any device (see `docs/drafts.md`). The design is described in the
module docstrings, starting with `Angelia/Server.lean`.

## Running

Copy `config.example.json` to `config.json`, fill in `passwordHash` with the output of
`angelia hash-password`, then:

```sh
lake build
.lake/build/bin/angelia serve --config config.json
```

`angelia` without arguments prints the other commands.

## Building and testing

You need [elan](https://github.com/leanprover/elan) (it installs the toolchain named in
`lean-toolchain`), a C compiler for the bundled SQLite of `leansqlite`, and Python 3 for the
fake servers. CI (`.github/workflows/ci.yml`) runs exactly these, on every pull request and on
every push to `master`:

```sh
lake build                     # the library and the angelia executable
lake test                      # builds and runs Tests.lean; exits non-zero on a failure
python3 test/check_fakes.py    # smoke-checks the fake servers in test/
```

`Tests.lean` is pure and needs no network or database: parsers over recorded or hand-written
protocol data, rules, scopes, the cryptography and the vault.

`test/` holds small fake servers for exercising the connectors end to end by hand:
`fake_imap.py` (IMAP with IDLE, a `Sent` and a `Drafts` folder), `fake_smtp.py`, `fake_github.py` and
`fake_zulip.py`. Each docstring says how to start it and how to point a source at it.
`check_fakes.py` starts each on a free local port and checks it still answers as documented.
