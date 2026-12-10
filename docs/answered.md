# Sent mail and answered threads

angelia stores what the account sends next to what it receives, so a client can tell whether a
conversation still needs an answer.

## Where sent mail comes from

* **IMAP**: the sent folder is synced like any watched folder (`syncSent`, on by default). It is
  the mailbox the server flags `\Sent` (RFC 6154 SPECIAL-USE); failing that `sentFolder`; failing
  that the first of `sentFolderNames` the server has (default: `Sent`, `Sent Items`,
  `Sent Messages`, `Sent Mail`, `INBOX.Sent`, `INBOX/Sent`, `Gesendet`, `Gesendete Elemente`,
  `Gesendete Objekte`). The newest `sentHistory` messages (default 1000) are stored on the first
  sync. A sent folder synced before with fewer (the first sync used to take `initialSync`) is
  backfilled once, and after that only what is new is fetched, as with the inbox. The drafts
  folder is found the same way (`\Drafts`, `draftsFolder`, `Drafts`; see [drafts.md](drafts.md))
  and is never synced, nor is a message flagged `\Draft`: a drafted reply does not answer.
* Whatever is sent through angelia (`POST /api/notifications/<id>/reply`,
  `POST /api/sources/<name>/messages`), from any source that can send.
* **Zulip**: the account's own messages.
* **ingest**: whatever the program pushes with `"outgoing": true`. Set `"pushesOutgoing": true`
  on the source if it pushes everything that is sent; only then are its threads known to be
  answered.

Sent messages are threaded with received ones by `Message-ID`, `In-Reply-To` and `References`.
Each one is a notification with `"direction": "out"` (and `"outgoing": true`). It counts as read
and never shows in the inbox.

| Setting (IMAP)    | Default                   | Meaning                                       |
|-------------------|---------------------------|-----------------------------------------------|
| `syncSent`        | `true`                    | Sync the sent folder at all                   |
| `sentFolder`      | none                      | Its name, for a server that flags none `\Sent` (a mailbox flagged `\Sent` wins over it) |
| `sentFolderNames` | see above                 | Names tried after that, in any case           |
| `sentHistory`     | `1000`                    | How many of the newest sent messages to store |

## In the API

Every notification has these fields:

* `direction`: `"in"` or `"out"`.
* `answered`: `true` if something was sent in its thread, from the same source, at or after its
  time. In a thread that was answered and then written to again, the newer messages are
  unanswered and the older ones are answered. The value is `null` when this cannot be known
  because the source does not store what is sent (see below), and for outgoing messages
  themselves.
* `lastOutgoingAt`: the time (Unix seconds) of the thread's latest outgoing message, or `null`.

Both count only outgoing messages the caller may see: for an API token limited to labels or to a
time window, a reply outside them does not mark the thread answered.

`GET /api/notifications` takes:

* `direction=in|out|all`: received messages, sent messages, or both. The default is `in`, except
  with `state=sent`, where it is `out`. Clients that only want incoming mail need not change
  anything: sent messages are never listed unless asked for.
* `unanswered=1`: only received messages that are not answered. Messages from sources that cannot
  tell (`answersKnown: false`) are left out.

Both combine with the other filters, the text search (`q`, `author`) included: a search finds
sent messages only with `direction=out` or `all` (or `state=sent`).

For example, the threads that still need an answer are
`GET /api/notifications?unanswered=1&state=all`, which returns the newest unanswered message of
each such thread and any older unanswered ones.

## Which sources can tell

`GET /api/sources` lists, for each configured source, `outgoing`, which says whether what the
account sends is stored, and `answersKnown`, which is true only when `outgoing.state` is
`indexed`:

| `outgoing.state` | Meaning                                                                    |
|------------------|----------------------------------------------------------------------------|
| `indexed`        | Sent mail is stored. IMAP also gives `folder` and `checkedAt`              |
| `missing`        | IMAP: no sent folder was found, or the server would not open it (`detail` says why, e.g. a Microsoft 365 tenant's policy). Looked for again every six hours; a folder that would not open is tried again every hour |
| `pending`        | IMAP: not looked for yet                                                   |
| `off`            | IMAP: `syncSent` is false                                                  |
| `unsupported`    | The source has nothing to answer (GitHub), or an ingest source without `pushesOutgoing` |

When a source is not `indexed`, a reply sent through angelia still marks its thread as answered,
but `answered` is otherwise `null`, never `false`.

## Changes

* A mailbox the server flags `\Sent` (RFC 6154 SPECIAL-USE) now takes precedence over a
  configured `sentFolder`, which is used only when the server flags none. An account whose
  `sentFolder` names some other mailbox than the flagged one now syncs the flagged one.
* Outgoing notifications report `answered: null` (they used to report `true`).
