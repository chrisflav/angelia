# Drafts

There are two kinds: drafts kept in a *source* (below, from "Keeping drafts is a permission"),
and *messages being written*, which angelia keeps itself while you write them in the web
interface (next section).

## Messages being written: `/api/drafts`

The web interface saves what is written in its compose and reply dialog as a draft on the
server: a second after typing stops, when the dialog is closed (Close, Escape) and when the page
is hidden or left. Opening the reply to the same message again, or "New message" again (the last
new message left unsent, remembered by its key in the browser), goes back to it; **Drafts** in the
sidebar lists them all, to resume or discard; a message with a reply being written shows
"Continue draft". **Discard** deletes it, and sending deletes it once the message is sent.

Nothing is saved until something is written: a dialog closed or left as it opened -- empty, or
a reply holding only the quote -- makes no draft.

Saves while the dialog is open are ordinary requests. Leaving the page sends what was not saved
yet with `keepalive`, so that the browser finishes the request after the page is gone -- but
browsers take at most 64 KiB in such requests, so a larger draft is sent without it, and the
browser may cancel that request with the page. What was written since the last save is then lost:
at most the last second of typing, as everything before it was saved a second after typing
stopped. No text of a draft is kept in the browser -- the browser remembers only the key of the
last new message (below), never what it says. Each dialog gives its draft a random `key`, and
counts its saves (`rev`): a draft created as the page is left, whose id the page never learns, is
found by its key -- by "New message", and by the page itself when the browser brings it back from
its cache, which, if it sent something as it was left, saves again under the same key rather than
making a second draft -- and a save that arrives after a later one does not undo it.

| Method   | Path                    | What it does                                         |
|----------|-------------------------|------------------------------------------------------|
| `GET`    | `/api/drafts`           | the messages being written, last changed first       |
| `POST`   | `/api/drafts`           | keep a new one (`201`)                               |
| `GET`    | `/api/drafts/<id>`      | one of them                                          |
| `PUT`    | `/api/drafts/<id>`      | replace what it holds                                |
| `DELETE` | `/api/drafts/<id>`      | discard it (and its copy in the drafts folder)       |
| `POST`   | `/api/drafts/<id>/mail` | store a copy in the source's drafts folder           |

A draft is

```json
{ "source": "mail", "to": ["Ann <ann@"], "cc": [], "bcc": [], "subject": "Re: Plans",
  "body": "Friday works", "inReplyTo": 1234, "all": false, "key": "5f0c…", "rev": 3 }
```

and is answered with its `id`, `createdAt` and `updatedAt` besides, and `mailDraft` and
`staleMailDrafts` (below), which are set by angelia only. Only `source` is required, and it must
be a source that can send (`canSend`); `inReplyTo` (also `in_reply_to`) a notification of that
source (`400` for another source's). Nothing need be finished -- an address half typed is kept as
typed; what is sent is checked when it is sent. All the text of one draft together is at most
1 MiB (`413` above). At most 200 drafts are kept for each token, and for the session: a new one
beyond that is `409`, until some are sent or discarded.

`key` (1 to 100 characters) and `rev` (a number) are optional. A `POST` with the `key` of a draft
the same token (or the session) kept before changes that draft (`200`) instead of making a new one
(`201`). A save -- `POST` or `PUT` -- with the draft's own `key` and a lower `rev` than the last
one kept is older than what is there: it changes nothing, and is answered with what is kept.

To send one, send as always (`POST /api/notifications/<id>/reply` or
`POST /api/sources/<name>/messages`) with `"draft": <id>` added to the body: once the message is
sent, the draft is deleted, with its copy in the drafts folder if it has one. It must be this
message's draft -- through the same source, answering the same notification, or none for a new
message -- or the request is `400` and nothing is sent; one that is not there (any more) is
ignored.

A draft that cannot be read -- its sealed content moved to another row, or sealed with another
key -- is left out of the list and logged by its id (never its content), so that one such row does
not break the others. `GET` of its id is `410`; its id still answers `PUT`, which replaces it, and
`DELETE`.

They are kept in the database (table `compose_draft`), sealed like notifications, bound to their
row and source. The same permission as the drafts below applies: `drafts` in a token's scope,
the source in it; a token sees only the drafts it saved itself, a session all of them; a draft
answering a notification the token cannot see is `404` to it.

### Why not straight into the drafts folder

Every IMAP source has a drafts folder, and angelia can store drafts there (below), so why keep
these apart? Saving as one types would store a new message in the folder every few seconds --
IMAP cannot change a message, only add one and delete the old -- and on a server without UIDPLUS
the old ones would only be flagged `\Deleted`, piling up until a mail program compacts the folder.
So the drafts folder gets a copy when asked for: **Save to mail drafts** in the dialog (for IMAP
sources) calls `POST /api/drafts/<id>/mail`, which stores the text as written there -- with the
reply's `In-Reply-To` and `References`, the quote being part of the text already -- and deletes the
copy it stored before (`previous` in the answer). Only which copy the draft has is changed then:
a save made while the copy was stored is kept, and a draft discarded or moved to another source
meanwhile gets no copy (the one just stored is deleted again, `404`). A copy that cannot be
deleted -- the one before, or the one in the old source's folder when the source of a draft
changes -- is remembered in `staleMailDrafts`, and deleting it is tried again with the next copy;
the dialog says so. A copy is forgotten only once the server said it is deleted or not there (or
it was deleted through `DELETE /api/sources/<name>/drafts/<id>` meanwhile); one the request cannot
reach -- its source no longer in the token's scope, or a copy stored by the session on a token's
draft, which only the session may delete -- stays in `staleMailDrafts`, to be tried again. Sending or discarding the draft deletes its copies too; if that fails (the
server is unreachable), the message is still sent, the answer says why under `mailDraft` (and
`olderMailDrafts`), and the copy stays listed under `GET /api/sources/<name>/drafts`, to delete
there. Drafts written in another mail program are not read from the folder: the drafts
folder is not synced (see "The drafts folder" below). GitHub, Zulip and ingest sources have
no drafts folder, and keep their drafts in angelia only.

## Drafts kept in a source

A client can prepare a message in the account it belongs to without being able to send it:
angelia stores the draft in the source -- for mail, in the account's drafts folder, flagged
`\Draft` -- and a person finishes and sends it from any mail program. Nothing is ever sent from
these endpoints.

Keeping drafts is a permission of its own, apart from sending, on paths of its own:

| Method   | Path                              | What it does                                   |
|----------|-----------------------------------|------------------------------------------------|
| `POST`   | `/api/sources/<name>/drafts`      | store a draft in the source                    |
| `GET`    | `/api/sources/<name>/drafts`      | the drafts stored through the API              |
| `DELETE` | `/api/sources/<name>/drafts/<id>` | delete one of those, in the source and here    |

Sending uses `POST /api/sources/<name>/messages` and `POST /api/notifications/<id>/reply`;
no path is shared, so a proxy can allow the one without the other by method and path alone.

## Permission

An API token needs `"drafts": true` in its scope (and the source among its `sources`, if it is
limited to some). `send` neither gives it nor needs it: a token with only `drafts` cannot send,
and one with only `send` cannot keep drafts. A logged-in session may do both. Without it the
endpoints answer `403`; a source outside the token's scope is `404`, as for everything else.

A token lists and deletes only the drafts it stored itself; another token's are `404` to it, as
if they did not exist, so one client cannot delete what another prepared. A logged-in session
sees and deletes them all, also those of a token since deleted.

`GET /api/sources` says which sources can keep drafts (`canDraft`): every IMAP source, with or
without `smtp` settings.

## Creating one

`POST /api/sources/<name>/drafts`, every field optional:

```json
{
  "to": ["Ann Example <ann@example.org>"],
  "cc": [],
  "bcc": [],
  "subject": "Plans",
  "body": "Friday works for me.\n",
  "in_reply_to": 1234,
  "all": false,
  "quote": true,
  "attachments": [
    { "filename": "plan.pdf", "contentType": "application/pdf", "content": "<base64>" }
  ]
}
```

- `in_reply_to` (also accepted as `inReplyTo`) is the id of a notification of the same source
  that the token can see. The draft then answers it: `In-Reply-To` and `References` from the
  original keep it in its thread, and what the body leaves out comes from the prefilled reply --
  the recipients (the original's `Reply-To` or sender; with `all`, the other recipients copied,
  never the account itself) and the subject (`Re: <subject>`). With `quote` (the default) the
  original is quoted under the body, under a line saying who wrote it; `"quote": false` leaves
  just the body.
- Every address must be one (`local@domain`, or `Name <local@domain>`); one entry may hold a
  comma-separated list, and every part of it must be an address. Anything else is a `400`.
- `attachments`: `content` is base64 (line breaks allowed), `contentType` a bare
  `type/subtype` (default `application/octet-stream`). One file may be at most
  `maxAttachmentBytes` (decoded; default 10 MiB) and all of them together at most
  `maxTotalAttachmentBytes` (default 10 MiB), both top-level settings of the configuration;
  over either, the answer is `413` saying which, and nothing is stored. The size is read off the
  base64 text before anything is decoded. A request is capped at 16 MiB besides, which base64
  makes about 12 MiB of files.

The message is written as it would be sent: header text in RFC 2047 encoded words, the body as
UTF-8 in quoted-printable, file names per RFC 2231, attachments in base64 in a
`multipart/mixed`; unlike a sent message it keeps `Bcc`, for the mail program that sends it.

It answers `201` with the draft as listed (below). If the server refuses it, `502` with the
server's words.

## Listing and deleting

`GET /api/sources/<name>/drafts` lists the drafts stored through the API, newest first:

```json
[{ "id": 7, "source": "mail", "createdAt": 1796000000, "messageId": "…@example.org",
   "folder": "Drafts", "to": ["list@example.org"], "cc": [], "bcc": [],
   "subject": "Re: Plans", "inReplyTo": 1234, "attachments": ["plan.pdf"] }]
```

`DELETE /api/sources/<name>/drafts/<id>` deletes one of them: in the folder, the messages flagged
`\Draft` with its `Message-ID` -- and nothing else, so a draft a person wrote, or a message that
merely shares the id, is never touched. It answers
`{"deleted": true, "found": bool, "removed": bool}`; `found` is false when the draft was gone
already (sent or deleted in a mail program), `removed` whether it is gone from the server now.
On a server that cannot remove a single message (below) it is only marked for deletion: the
answer then has `"removed": false, "markedDeleted": true` and a `note`. Either way it is no
longer listed. Drafts not created through the API are neither listed nor deletable here.

What is listed is kept in the database, encrypted like everything else there.

## The drafts folder

The mailbox the server flags `\Drafts` (RFC 6154 SPECIAL-USE). For a server that flags none,
the source's `draftsFolder` setting names it; failing that, a mailbox called `Drafts` (in any
case) is used, and with none of these, storing a draft fails with `502`. It is found the same way
as the sent folder (`\Sent`, then `sentFolder`, then `sentFolderNames`; see
[answered.md](answered.md)). The draft is appended with the flags `\Draft \Seen`.

Drafts are never indexed as notifications, incoming or outgoing: the drafts folder is not synced
even when it is among `folders` (its worker logs that it skips it), a `sentFolder` naming it is
reported as `missing` in `/api/sources`, and a message flagged `\Draft` is skipped in whatever
folder it is synced from. So a drafted reply never makes a thread `answered`.

Deleting flags the draft `\Deleted` and expunges just it with `UID EXPUNGE`, where the server
has UIDPLUS (RFC 4315). A server without UIDPLUS has only a plain `EXPUNGE`, which removes
everything flagged `\Deleted` in the folder -- also messages the user's own mail program marked
deleted and kept (Thunderbird's "mark as deleted", for one). So there angelia never expunges: the
draft is only flagged `\Deleted`, hidden or struck through in most mail programs, and goes when
the user's mail program next expunges (compacts) the folder.

## Addresses, for sending too

The stricter check of addresses above (every comma-separated part of a field must be an
address, `local@domain` with a sensible local part and domain) is also what an IMAP source now
applies when *sending* (`POST /api/sources/<name>/messages`, `POST /api/notifications/<id>/reply`).
Before, a part that was not an address was dropped silently and the message went to the rest;
now the request is refused with `400` (`not an address: …`), so nothing typed goes missing.
Quoted local parts (`"a b"@example.org`) are refused too.

## Allowing drafts but not sending, in kleis

A proxy decides by method and path. In a kleis manifest for angelia, routes such as

```toml
[[route]]
match = "POST angelia.example.org /api/sources/{source}/drafts"
emit  = ['operation("create_draft")', 'source($source)']

[[route]]
match = "GET angelia.example.org /api/sources/{source}/drafts"
emit  = ['operation("list_drafts")', 'source($source)']

[[route]]
match = "DELETE angelia.example.org /api/sources/{source}/drafts/{id}"
emit  = ['operation("delete_draft")', 'source($source)']

[[route]]
match = "POST angelia.example.org /api/sources/{source}/messages"
emit  = ['operation("send")', 'source($source)']

[[route]]
match = "POST angelia.example.org /api/notifications/{id}/reply"
emit  = ['operation("send")']
```

let a grant allow drafts and nothing that sends:

```
allowed_operation("create_draft") <- operation("create_draft");
check if allowed_operation($x);
```

The angelia token behind the proxy should itself have `drafts` and not `send`, so the limit
holds even for a request that reaches angelia some other way.
