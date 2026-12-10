# Drafts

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
