import Lean.Data.Json

/-!
# Domain model

A notification goes through two shapes. A `RawEvent` is what a source delivered, kept verbatim and
forever; a `Notification` is derived from it by the source kind's `normalize`, and can always be
rebuilt from the raw event (`angelia replay`), so a normalisation bug costs a replay, never data.
-/

open Lean

namespace Angelia

/-- An event as a source delivered it. `externalId` is unique per source and is the dedupe key
    that makes every delivery path idempotent: the same event arriving by push and by backfill is
    stored once. -/
structure RawEvent where
  externalId : String
  payload : Json
  /-- Other names the source knows the event by, where it is not by its `externalId` alone: an
      IMAP message is a UID in each folder it is in. What syncing read state back and forth
      looks a notification up by (see `Db.setReadByRefs`). -/
  refs : Array String := #[]
deriving Inhabited

/-- A file that came with a notification, as listed; the content stays in the raw event and is
    extracted from it when asked for (see `Angelia.Mail.attachmentAt`). -/
structure Attachment where
  name : String
  mime : String
  /-- Decoded size in bytes, from the encoded length: exact for base64, close otherwise. -/
  size : Nat
  /-- Cut off, because the message was larger than what was fetched of it. -/
  «partial» : Bool := false
deriving Inhabited, Repr, BEq, ToJson, FromJson

/-- The canonical fields every source normalises into. -/
structure NotificationData where
  /-- Kind of item within the source, e.g. `mail`, `PullRequest`, `Issue`. -/
  kind : String := "message"
  /-- The conversation this belongs to, in the source's own terms (mail thread root, GitHub
      thread id, …). Grouping works on this without knowing which source it came from. -/
  threadKey : Option String := none
  author : String := ""
  title : String := ""
  body : String := ""
  url : Option String := none
  /-- When the source says it happened (Unix seconds), if it says. -/
  sentAt : Option Int := none
  /-- Whether the source already considers it read. -/
  read : Bool := false
  /-- Only mail has them, and only what the mail's raw event can be asked for again. -/
  attachments : Array Attachment := #[]
  /-- Sent rather than received: by angelia, or found in a mailbox's sent folder. Kept out of the
      inbox, and shown with its conversation. -/
  outgoing : Bool := false
  /-- Who it went to, as people read it (`Ann Example, bob@example.org`), where the source says. -/
  recipients : String := ""
deriving Inhabited, Repr, ToJson

/-- Every field is optional except `title`, so a pushing program sends only what it has. -/
instance : FromJson NotificationData where
  fromJson? j := do
    let opt {α} [FromJson α] (k : String) (d : α) : Except String α :=
      match j.getObjVal? k with
      | .ok .null | .error _ => pure d
      | .ok v => fromJson? v
    let d : NotificationData := {}
    return {
      kind := ← opt "kind" d.kind, threadKey := ← opt "threadKey" none
      author := ← opt "author" d.author, title := ← j.getObjValAs? String "title"
      body := ← opt "body" d.body, url := ← opt "url" none, sentAt := ← opt "sentAt" none
      read := ← opt "read" d.read, outgoing := ← opt "outgoing" d.outgoing
      recipients := ← opt "recipients" d.recipients }

/-- A message to send, the same for every source that can send one: addresses as people write
    them (`Ann Example <ann@example.org>`, or the bare address), a subject and a plain-text body.
    A source that has no use for a field (a chat has no subject) ignores it. -/
structure Draft where
  to : Array String := #[]
  cc : Array String := #[]
  bcc : Array String := #[]
  subject : String := ""
  body : String := ""
deriving Inhabited, Repr, BEq, ToJson

/-- Every field is optional, so a reply sends only what it changes of the prefilled draft. -/
instance : FromJson Draft where
  fromJson? j := do
    let opt {α} [FromJson α] (k : String) (d : α) : Except String α :=
      match j.getObjVal? k with
      | .ok .null | .error _ => pure d
      | .ok v => fromJson? v
    return { to := ← opt "to" #[], cc := ← opt "cc" #[], bcc := ← opt "bcc" #[]
             subject := ← opt "subject" "", body := ← opt "body" "" }

/-- Where a source put a draft (`Connector.Kind.saveDraft`): its `Message-ID` (without angle
    brackets), by which it is found again, and the folder. -/
structure SavedDraft where
  messageId : String
  folder : String
deriving Inhabited, Repr, BEq, ToJson, FromJson

/-- What deleting a draft did (`Connector.Kind.deleteDraft`). -/
inductive DraftDeletion where
  /-- It was not there any more: sent or deleted elsewhere. -/
  | gone
  /-- It was removed. -/
  | removed
  /-- It was only marked for deletion (`\Deleted`), for the user's mail program to remove: the
      server cannot remove one message alone without removing others marked so too. -/
  | marked
deriving Inhabited, Repr, BEq

/-- A copy of a message being written in a source's drafts folder: an `/api/sources/<source>/drafts`
    id. -/
structure MailCopy where
  source : String
  id : Int
deriving Inhabited, Repr, BEq, ToJson, FromJson

/-- A message being written, kept in angelia while it is (`/api/drafts`): what the web
    interface saves as it is typed, so that closing it, reloading or another device loses
    nothing. Unlike a `Draft` to send, nothing in it need be finished: a half-typed address is
    kept as typed. `inReplyTo` is the notification it answers (`all`: to everyone), `mailDraft`
    the copy last stored in the source's drafts folder (an `/api/sources/<name>/drafts` id), if
    one was, and `staleMailDrafts` the copies before it that could not be deleted yet: deleting
    them is tried again. -/
structure ComposeDraft where
  source : String
  to : Array String := #[]
  cc : Array String := #[]
  bcc : Array String := #[]
  subject : String := ""
  body : String := ""
  inReplyTo : Option Int := none
  all : Bool := false
  mailDraft : Option Int := none
  staleMailDrafts : Array MailCopy := #[]
deriving Inhabited, Repr, BEq, ToJson

/-- Every field is optional but `source`; `in_reply_to` is taken for `inReplyTo` too, as by
    `/api/sources/<name>/drafts`. -/
instance : FromJson ComposeDraft where
  fromJson? j := do
    let opt {α} [FromJson α] (k : String) (d : α) : Except String α :=
      match j.getObjVal? k with
      | .ok .null | .error _ => pure d
      | .ok v => fromJson? v
    let inReplyTo ← opt "inReplyTo" (← opt "in_reply_to" none)
    return { source := ← j.getObjValAs? String "source"
             to := ← opt "to" #[], cc := ← opt "cc" #[], bcc := ← opt "bcc" #[]
             subject := ← opt "subject" "", body := ← opt "body" "", inReplyTo
             all := ← opt "all" false, mailDraft := ← opt "mailDraft" none
             staleMailDrafts := ← opt "staleMailDrafts" #[] }

/-- The most text a draft being written may hold, all its fields together: far more than anyone
    types, and little enough that saving it on every pause stays cheap. -/
def ComposeDraft.maxBytes : Nat := 1024 * 1024

def ComposeDraft.size (d : ComposeDraft) : Nat :=
  (d.to ++ d.cc ++ d.bcc).foldl (· + ·.utf8ByteSize) (d.subject.utf8ByteSize + d.body.utf8ByteSize)

/-- The message to send or to store in the source, as written so far. -/
def ComposeDraft.message (d : ComposeDraft) : Draft :=
  { to := d.to, cc := d.cc, bcc := d.bcc, subject := d.subject, body := d.body }

/-- A stored notification. -/
structure Notification where
  id : Int
  source : String
  externalId : String
  data : NotificationData
  receivedAt : Int
  read : Bool
  archived : Bool
  starred : Bool
  labels : Array Int
  /-- The time it is sorted and shown by: when it was sent, unless that is unknown or claims to
      be later than its arrival (a wrong clock), else when it arrived. -/
  time : Int
  /-- The time of the latest outgoing message in its thread, if anything was sent in it that
      the reader may see (the token's labels and time window). -/
  lastOutgoingAt : Option Int := none
  /-- Whether something was sent in its thread at or after it (`Db.answeredAt`); `none` where
      that cannot be known, because its source does not store what is sent, and for what was
      sent itself. -/
  answered : Option Bool := none
deriving Inhabited

instance : ToJson Notification where
  toJson n := Json.mkObj [
    ("id", n.id), ("source", n.source), ("externalId", n.externalId),
    ("kind", n.data.kind), ("threadKey", toJson n.data.threadKey), ("author", n.data.author),
    ("title", n.data.title), ("body", n.data.body), ("url", toJson n.data.url),
    ("sentAt", toJson n.data.sentAt), ("receivedAt", n.receivedAt), ("read", n.read),
    ("archived", n.archived), ("starred", n.starred), ("labels", toJson n.labels),
    ("attachments", toJson n.data.attachments), ("outgoing", n.data.outgoing),
    ("recipients", n.data.recipients), ("time", n.time),
    ("direction", if n.data.outgoing then "out" else "in"), ("answered", toJson n.answered),
    ("lastOutgoingAt", toJson n.lastOutgoingAt)]

/-- A user-defined label. Labels are how notifications are organised, independently of where they
    came from. -/
structure Label where
  id : Int
  name : String
  color : String
deriving Inhabited, ToJson, FromJson

/-- A saved filter configuration for the frontend's sidebar. `query` is opaque to the backend. -/
structure View where
  id : Int
  name : String
  query : Json
deriving Inhabited, ToJson, FromJson

/-- What an API token may see and do. A notification is visible when it comes from one of
    `sources` *and* carries one of `labels`; `none` means "no restriction". A browser session has
    the full scope.

    Label scopes follow the rules: a token scoped to label "Uni" sees whatever the rules (or the
    user) label "Uni", including notifications labelled later, and stops seeing one whose label is
    removed.

    A scope can also be limited in time, by its notifications' time (when they were sent, or
    when they arrived if that is unknown or earlier): `since` a fixed point, or `within` a
    moving window back from now. With both, the later of the two applies. -/
structure Scope where
  sources : Option (Array String) := none
  labels : Option (Array Int) := none
  /-- Whether the token may change notifications (read/archived/starred, labels in scope). -/
  write : Bool := false
  /-- Whether the token may send messages, through the sources in scope: replies to what it can
      see, and new messages. Apart from `write`, since a message sent cannot be taken back. -/
  send : Bool := false
  /-- Whether the token may keep drafts in the sources in scope (`/api/sources/<name>/drafts`):
      store them, list and delete the ones stored so. Apart from `send`, and not implied by it:
      a draft is only stored, for a person to send, so this is the one to give a client that
      prepares answers. -/
  drafts : Bool := false
  /-- Only notifications from this time on (Unix seconds). -/
  since : Option Int := none
  /-- Only notifications from the past this many seconds. -/
  within : Option Nat := none
deriving Inhabited, Repr, BEq, ToJson

instance : FromJson Scope where
  fromJson? j := do
    let opt {α} [FromJson α] (k : String) : Except String (Option α) :=
      match j.getObjVal? k with
      | .ok .null | .error _ => pure none
      | .ok v => some <$> fromJson? v
    let within : Option Nat ← opt "within"
    if within == some 0 then throw "'within' must be positive"
    return { sources := ← opt "sources", labels := ← opt "labels"
             write := (← opt "write").getD false, send := (← opt "send").getD false
             drafts := (← opt "drafts").getD false
             since := ← opt "since", within }

/-- The scope of a logged-in session. -/
def Scope.full : Scope := { write := true, send := true, drafts := true }

/-- The scope parameters as SQL arguments: JSON arrays for `json_each`, or `NULL`. -/
def Scope.sqlArgs (s : Scope) : Option String × Option String :=
  (s.sources.map (toJson · |>.compress), s.labels.map (toJson · |>.compress))

/-- The earliest notification time visible at `now`, if the scope is limited in time. -/
def Scope.minTime (s : Scope) (now : Int) : Option Int :=
  match s.since, s.within.map (now - ·) with
  | some a, some b => some (max a b)
  | a, b => a.orElse fun _ => b

/-- Whether a label may be read or changed under this scope. -/
def Scope.allowsLabel (s : Scope) (label : Int) : Bool :=
  s.labels.all (·.contains label)

def Scope.allowsSource (s : Scope) (source : String) : Bool :=
  s.sources.all (·.contains source)

end Angelia