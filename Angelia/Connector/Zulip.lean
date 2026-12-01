import Angelia.Ingest
import Angelia.Http.Curl
import Angelia.Imap.Protocol
import Angelia.Mail.Compose
import Angelia.OAuth2

/-!
# Zulip

A Zulip account's messages that ask for attention, as notifications: by default its direct
messages, the messages that mention it, and those in topics it follows -- each a *narrow*
(Zulip's search, `narrows`), the notifications their union. Read with the account's own API
key: a bot sees only its own conversations.

* **Backfill** -- for each narrow, the messages after the newest one seen (message ids only
  grow, so the cursor is one), a thousand at a time; on a first sync the newest `initialSync`.
* **Push** -- an event queue (`/register`, then `/events`, long-polled): a new message sets off
  the backfill, so the server does the narrowing, and a change of read flags is applied as it
  comes. A queue Zulip has dropped (`BAD_EVENT_QUEUE_ID`) is registered again.
* **Read state, both ways** (`readSync`) -- reading here marks read on Zulip
  (`/messages/flags`), and the other way round; on registering, what Zulip says is unread is
  made exactly what is unread here, which covers what changed while angelia was away.
* **Sending** -- a reply goes to the same channel and topic, or to the same people; a new
  message goes to `#channel` (the subject is the topic) or to people by address.

Settings: `site` (`https://zulip.example.org`), `email`, `apiKey` / `apiKeyCommand`,
`narrows` (a list of Zulip narrows, each a list of `{"operator", "operand"}`; default direct
messages, mentions and followed topics), `initialSync` (1000), `readSync` (true).
-/

open Lean

namespace Angelia.Connector.Zulip

/-- A narrow of one term, `is:<what>`. -/
def isNarrow (what : String) : Json :=
  Json.arr #[Json.mkObj [("operator", "is"), ("operand", what)]]

/-- Direct messages, mentions (of the account, or of everyone), and topics the account follows. -/
def defaultNarrows : Array Json := #[isNarrow "dm", isNarrow "mentioned", isNarrow "followed"]

structure Settings where
  /-- The server, without a trailing slash. -/
  site : String
  email : String
  apiKey : String
  narrows : Array Json
  initialSync : Nat
  readSync : Bool

def Settings.load (j : Json) : IO Settings := do
  let get {α} [FromJson α] (k : String) (d : α) : α := (j.getObjValAs? α k).toOption.getD d
  let site : String := get "site" ""
  let email : String := get "email" ""
  if site.isEmpty || email.isEmpty then throw (IO.userError "zulip: 'site' and 'email' are required")
  let some apiKey ← secret j "apiKey"
    | throw (IO.userError "zulip: 'apiKey' or 'apiKeyCommand' is required")
  let site := if site.endsWith "/" then (site.dropEnd 1).toString else site
  return { site, email, apiKey, narrows := get "narrows" defaultNarrows
           initialSync := min (get "initialSync" 1000) 5000, readSync := get "readSync" true }

/-! ## The API -/

/-- A call Zulip answered with an error: its `code` (`BAD_EVENT_QUEUE_ID`, ...) and message. -/
structure ApiError where
  status : Nat
  code : String
  msg : String

/-- Call the API: `GET` with the parameters in the query, anything else with them as a form. -/
def callE (s : Settings) (method path : String) (params : List (String × String) := [])
    (timeoutSeconds : Nat := 60) : IO (Except ApiError Json) := do
  let form := "&".intercalate (params.map fun (k, v) => s!"{k}={OAuth2.formEncode v}")
  let url := s!"{s.site}/api/v1/{path}" ++ (if method == "GET" && !form.isEmpty then "?" ++ form else "")
  let auth := Imap.base64Encode s!"{s.email}:{s.apiKey}".toUTF8
  let headers := #[("Authorization", s!"Basic {auth}"), ("User-Agent", "angelia")] ++
    (if method == "GET" then #[] else #[("Content-Type", "application/x-www-form-urlencoded")])
  let r ← Http.request method url headers (if method == "GET" then none else some form) timeoutSeconds
  let j := (Json.parse r.body).toOption.getD .null
  let str (k : String) := (j.getObjValAs? String k).toOption
  if r.status == 200 && str "result" == some "success" then return .ok j
  return .error { status := r.status, code := (str "code").getD "", msg := (str "msg").getD (truncate r.body 200) }

def call (s : Settings) (method path : String) (params : List (String × String) := [])
    (timeoutSeconds : Nat := 60) : IO Json := do
  match ← callE s method path params timeoutSeconds with
  | .ok j => return j
  | .error e => throw (IO.userError s!"zulip {path}: {e.status} {e.code} {e.msg}")

/-- The account's own user id. -/
def ownId (s : Settings) : IO Nat := do
  IO.ofExcept ((← call s "GET" "users/me").getObjValAs? Nat "user_id")

/-! ## Normalisation -/

/-- What is stored of a message: Zulip's message object (content as raw Markdown), and what the
    normaliser needs besides, so it stays a pure function of the payload. -/
def payloadOf (s : Settings) (me : Nat) (m : Json) : Json :=
  let sender := (m.getObjValAs? Nat "sender_id").toOption
  m.setObjVal! "site" s.site |>.setObjVal! "ownId" me |>.setObjVal! "outgoing" (sender == some me)

/-- The people of a direct message, as `(id, email, name)`. -/
def dmPeople (m : Json) : Array (Nat × String × String) :=
  match m.getObjVal? "display_recipient" with
  | .ok (.arr us) => us.filterMap fun u => do
    let id ← (u.getObjValAs? Nat "id").toOption
    return (id, (u.getObjValAs? String "email").toOption.getD "",
      (u.getObjValAs? String "full_name").toOption.getD "")
  | _ => #[]

def normalize (p : Json) : Except String NotificationData := do
  let id ← p.getObjValAs? Nat "id"
  let get {α} [FromJson α] (k : String) (d : α) : α := (p.getObjValAs? α k).toOption.getD d
  let me : Nat := get "ownId" 0
  let outgoing : Bool := get "outgoing" false
  let topic : String := get "subject" ""
  let flags : Array String := get "flags" #[]
  let (title, threadKey, recipients) :=
    if (get "type" "stream" : String) == "stream" then
      let channel : String := get "display_recipient" ""
      let sid : Nat := get "stream_id" 0
      -- Topics match without regard to case in Zulip, so here too.
      (s!"#{channel} > {topic}", s!"stream:{sid}:{topic.toLower}", s!"#{channel}")
    else
      let people := dmPeople p
      let others := people.filter (·.1 != me)
      let names := ", ".intercalate ((if others.isEmpty then people else others).toList.map (·.2.2))
      let ids := ",".intercalate ((people.map (·.1)).qsort (· < ·) |>.toList.map toString)
      (s!"Direct message with {names}", s!"dm:{ids}", names)
  return {
    kind := "zulip"
    threadKey
    author := get "sender_full_name" ""
    title
    body := truncate (get "content" "") 20000
    url := some s!"{(get "site" "" : String)}/#narrow/id/{id}"
    sentAt := (p.getObjValAs? Int "timestamp").toOption
    -- The account's own messages are read, whatever their flags.
    read := outgoing || flags.contains "read"
    outgoing
    recipients }

def toRawEvent (s : Settings) (me : Nat) (m : Json) : Option RawEvent := do
  let id ← (m.getObjValAs? Nat "id").toOption
  return { externalId := toString id, payload := payloadOf s me m }

/-! ## Sync -/

/-- The messages of a narrow around `anchor` (a message id, or `newest`), oldest first, and
    whether the newest of them was reached. -/
def messages (s : Settings) (narrow : Json) (anchor : String) (before after : Nat) :
    IO (Array Json × Bool) := do
  let numeric := anchor.all Char.isDigit
  let j ← call s "GET" "messages" ([("anchor", anchor), ("num_before", toString before),
    ("num_after", toString after), ("narrow", narrow.compress), ("apply_markdown", "false")] ++
    (if numeric then [("include_anchor", "false")] else []))
  return ((j.getObjValAs? (Array Json) "messages").toOption.getD #[],
    (j.getObjValAs? Bool "found_newest").toOption.getD true)

/-- Bring a narrow up to date: the messages after its cursor, a thousand at a time; on a first
    sync the newest `initialSync`. Returns the number of new events. -/
def syncNarrow (ctx : ConnectorCtx) (s : Settings) (me : Nat) (narrow : Json) : IO Nat := do
  let key := narrow.compress
  let last := (← ctx.getCursor key).bind (·.getObjValAs? Nat "lastId" |>.toOption)
  let store (ms : Array Json) (prev : Nat) : IO (Nat × Nat) := do
    let n ← ctx.ingest (ms.filterMap (toRawEvent s me))
    let newest := ms.foldl (fun a m => max a ((m.getObjValAs? Nat "id").toOption.getD 0)) prev
    if newest > prev then ctx.setCursor key (Json.mkObj [("lastId", newest)])
    return (n, newest)
  match last with
  | none =>
    let (ms, _) ← messages s narrow "newest" s.initialSync 0
    return (← store ms 0).1
  | some last =>
    let mut fresh := 0
    let mut last := last
    repeat
      let (ms, newest) ← messages s narrow (toString last) 0 1000
      let (n, l) ← store ms last
      fresh := fresh + n
      last := l
      if newest || ms.isEmpty then break
    return fresh

def syncAll (ctx : ConnectorCtx) (s : Settings) (me : Nat) : IO Unit := do
  let mut fresh := 0
  for n in s.narrows do fresh := fresh + (← syncNarrow ctx s me n)
  if fresh > 0 then ctx.log s!"{fresh} new"

/-- Every message id in Zulip's account of what is unread (`unread_msgs` from `/register`). -/
partial def unreadIds (j : Json) : Array Nat :=
  match j with
  | .obj kvs => kvs.toList.foldl (fun acc (k, v) =>
      if k == "unread_message_ids" || k == "mentions" then
        acc ++ ((fromJson? v : Except String (Array Nat)).toOption.getD #[])
      else acc ++ unreadIds v) #[]
  | .arr vs => vs.foldl (fun acc v => acc ++ unreadIds v) #[]
  | _ => #[]

/-- Apply a change of read flags that Zulip reports (`update_message_flags`). -/
def applyFlags (ctx : ConnectorCtx) (ev : Json) : IO Unit := do
  if (ev.getObjValAs? String "flag").toOption != some "read" then return
  let read := (ev.getObjValAs? String "op").toOption == some "add"
  let ids := (ev.getObjValAs? (Array Nat) "messages").toOption.getD #[]
  if ids.isEmpty then return
  let pending ← pendingReadIds
  let changed ← Db.withTransaction ctx.db
    (Db.setReadByExternalIds ctx.db ctx.name (ids.map toString) read pending)
  if !changed.isEmpty then bumpChanges (some changed)

/-- One event queue's lifetime: register, catch up, then apply events until the queue is gone. -/
partial def session (ctx : ConnectorCtx) (s : Settings) (me : Nat) : IO Unit := do
  ctx.health "connecting"
  let types := (toJson #["message", "update_message_flags"]).compress
  let reg ← call s "POST" "register" [("event_types", types), ("apply_markdown", "false")]
  let queue ← IO.ofExcept (reg.getObjValAs? String "queue_id")
  let mut lastEvent : Int := (reg.getObjValAs? Int "last_event_id").toOption.getD (-1)
  syncAll ctx s me
  if s.readSync then
    let unread := (reg.getObjVal? "unread_msgs").toOption
    -- Zulip leaves out what it cannot count (more than 50 000); then there is nothing to go by.
    let complete := !((unread.bind (·.getObjValAs? Bool "old_unreads_missing" |>.toOption)).getD false)
    if let some u := unread then
      if complete then
        let pending ← pendingReadIds
        let changed ← Db.withTransaction ctx.db
          (Db.reconcileRead ctx.db ctx.name ((unreadIds u).map toString) pending)
        if !changed.isEmpty then bumpChanges (some changed)
  ctx.health "ok" (some "listening")
  while !(← ctx.stopping) do
    -- Zulip answers within about a minute even when nothing happens (a heartbeat).
    match ← callE s "GET" "events" [("queue_id", queue), ("last_event_id", toString lastEvent)]
        (timeoutSeconds := 120) with
    | .error e =>
      if e.code == "BAD_EVENT_QUEUE_ID" then return
      throw (IO.userError s!"zulip events: {e.status} {e.code} {e.msg}")
    | .ok j =>
      let events := (j.getObjValAs? (Array Json) "events").toOption.getD #[]
      let mut newMessages := false
      for ev in events do
        lastEvent := max lastEvent ((ev.getObjValAs? Int "id").toOption.getD lastEvent)
        match (ev.getObjValAs? String "type").toOption with
        | some "message" => newMessages := true
        | some "update_message_flags" => if s.readSync then applyFlags ctx ev
        | _ => pure ()
      -- The narrows decide whether a new message is one, so ask them rather than the event.
      if newMessages then syncAll ctx s me

partial def run (ctx : ConnectorCtx) : IO Unit := do
  let s ← Settings.load ctx.source.settings
  let me ← ownId s
  repeat
    if ← ctx.stopping then return
    session ctx s me

/-! ## Read state and sending -/

def setRead (source : SourceConfig) (_dbPath : System.FilePath) (targets : Array Db.ReadTarget)
    (read : Bool) : IO Unit := do
  let s ← Settings.load source.settings
  if !s.readSync then return
  let ids := targets.filterMap (·.externalId.toNat?)
  if ids.isEmpty then return
  discard <| call s "POST" "messages/flags" [("messages", (toJson ids).compress),
    ("op", if read then "add" else "remove"), ("flag", "read")]

/-- Every source of this kind can send, as the account. -/
def canSend (_ : SourceConfig) : Bool := true

/-- To a channel (`#name`, with the subject as the topic) or to people (addresses); not both. -/
def checkDraft (d : Draft) : Except String Unit := do
  let all := d.to ++ d.cc ++ d.bcc
  let channels := all.filter (·.trimAscii.toString.startsWith "#")
  if !channels.isEmpty then
    if channels.size != all.size || channels.size > 1 then
      throw "a Zulip message goes to one channel (#name) or to people, not both"
    if d.subject.trimAscii.isEmpty then throw "a message to a channel needs a topic (the subject)"
  else
    for a in all do
      if (Mail.parseAddressList a).isEmpty then throw s!"not a Zulip address: {a}"

/-- Send as the account, and return what was sent, fetched back as Zulip stored it. -/
def send (source : SourceConfig) (_dbPath : System.FilePath) (d : Draft) (_ : Option Json) :
    IO RawEvent := do
  let s ← Settings.load source.settings
  let me ← ownId s
  let all := (d.to ++ d.cc ++ d.bcc).map (·.trimAscii.toString)
  let params := match all.find? (·.startsWith "#") with
    | some ch => [("type", "stream"), ("to", (ch.drop 1).toString), ("topic", d.subject)]
    | none =>
      let emails := all.flatMap Mail.parseAddressList |>.map (·.addr)
      [("type", "direct"), ("to", (toJson emails).compress)]
  let sent ← call s "POST" "messages" (params ++ [("content", d.body)])
  let id ← IO.ofExcept (sent.getObjValAs? Nat "id")
  let m ← IO.ofExcept ((← call s "GET" s!"messages/{id}" [("apply_markdown", "false")]).getObjVal? "message")
  let some ev := toRawEvent s me m | throw (IO.userError "zulip: the message sent has no id")
  return ev

/-- The reply to a message: to the same channel and topic, or to the same people. -/
def replyDraft (source : SourceConfig) (p : Json) (_all : Bool) : Option Draft := do
  let own := (source.settings.getObjValAs? String "email").toOption.getD ""
  if (p.getObjValAs? String "type").toOption == some "stream" then
    let channel ← (p.getObjValAs? String "display_recipient").toOption
    return { to := #["#" ++ channel], subject := (p.getObjValAs? String "subject").toOption.getD "" }
  let people := dmPeople p
  let others := people.filter (·.2.1.toLower != own.toLower)
  return { to := (if others.isEmpty then people else others).map (·.2.1) }

end Angelia.Connector.Zulip
