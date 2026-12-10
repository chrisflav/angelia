import Std.Sync.Mutex
import Angelia.Connector.Imap
import Angelia.Connector.GitHub
import Angelia.Connector.Zulip

/-!
# Source kinds

Every kind of source is a normaliser plus, for sources angelia fetches from itself, a long-running
worker, and -- for those that can -- a way to send: a `Draft` in, the raw event of what was sent
out, and the prefilled reply to a notification. The API and the web client send through any of
them alike (`Angelia.Server`); a kind that cannot send (GitHub) leaves those out. A kind can also
keep drafts where its sources keep them (`saveDraft`, `deleteDraft`) -- apart from sending, so
that a client may prepare a message without being able to send one. A kind whose
sources keep read state of their own says how to pass on a change of it (`setRead`), and brings
theirs over as it syncs: reading something here reads it there, and the other way round.
Adding a source in Lean is a module and a line here. Adding one *outside* Lean needs no
code at all: a source of kind `ingest` is fed by any program that POSTs to `/api/ingest/<name>`.
-/

open Lean

namespace Angelia.Connector

/-- Sending a message through a source: given the source and the database, a draft and -- for a
    reply -- the raw payload of what it answers; returns the raw event of what was sent, which is
    stored like anything received, as an outgoing notification. -/
abbrev Sender := SourceConfig → System.FilePath → Draft → Option Json → IO RawEvent

/-- Keeping a draft in a source, never sending it: given the source and the database, a draft,
    files to attach, and -- for a reply -- the raw payload of what it answers; returns where the
    draft went. -/
abbrev DraftSaver :=
  SourceConfig → System.FilePath → Draft → Array Mail.OutgoingAttachment → Option Json → IO SavedDraft

structure Kind where
  name : String
  normalize : Normalizer
  /-- The worker, for sources angelia fetches from; `none` for push-only kinds. -/
  run : Option (ConnectorCtx → IO Unit)
  /-- Whether a source of this kind, as configured, can send. A kind that never can (GitHub's
      notifications have nothing to answer to) leaves the default. -/
  canSend : SourceConfig → Bool := fun _ => false
  send : Sender := fun s _ _ _ => throw (IO.userError s!"source '{s.name}' cannot send")
  /-- Whether a source of this kind, as configured, can keep drafts (`saveDraft`). -/
  canDraft : SourceConfig → Bool := fun _ => false
  saveDraft : DraftSaver := fun s _ _ _ _ => throw (IO.userError s!"source '{s.name}' cannot keep drafts")
  /-- Delete a draft `saveDraft` stored, by what it returned. -/
  deleteDraft : SourceConfig → System.FilePath → SavedDraft → IO DraftDeletion :=
    fun s _ _ => throw (IO.userError s!"source '{s.name}' cannot keep drafts")
  /-- The prefilled reply to a notification, from its raw payload (`true`: to everyone it went
      to); `none` where it has none. -/
  replyDraft : SourceConfig → Json → Bool → Option Draft := fun _ _ _ => none
  /-- Whether a draft can go through a source of this kind as written -- its recipients are
      what the kind sends to -- with the reason if not. -/
  checkDraft : Draft → Except String Unit := fun _ => .ok ()
  /-- Tell the source these notifications were read (`true`) or unread, for a kind whose sources
      keep read state of their own. Called in the background after the change here
      (`writeBackRead`); the source's own changes come the other way when it syncs. -/
  setRead : SourceConfig → System.FilePath → Array Db.ReadTarget → Bool → IO Unit :=
    fun _ _ _ _ => pure ()
  /-- Whether what the account sends is stored, as outgoing notifications, so that a thread can
      be known to be answered: `{"state": "indexed"}`, or another state with what is known of
      why not (`/api/sources`). A kind with nothing to answer leaves the default. -/
  outgoing : SourceConfig → Db.Conn → IO Json :=
    fun _ _ => pure (Json.mkObj [("state", "unsupported")])

/-- Whether a source's notifications can be known to be answered (`Kind.outgoing`). -/
def answersKnown (status : Json) : Bool :=
  (status.getObjValAs? String "state").toOption == some "indexed"

/-- An `ingest` source's events carry their canonical fields under `notification`, already
    normalised by the program that sent them. -/
def normalizeIngest (payload : Json) : Except String NotificationData := do
  fromJson? (← payload.getObjVal? "notification")

/-- Bumped whenever a normaliser changes what it produces. At start, notifications derived by an
    older version are re-derived from their raw events (see `Angelia.replay`), so a change shows
    on what is already stored, not only on what arrives next. -/
def normalizerVersion : Nat := 4

def kinds : Array Kind := #[
  { name := "imap", normalize := ImapSource.normalize, run := some ImapSource.run
    canSend := ImapSource.canSend, send := ImapSource.send, replyDraft := ImapSource.replyDraft
    checkDraft := ImapSource.checkDraft, setRead := ImapSource.setRead
    canDraft := fun _ => true, saveDraft := ImapSource.saveDraft
    deleteDraft := fun s db d => ImapSource.deleteDraft s db d.messageId d.folder,
    outgoing := ImapSource.outgoingStatus },
  { name := "github", normalize := GitHub.normalize, run := some GitHub.run
    setRead := GitHub.setRead },
  { name := "zulip", normalize := Zulip.normalize, run := some Zulip.run, canSend := Zulip.canSend
    send := Zulip.send, replyDraft := Zulip.replyDraft, checkDraft := Zulip.checkDraft
    setRead := Zulip.setRead
    -- Every message is fetched, the account's own too.
    outgoing := fun _ _ => pure (Json.mkObj [("state", "indexed")]) },
  { name := "ingest", normalize := normalizeIngest, run := none
    -- What the program pushing to it says: whether it pushes what is sent, too.
    outgoing := fun s _ => pure (Json.mkObj [("state",
      if (s.settings.getObjValAs? Bool "pushesOutgoing").toOption.getD false then "indexed"
      else "unsupported")]) }]

def kind? (name : String) : Option Kind := kinds.find? (·.name == name)

/-- The normaliser for a configured source, by source name. -/
def normalizerFor (sources : Array SourceConfig) (source : String) : Option Normalizer := do
  let s ← sources.find? (·.name == source)
  return (← kind? s.kind).normalize

/-- One lock per source, held while a change of read state is passed on to it: changes go to a
    source one at a time and in order, over one connection at a time. -/
initialize readWriters : IO.Ref (Array (String × Std.Mutex Unit)) ← IO.mkRef #[]

def readWriter (source : String) : IO (Std.Mutex Unit) := do
  if let some (_, m) := (← readWriters.get).find? (·.1 == source) then return m
  let m ← Std.Mutex.new ()
  readWriters.modifyGet fun ws => match ws.find? (·.1 == source) with
    | some (_, existing) => (existing, ws)
    | none => (m, ws.push (source, m))

/-- Pass on the read state the targets have now -- not what was asked for, so a later change
    wins -- trying up to five times, with pauses. -/
def passOnRead (kind : Kind) (source : SourceConfig) (dbPath : System.FilePath) (db : Db.Conn)
    (ts : Array Db.ReadTarget) : IO Unit := do
  for attempt in [1:6] do
    let once : IO Unit := do
      let states ← Db.readStates db (ts.map (·.id))
      for read in [true, false] do
        let group := ts.filter fun t => states.contains (t.id, read)
        if !group.isEmpty then kind.setRead source dbPath group read
    match ← once.toBaseIO with
    | .ok () => return
    | .error e =>
      log source.name s!"could not pass on read state (attempt {attempt} of 5): {e}"
      if attempt < 5 then IO.sleep (UInt32.ofNat (30000 * attempt))

/-- Tell the sources of these notifications that they were read or unread, each its own way
    (`Kind.setRead`), in the background, so a source that is slow or down holds up nothing here.

    A source takes the changes one at a time, each sent as it stands when sent: so a quick
    read-and-unread ends as it ended here. Until a change has landed (or been given up), syncing
    read state in leaves the notification alone (`pendingReadIds`), so the source's state from
    before it does not undo it. -/
def writeBackRead (sources : Array SourceConfig) (dbPath : System.FilePath) (ids : Array Int) :
    IO Unit := do
  if ids.isEmpty then return
  let gen ← beginPendingReads ids
  discard <| IO.asTask (prio := .dedicated) do
    let work : IO Unit := do
      let db ← Db.connect dbPath
      let targets ← Db.readTargets db ids
      for source in sources do
        let ts := targets.filter (·.source == source.name)
        if ts.isEmpty then continue
        let some kind := kind? source.kind | continue
        (← readWriter source.name).atomically (passOnRead kind source dbPath db ts)
    if let .error e ← work.toBaseIO then log "main" s!"passing on read state failed: {e}"
    endPendingReads ids gen

end Angelia.Connector
