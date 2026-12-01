import Angelia.Connector.Imap
import Angelia.Connector.GitHub
import Angelia.Connector.Zulip

/-!
# Source kinds

Every kind of source is a normaliser plus, for sources angelia fetches from itself, a long-running
worker, and -- for those that can -- a way to send: a `Draft` in, the raw event of what was sent
out, and the prefilled reply to a notification. The API and the web client send through any of
them alike (`Angelia.Server`); a kind that cannot send (GitHub) leaves those out. A kind whose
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

structure Kind where
  name : String
  normalize : Normalizer
  /-- The worker, for sources angelia fetches from; `none` for push-only kinds. -/
  run : Option (ConnectorCtx → IO Unit)
  /-- Whether a source of this kind, as configured, can send. A kind that never can (GitHub's
      notifications have nothing to answer to) leaves the default. -/
  canSend : SourceConfig → Bool := fun _ => false
  send : Sender := fun s _ _ _ => throw (IO.userError s!"source '{s.name}' cannot send")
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
    checkDraft := ImapSource.checkDraft, setRead := ImapSource.setRead },
  { name := "github", normalize := GitHub.normalize, run := some GitHub.run
    setRead := GitHub.setRead },
  { name := "zulip", normalize := Zulip.normalize, run := some Zulip.run, canSend := Zulip.canSend
    send := Zulip.send, replyDraft := Zulip.replyDraft, checkDraft := Zulip.checkDraft
    setRead := Zulip.setRead },
  { name := "ingest", normalize := normalizeIngest, run := none }]

def kind? (name : String) : Option Kind := kinds.find? (·.name == name)

/-- The normaliser for a configured source, by source name. -/
def normalizerFor (sources : Array SourceConfig) (source : String) : Option Normalizer := do
  let s ← sources.find? (·.name == source)
  return (← kind? s.kind).normalize

/-- Tell the sources of these notifications that they were read (or unread), each its own way
    (`Kind.setRead`). What a source needs to be told is looked up now; the telling happens in the
    background, so a source that is slow or down holds up nothing here, and is logged. -/
def writeBackRead (sources : Array SourceConfig) (dbPath : System.FilePath) (db : Db.Conn)
    (ids : Array Int) (read : Bool) : IO Unit := do
  if ids.isEmpty then return
  let targets ← Db.readTargets db ids
  for source in sources do
    let ts := targets.filter (·.source == source.name)
    if ts.isEmpty then continue
    let some kind := kind? source.kind | continue
    discard <| IO.asTask (prio := .dedicated) do
      try kind.setRead source dbPath ts read
      catch e =>
        log source.name s!"could not mark {ts.size} {if read then "read" else "unread"} there: {e}"

end Angelia.Connector