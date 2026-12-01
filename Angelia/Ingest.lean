import Angelia.Db
import Angelia.Config
import Std.Data.HashMap

/-!
# Ingestion

The single path every event takes, whichever connector delivered it: store the raw event
(deduplicated on `(source, externalId)`), normalise it, write the notification, apply the rules.
Because the raw insert is idempotent, connectors are free to deliver at-least-once — a push path
and a backfill path overlapping is harmless.
-/

open Lean

namespace Angelia

/-- How one kind of source turns its raw payloads into notifications. Pure, so it can be replayed
    over the stored history and tested against recorded payloads. -/
abbrev Normalizer := Json → Except String NotificationData

/-- What changed: some notifications, or `none` for a change that may touch any of them. -/
abbrev Change := Option (Array Int)

/-- A sequence number and the most recent changes, so live clients (SSE) can tell something they
    may see happened without polling the database. -/
initialize changeLog : IO.Ref (Nat × Array (Nat × Change)) ← IO.mkRef (0, #[])

private def changeLogSize : Nat := 256

def bumpChanges (c : Change) : IO Unit := changeLog.modify fun (seq, log) =>
  let log := log.push (seq + 1, c)
  let log := if log.size > changeLogSize then log.extract (log.size - changeLogSize) log.size else log
  (seq + 1, log)

/-- The current sequence number and what changed after `seen`, merged. A client further behind
    than the log reaches gets `none`, i.e. "anything may have changed". -/
def changesSince (seen : Nat) : IO (Nat × Change) := do
  let (seq, log) ← changeLog.get
  let newer := log.filter (·.1 > seen)
  if newer.size < seq - seen then return (seq, none)
  return (seq, newer.foldl (fun acc (_, c) => do (← acc) ++ (← c)) (some #[]))

/-- Read changes made here and not yet passed on to their source, by notification, with the
    generation of the latest change: what syncing read state in leaves alone until they have
    landed, or the source's state from before them would undo them. -/
initialize pendingReads : IO.Ref (Nat × Std.HashMap Int Nat) ← IO.mkRef (0, {})

/-- The notifications with a read change on its way to their source. -/
def pendingReadIds : IO (Array Int) := return (← pendingReads.get).2.toArray.map (·.1)

/-- Note a read change on its way to the source; returns its generation. -/
def beginPendingReads (ids : Array Int) : IO Nat := pendingReads.modifyGet fun (g, m) =>
  (g + 1, (g + 1, ids.foldl (fun m i => m.insert i (g + 1)) m))

/-- It has landed (or been given up): drop what is still at this generation -- a later change
    to the same notification keeps its own. -/
def endPendingReads (ids : Array Int) (gen : Nat) : IO Unit := pendingReads.modify fun (g, m) =>
  (g, ids.foldl (fun m i => if m.get? i == some gen then m.erase i else m) m)

/-- The context a connector runs in. -/
structure ConnectorCtx where
  source : SourceConfig
  dbPath : System.FilePath
  /-- A connection owned by this connector's thread. -/
  db : Db.Conn
  normalize : Normalizer
  /-- Set when the server is shutting down. -/
  stop : IO.Ref Bool
  /-- Called with the notifications a rule marked read as they arrived, so the source is told
      too (`Connector.writeBackRead`); otherwise the next sync would mark them unread again. -/
  markedRead : Array Int → IO Unit := fun _ => pure ()

namespace ConnectorCtx

def name (c : ConnectorCtx) : String := c.source.name

/-- A copy of the context with its own database connection, for a worker on another thread. -/
def fork (c : ConnectorCtx) : IO ConnectorCtx := return { c with db := ← Db.connect c.dbPath }

def log (c : ConnectorCtx) (msg : String) : IO Unit := Angelia.log c.name msg

/-- Ingest a batch in one transaction. Returns how many events were new. A payload that fails to
    normalise is still stored raw (and logged), so fixing the normaliser and replaying recovers it.

    Everything slow -- normalising, sealing what is stored -- happens before the transaction,
    which only writes: it holds the database's one write lock, and every source and the API wait
    on it. What is already stored is not prepared at all. -/
def ingest (c : ConnectorCtx) (events : Array RawEvent) : IO Nat := do
  if events.isEmpty then return 0
  let now ← nowSeconds
  let rules ← Db.listRules c.db
  let mut prepared := #[]
  let mut known := #[]
  for ev in events do
    if ← Db.rawExists c.db c.name ev.externalId then
      known := known.push ev
      continue
    let raw ← Db.prepareRaw c.name ev
    let derived ← match c.normalize ev.payload with
      | .error e => pure (Except.error e)
      | .ok n =>
        let o := evaluate rules c.name n
        pure (.ok (n, o, ← Db.prepareNotification c.name ev.externalId n))
    prepared := prepared.push (ev, raw, derived)
  -- Refs are recorded for what is already stored too: one more place the message is.
  if prepared.isEmpty then
    if known.any (!·.refs.isEmpty) then
      Db.withTransaction c.db do
        for ev in known do Db.insertRefs c.db c.name ev.externalId ev.refs
    return 0
  let (fresh, ids, ruleRead) ← Db.withTransaction c.db do
    let mut fresh := 0
    let mut ids := #[]
    let mut ruleRead := #[]
    for ev in known do Db.insertRefs c.db c.name ev.externalId ev.refs
    for (ev, raw, derived) in prepared do
      Db.insertRefs c.db c.name ev.externalId ev.refs
      let some rawId ← Db.insertPrepared c.db c.name raw now | continue
      fresh := fresh + 1
      match derived with
      | .error e => c.log s!"cannot normalise {ev.externalId}: {e}"
      | .ok (n, o, pn) =>
        let id ← Db.upsertPrepared c.db rawId c.name pn now (n.read || o.markRead) o.archive
        Db.applyOutcomeLabels c.db id o
        ids := ids.push id
        if o.markRead && !n.read then ruleRead := ruleRead.push id
    return (fresh, ids, ruleRead)
  if fresh > 0 then
    Db.countEvents c.db c.name fresh
    bumpChanges (some ids)
  if !ruleRead.isEmpty then c.markedRead ruleRead
  return fresh

def getCursor (c : ConnectorCtx) (key : String) : IO (Option Json) := Db.getCursor c.db c.name key

def setCursor (c : ConnectorCtx) (key : String) (v : Json) : IO Unit := Db.setCursor c.db c.name key v

def health (c : ConnectorCtx) (state : String) (detail : Option String := none)
    (error : Option String := none) : IO Unit :=
  Db.reportHealth c.db c.name c.source.kind state detail error

def stopping (c : ConnectorCtx) : IO Bool := c.stop.get

/-- Sleep in small steps so a shutdown is noticed promptly. Returns `false` if stopping. -/
def sleep (c : ConnectorCtx) (seconds : Nat) : IO Bool := do
  for _ in [0:seconds] do
    if ← c.stopping then return false
    IO.sleep 1000
  return !(← c.stopping)

/-- Run `body` forever, restarting it after a failure with exponential backoff (capped at five
    minutes). A failure is recorded in the health table, which is how a broken connector becomes
    visible rather than merely quiet. -/
partial def supervise (c : ConnectorCtx) (body : IO Unit) : IO Unit := do
  let rec loop (backoff : Nat) : IO Unit := do
    if ← c.stopping then return
    let started ← IO.monoMsNow
    try
      body
    catch e =>
      c.log s!"error: {e}"
      try c.health "error" none (some (toString e)) catch _ => pure ()
    -- A run that lasted a while was healthy; start the backoff over.
    let ranFor := (← IO.monoMsNow) - started
    let backoff := if ranFor > 120000 then 5 else backoff
    if ← c.sleep backoff then loop (min (backoff * 2) 300)
  loop 5

end ConnectorCtx

/-- Re-derive every notification from its raw event with the current normalisers. User state
    (read/archived/starred, manual labels) is kept. Returns `(replayed, failed)`.

    A page of events at a time: each decrypted and normalised on its own -- it can be a whole
    message -- and then the page written in one short transaction, so the sources and the API
    go on writing meanwhile. A replay cut short is simply run again. -/
def replay (db : Db.Conn) (normalizerFor : String → Option Normalizer) (source : Option String) :
    IO (Nat × Nat) := do
  let mut ok := 0
  let mut failed := 0
  let mut after := 0
  repeat
    let page ← Db.rawEventIds db source after 200
    let mut prepared := #[]
    for id in page do
      let some (rawId, src, externalId, receivedAt, payload) ← Db.rawEvent db id | continue
      let some normalize := normalizerFor src | failed := failed + 1; continue
      match normalize payload with
      | .ok n =>
        let pn ← Db.prepareNotification src externalId n
        prepared := prepared.push (rawId, src, receivedAt, n.read, pn)
      | .error e =>
        log "replay" s!"{src}/{externalId}: {e}"
        failed := failed + 1
    Db.withTransaction db do
      for (rawId, src, receivedAt, read, pn) in prepared do
        discard <| Db.upsertPrepared db rawId src pn receivedAt read false
    ok := ok + prepared.size
    let some last := page.back? | break
    after := last
  return (ok, failed)

end Angelia
