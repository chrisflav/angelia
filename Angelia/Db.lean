import SQLite
import Std.Sync.Mutex
import Angelia.Model
import Angelia.Rules
import Angelia.Search
import Angelia.Util
import Angelia.Vault
import Angelia.SecondFactor

/-!
# Storage

SQLite via `leansqlite`. `raw_event` is append-only and is the source of truth; `notification` is
derived from it (one row per raw event) and carries the user's state on top. Each connector thread
opens its own connection; WAL journalling and a busy timeout let them write alongside the server.

Notification content and raw payloads are stored encrypted, and external ids and thread keys as
keyed hashes (see `Angelia.Vault`), so everything here but the keyring needs the server unlocked.
Text search therefore runs on an index of keyed hashes of the words (see `Angelia.Search`), and
checks the candidates it finds on their decrypted text.
-/

open Lean

namespace Angelia.Db

abbrev Conn := SQLite

def schemaSql : String := "
  CREATE TABLE IF NOT EXISTS raw_event (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    received_at INTEGER NOT NULL,
    -- The sealed external id and payload, as JSON.
    payload BLOB NOT NULL,
    UNIQUE (source, external_id)
  );

  CREATE TABLE IF NOT EXISTS notification (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    raw_id INTEGER NOT NULL UNIQUE REFERENCES raw_event(id) ON DELETE CASCADE,
    source TEXT NOT NULL,
    external_id TEXT NOT NULL,
    kind TEXT NOT NULL,
    thread_key TEXT,
    -- Sealed JSON of the external id and the derived fields: author, title, body, url, ...
    content BLOB NOT NULL,
    sent_at INTEGER,
    received_at INTEGER NOT NULL,
    read INTEGER NOT NULL DEFAULT 0,
    archived INTEGER NOT NULL DEFAULT 0,
    starred INTEGER NOT NULL DEFAULT 0,
    -- Sent rather than received; derived, like `kind`.
    outgoing INTEGER NOT NULL DEFAULT 0,
    UNIQUE (source, external_id)
  );
  CREATE INDEX IF NOT EXISTS notification_order ON notification (archived, received_at DESC);
  CREATE INDEX IF NOT EXISTS notification_thread ON notification (source, thread_key);
  -- Every column a list filters and sorts on, so choosing a page never reads the rows: their
  -- sealed content comes before these columns, and reading past a large one means reading it.
  CREATE INDEX IF NOT EXISTS notification_list ON notification
    (archived, outgoing, read, starred, source, thread_key, sent_at, received_at, kind);
  -- Whether, and when, a thread was answered (`answeredSql`): its outgoing messages' times,
  -- found without reading a row.
  CREATE INDEX IF NOT EXISTS notification_answer ON notification
    (source, thread_key, outgoing, sent_at, received_at);

  -- The search index (see `Angelia.Search`): for each keyed hash of a word or prefix, the
  -- notifications that have it, in blocks of ids (`searchBlock`): `ids` holds each one's id
  -- within the block, two bytes big-endian, in no order. A row per notification and term would
  -- take eight times the space of the notifications themselves.
  CREATE TABLE IF NOT EXISTS search_block (
    term INTEGER NOT NULL,
    block INTEGER NOT NULL,
    ids BLOB NOT NULL,
    PRIMARY KEY (term, block)
  ) WITHOUT ROWID;
  -- The notifications indexed, and by which `Search.version`. One without an entry is not yet
  -- indexed, and a search checks it on its text. Ids are never reused (AUTOINCREMENT), so what
  -- the index still says of a deleted notification is never found, and what it says of the
  -- words a notification had before a replay is ruled out on its text.
  CREATE TABLE IF NOT EXISTS search_doc (
    notification_id INTEGER PRIMARY KEY,
    version INTEGER NOT NULL
  );
  CREATE TRIGGER IF NOT EXISTS notification_unindex AFTER DELETE ON notification BEGIN
    DELETE FROM search_doc WHERE notification_id = old.id;
  END;

  CREATE TABLE IF NOT EXISTS label (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL UNIQUE,
    color TEXT NOT NULL DEFAULT '#6b7280'
  );

  -- `rule_id` is NULL for labels set by hand; a rule re-run replaces only the others.
  CREATE TABLE IF NOT EXISTS notification_label (
    notification_id INTEGER NOT NULL REFERENCES notification(id) ON DELETE CASCADE,
    label_id INTEGER NOT NULL REFERENCES label(id) ON DELETE CASCADE,
    rule_id INTEGER REFERENCES rule(id) ON DELETE CASCADE,
    PRIMARY KEY (notification_id, label_id)
  );
  CREATE INDEX IF NOT EXISTS notification_label_label ON notification_label (label_id);

  CREATE TABLE IF NOT EXISTS rule (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    spec TEXT NOT NULL
  );

  CREATE TABLE IF NOT EXISTS view (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    query TEXT NOT NULL
  );

  -- A connector's durable sync position, opaque JSON owned by the connector.
  CREATE TABLE IF NOT EXISTS cursor (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (source, key)
  );

  CREATE TABLE IF NOT EXISTS health (
    source TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    state TEXT NOT NULL,
    detail TEXT,
    last_ok INTEGER,
    last_error TEXT,
    last_error_at INTEGER,
    events INTEGER NOT NULL DEFAULT 0
  );

  CREATE TABLE IF NOT EXISTS session (
    token_hash TEXT PRIMARY KEY,
    created_at INTEGER NOT NULL,
    last_seen INTEGER NOT NULL
  );

  -- Long-lived bearer tokens for non-browser clients. Only the hash is stored.
  CREATE TABLE IF NOT EXISTS api_token (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    token_hash TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL,
    last_used INTEGER,
    scope TEXT NOT NULL DEFAULT '{}'
  );

  -- Credentials a connector maintains itself, such as a rotated OAuth refresh token. Sealed.
  CREATE TABLE IF NOT EXISTS secret (
    source TEXT NOT NULL,
    key TEXT NOT NULL,
    value BLOB NOT NULL,
    PRIMARY KEY (source, key)
  );

  -- What a sign-in needs besides the password. A security key's public key is not secret; an
  -- authenticator app's shared secret is, and is sealed. `handle` is the WebAuthn credential id,
  -- or a random id for an app.
  CREATE TABLE IF NOT EXISTS second_factor (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    handle TEXT NOT NULL UNIQUE,
    public_key BLOB,
    sign_count INTEGER NOT NULL DEFAULT 0,
    secret BLOB,
    last_step INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    last_used INTEGER
  );

  -- The other names a source knows an event by (`RawEvent.refs`), such as an IMAP message's UID
  -- in each folder it is in, for syncing read state. `external_id` is the keyed hash, as in
  -- `raw_event`; a ref says no more than where a message is.
  CREATE TABLE IF NOT EXISTS ref (
    source TEXT NOT NULL,
    ref TEXT NOT NULL,
    external_id TEXT NOT NULL,
    PRIMARY KEY (source, ref)
  );
  CREATE INDEX IF NOT EXISTS ref_event ON ref (source, external_id);

  -- Drafts stored in a source through the API (`/api/sources/<name>/drafts`): what it lists, and
  -- the only drafts it deletes. Sealed: the Message-ID and folder they are found by, and what
  -- was written (recipients, subject, the notification answered). `token_id` is the API token
  -- that stored one (NULL: a logged-in session); a token lists and deletes only its own.
  CREATE TABLE IF NOT EXISTS api_draft (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    token_id INTEGER,
    created_at INTEGER NOT NULL,
    content BLOB NOT NULL
  );
  CREATE INDEX IF NOT EXISTS api_draft_source ON api_draft (source);

  -- Messages being written (`/api/drafts`), saved as they are typed. Sealed: all of what was
  -- written (a `ComposeDraft`). `source` (which may change while writing a new message) and
  -- `token_id` (as in `api_draft`) are plain, for who may see one; so are `client_key`, a random
  -- key the web interface gives a draft so that saving it twice cannot make two, and `client_rev`,
  -- its count of saves under that key, so that an older save arriving late is not kept.
  CREATE TABLE IF NOT EXISTS compose_draft (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source TEXT NOT NULL,
    token_id INTEGER,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    client_key TEXT,
    client_rev INTEGER NOT NULL DEFAULT 0,
    content BLOB NOT NULL
  );
  CREATE INDEX IF NOT EXISTS compose_draft_key ON compose_draft (client_key);

  -- Small facts about the database itself, such as which normalisers derived its notifications.
  CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
  );

  -- The data key, wrapped under the configured unlock key, so the server unlocks at start.
  CREATE TABLE IF NOT EXISTS unlock_key (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    wrapped BLOB NOT NULL
  );

  -- The data key, wrapped under a key derived from the login password.
  CREATE TABLE IF NOT EXISTS keyring (
    id INTEGER PRIMARY KEY CHECK (id = 1),
    salt BLOB NOT NULL,
    iterations INTEGER NOT NULL,
    wrapped BLOB NOT NULL
  );
"

/-- Bumped when the schema changes. Version 2 is the first with encrypted content, which earlier
    ones cannot be migrated to; version 3 adds `notification.outgoing`, version 4 the search
    index (filled in the background once unlocked, see `indexPending`) and `kind` in
    `notification_list`. -/
def schemaVersion : Int64 := 4

def connect (path : System.FilePath) : IO Conn := do
  -- Long enough to outlast any one transaction (see `withTransaction`), which a single write
  -- outside one, such as a cursor or a health row, may have to wait for.
  let db ← SQLite.openWith path .readWriteCreate (busyTimeoutMs := 120000)
  db.exec "PRAGMA foreign_keys = ON"
  db.exec "PRAGMA journal_mode = WAL"
  -- Overwrite deleted content instead of leaving it in free pages.
  db.exec "PRAGMA secure_delete = ON"
  pure db

def migrate (db : Conn) : IO Unit := do
  let version ← (← db query!"PRAGMA user_version" as Int64).toArray
  let tables ← (← db query!"SELECT count(*) FROM sqlite_master WHERE name = 'notification'"
    as Int64).toArray
  if tables[0]! != 0 && version[0]! == 2 then
    db.exec "ALTER TABLE notification ADD COLUMN outgoing INTEGER NOT NULL DEFAULT 0"
  if tables[0]! != 0 && (version[0]! == 2 || version[0]! == 3) then
    -- Made again below, with `kind`.
    db.exec "DROP INDEX IF EXISTS notification_list"
  else if tables[0]! != 0 && version[0]! != schemaVersion then
    throw (IO.userError "the database was created by an earlier, unencrypted version of angelia; \
      move it away and let the sources fetch again")
  -- `compose_draft` as first made, before `client_key` and `client_rev`.
  let composeKey ← (← db query!"SELECT count(*) FROM pragma_table_info('compose_draft')
    WHERE name = 'client_key'" as Int64).toArray
  let composeTable ← (← db query!"SELECT count(*) FROM sqlite_master WHERE name = 'compose_draft'"
    as Int64).toArray
  if composeTable[0]! != 0 && composeKey[0]! == 0 then
    db.exec "ALTER TABLE compose_draft ADD COLUMN client_key TEXT"
    db.exec "ALTER TABLE compose_draft ADD COLUMN client_rev INTEGER NOT NULL DEFAULT 0"
  db.exec schemaSql
  db.exec s!"PRAGMA user_version = {schemaVersion}"

/-- Held for the length of every write transaction in this process. Every writer is in this process,
    one connection per thread, and a transaction can take seconds -- a batch of whole messages
    encrypted, a page of a replay -- so several waiting on SQLite's busy timeout at once, as on
    the first start with many folders to sync, would see `database is locked`. Waiting here
    instead, they take turns. -/
initialize writeLock : Std.Mutex Unit ← Std.Mutex.new ()

/-- Run `act` as one write transaction. Not to be nested: the lock is not reentrant. -/
def withTransaction (db : Conn) (act : IO α) : IO α :=
  writeLock.atomically do
    db.exec "BEGIN IMMEDIATE"
    try
      let r ← act
      db.exec "COMMIT"
      pure r
    catch e =>
      try db.exec "ROLLBACK" catch _ => pure ()
      throw e

private def i64 (n : Int) : Int64 := Int64.ofInt n

/-! ## Raw events and notifications -/

/-- A raw event ready to store: its keyed id and sealed payload. Sealing a whole message takes
    seconds, so it is done before the write transaction (`insertPrepared`), not in it. -/
structure PreparedRaw where
  kid : String
  payload : ByteArray

def prepareRaw (source : String) (ev : RawEvent) : IO PreparedRaw := do
  let k ← Vault.keys
  let kid := Vault.keyedId k source ev.externalId
  let payload ← Vault.seal k s!"raw\x00{source}\x00{kid}"
    (Json.mkObj [("externalId", ev.externalId), ("payload", ev.payload)]).compress
  return { kid, payload }

/-- Store a prepared raw event unless one with the same `(source, externalId)` exists. Returns its
    id when it was new. -/
def insertPrepared (db : Conn) (source : String) (p : PreparedRaw) (now : Int) :
    IO (Option Int) := do
  let rows ← (← db query!"INSERT INTO raw_event (source, external_id, received_at, payload)
    VALUES ({source}, {p.kid}, {i64 now}, {p.payload})
    ON CONFLICT (source, external_id) DO NOTHING RETURNING id" as Int64).toArray
  pure (rows[0]?.map (·.toInt))

/-- Store a raw event unless one with the same `(source, externalId)` exists. Returns its id when
    it was new. -/
def insertRaw (db : Conn) (source : String) (ev : RawEvent) (now : Int) : IO (Option Int) := do
  insertPrepared db source (← prepareRaw source ev) now

/-- The notification derived from the raw event `(source, externalId)`, if there is one: what a
    message just sent became, also when syncing stored it first. -/
def notificationIdOf (db : Conn) (source externalId : String) : IO (Option Int) := do
  let kid := Vault.keyedId (← Vault.keys) source externalId
  let rows ← (← db query!"SELECT id FROM notification WHERE source = {source}
    AND external_id = {kid}" as Int64).toArray
  return rows[0]?.map (·.toInt)

/-! ## Read state, kept in step with the sources

Reading a notification here marks it read where it came from, and the other way round. Each
source says what it knows a message by: Zulip a message id (the external id), GitHub a thread
(the thread key), IMAP a UID in each folder (a ref). -/

/-- Record the refs of an event (`RawEvent.refs`), also for one already stored: the same message
    found in a second folder is one more place to keep its read state in step with. -/
def insertRefs (db : Conn) (source externalId : String) (refs : Array String) : IO Unit := do
  if refs.isEmpty then return
  let kid := Vault.keyedId (← Vault.keys) source externalId
  for r in refs do
    db exec!"INSERT INTO ref (source, ref, external_id) VALUES ({source}, {r}, {kid})
      ON CONFLICT (source, ref) DO UPDATE SET external_id = excluded.external_id"

/-- Set `read` on the notifications of `source` known by one of `refs`, where it differs.
    Returns the ids changed. -/
def setReadByRefs (db : Conn) (source : String) (refs : Array String) (read : Bool)
    (except : Array Int := #[]) : IO (Array Int) := do
  if refs.isEmpty then return #[]
  let list := (toJson refs).compress
  let ex := (toJson except).compress
  let rows ← (← db query!"UPDATE notification SET read = {read}
    WHERE source = {source} AND read != {read} AND outgoing = 0
      AND id NOT IN (SELECT value FROM json_each({ex}))
      AND external_id IN (SELECT external_id FROM ref
      WHERE source = {source} AND ref IN (SELECT value FROM json_each({list})))
    RETURNING id" as Int64).toArray
  return rows.map (·.toInt)

/-- Which of these refs of `source` are recorded: where messages already stored are. -/
def knownRefs (db : Conn) (source : String) (refs : Array String) : IO (Array String) := do
  if refs.isEmpty then return #[]
  let list := (toJson refs).compress
  (← db query!"SELECT ref FROM ref WHERE source = {source}
    AND ref IN (SELECT value FROM json_each({list}))" as String).toArray

/-- Those of `refs` whose notification is read here. -/
def refsRead (db : Conn) (source : String) (refs : Array String) : IO (Array String) := do
  if refs.isEmpty then return #[]
  let list := (toJson refs).compress
  (← db query!"SELECT r.ref FROM ref r JOIN notification n
      ON n.source = r.source AND n.external_id = r.external_id
    WHERE r.source = {source} AND n.read = 1 AND r.ref IN (SELECT value FROM json_each({list}))"
    as String).toArray

/-- Set `read` on the notifications of `source` derived from these external ids, where it
    differs. Returns the ids changed. -/
def setReadByExternalIds (db : Conn) (source : String) (externalIds : Array String)
    (read : Bool) (except : Array Int := #[]) : IO (Array Int) := do
  if externalIds.isEmpty then return #[]
  let k ← Vault.keys
  let list := (toJson (externalIds.map (Vault.keyedId k source))).compress
  let ex := (toJson except).compress
  let rows ← (← db query!"UPDATE notification SET read = {read}
    WHERE source = {source} AND read != {read} AND outgoing = 0
      AND id NOT IN (SELECT value FROM json_each({ex}))
      AND external_id IN (SELECT value FROM json_each({list}))
    RETURNING id" as Int64).toArray
  return rows.map (·.toInt)

/-- Make a source's read state the source's own: unread exactly the notifications derived from
    `unread` (external ids), read every other one -- for a source that can say everything it
    holds unread (Zulip, on connecting). Sent ones are read anyway. Returns the ids changed. -/
def reconcileRead (db : Conn) (source : String) (unread : Array String)
    (except : Array Int := #[]) : IO (Array Int) := do
  let k ← Vault.keys
  let list := (toJson (unread.map (Vault.keyedId k source))).compress
  let ex := (toJson except).compress
  let rows ← (← db query!"UPDATE notification
    SET read = CASE WHEN external_id IN (SELECT value FROM json_each({list})) THEN 0 ELSE 1 END
    WHERE source = {source} AND outgoing = 0 AND id NOT IN (SELECT value FROM json_each({ex}))
      AND read != CASE WHEN external_id IN (SELECT value FROM json_each({list})) THEN 0 ELSE 1 END
    RETURNING id" as Int64).toArray
  return rows.map (·.toInt)

/-- Mark read the unread notifications of `source` in these threads (thread keys): for a source
    whose threads are read as a whole (GitHub). Returns the ids changed. -/
def markThreadsRead (db : Conn) (source : String) (threads : Array String)
    (except : Array Int := #[]) : IO (Array Int) := do
  if threads.isEmpty then return #[]
  let k ← Vault.keys
  let list := (toJson (threads.map (Vault.keyedId k source))).compress
  let ex := (toJson except).compress
  let rows ← (← db query!"UPDATE notification SET read = 1
    WHERE source = {source} AND read = 0 AND outgoing = 0
      AND thread_key IN (SELECT value FROM json_each({list}))
      AND id NOT IN (SELECT value FROM json_each({ex}))
    RETURNING id" as Int64).toArray
  return rows.map (·.toInt)

/-- The read flags of these notifications, as they are now. -/
def readStates (db : Conn) (ids : Array Int) : IO (Array (Int × Bool)) := do
  let list := (toJson ids).compress
  let rows ← (← db query!"SELECT id, read FROM notification
    WHERE id IN (SELECT value FROM json_each({list}))" as (Int64 × Bool)).toArray
  return rows.map fun (i, r) => (i.toInt, r)

/-- Whether a raw event is already stored. Lets a connector skip enriching events it has. -/
def rawExists (db : Conn) (source externalId : String) : IO Bool := do
  let kid := Vault.keyedId (← Vault.keys) source externalId
  let rows ← (← db query!"SELECT 1 FROM raw_event WHERE source = {source}
    AND external_id = {kid}" as Int64).toArray
  pure !rows.isEmpty

private def contentAad (source kid : String) : String := s!"notification\x00{source}\x00{kid}"

/-- A notification ready to store: its derived columns, the content sealed (see `PreparedRaw`). -/
structure PreparedNotification where
  kid : String
  kind : String
  threadKey : Option String
  content : ByteArray
  sentAt : Option Int64
  outgoing : Bool
  /-- What it is found by (`Search.indexTerms`). -/
  terms : Array Int64

/-- The words of each field a search looks in. -/
def searchFields (n : NotificationData) : Array (Array String) :=
  #[Search.words n.title, Search.words n.author, Search.words n.body] ++
    n.attachments.map (Search.words ·.name)

def prepareNotification (source externalId : String) (n : NotificationData) :
    IO PreparedNotification := do
  let k ← Vault.keys
  let kid := Vault.keyedId k source externalId
  let content ← Vault.seal k (contentAad source kid) (Json.mkObj [("externalId", externalId),
    ("author", n.author), ("title", n.title), ("body", n.body), ("url", toJson n.url),
    ("threadKey", toJson n.threadKey), ("attachments", toJson n.attachments),
    ("outgoing", n.outgoing), ("recipients", n.recipients)]).compress
  return { kid, kind := n.kind, threadKey := n.threadKey.map (Vault.keyedId k source), content
           sentAt := n.sentAt.map i64, outgoing := n.outgoing
           terms := Search.indexTerms k.search (searchFields n) }

/-- How many notification ids share a row of `search_block`. -/
def searchBlock : Nat := 1024

private def searchEntry (id : Int) : ByteArray :=
  let r := id.toNat % searchBlock
  ByteArray.mk #[(r / 256).toUInt8, (r % 256).toUInt8]

/-- The ids in a row of `search_block`. -/
private def searchIds (block : Int64) (ids : ByteArray) : Array Nat :=
  (Array.range (ids.size / 2)).map fun i =>
    block.toInt.toNat * searchBlock + ids[2 * i]!.toNat * 256 + ids[2 * i + 1]!.toNat

private def markIndexed (db : Conn) (id : Int) : IO Unit :=
  db exec!"INSERT INTO search_doc (notification_id, version) VALUES ({i64 id}, {Search.version})
    ON CONFLICT (notification_id) DO UPDATE SET version = excluded.version"

/-- Record what a notification is found by. Terms it no longer has (after a replay) stay, and
    are ruled out on its text; terms it had already are not added again. -/
private def writeTerms (db : Conn) (id : Int) (terms : Array Int64) : IO Unit := do
  let block := Int64.ofNat (id.toNat / searchBlock)
  let entry := searchEntry id
  let known := !(← (← db query!"SELECT 1 FROM search_doc WHERE notification_id = {i64 id}"
    as Int64).toArray).isEmpty
  let terms ← if !known then pure terms else terms.filterM fun t => do
    let rows ← (← db query!"SELECT ids FROM search_block WHERE term = {t} AND block = {block}"
      as ByteArray).toArray
    return !(rows.any fun ids => (searchIds block ids).contains id.toNat)
  let list := (toJson (terms.map (·.toInt))).compress
  db exec!"INSERT INTO search_block (term, block, ids)
    SELECT value, {block}, {entry} FROM json_each({list}) WHERE true
    ON CONFLICT (term, block) DO UPDATE SET ids = ids || excluded.ids"
  markIndexed db id

/-- Record notifications never indexed before, together: each row of `search_block` they add to
    is written once, rather than once for each of them. -/
private def writeNewTerms (db : Conn) (docs : Array (Int × Array Int64)) : IO Unit := do
  let mut rows : Std.HashMap (Int64 × Int64) ByteArray := {}
  for (id, terms) in docs do
    let block := Int64.ofNat (id.toNat / searchBlock)
    for t in terms do
      rows := rows.alter (t, block) fun e => some ((e.getD .empty) ++ searchEntry id)
  for ((t, block), entries) in rows do
    db exec!"INSERT INTO search_block (term, block, ids) VALUES ({t}, {block}, {entries})
      ON CONFLICT (term, block) DO UPDATE SET ids = ids || excluded.ids"
  for (id, _) in docs do markIndexed db id

/-- Record what these notifications are found by (`PreparedNotification.terms`): those indexed
    before one by one, the others together (`writeNewTerms`). In a write transaction, as part of
    the one storing them. -/
def writeIndex (db : Conn) (docs : Array (Int × Array Int64)) : IO Unit := do
  let mut new := #[]
  for (id, terms) in docs do
    let known := !(← (← db query!"SELECT 1 FROM search_doc WHERE notification_id = {i64 id}"
      as Int64).toArray).isEmpty
    if known then writeTerms db id terms else new := new.push (id, terms)
  writeNewTerms db new

/-- The notifications indexed under every one of `terms`. -/
private def searchCandidates (db : Conn) (terms : Array Int64) : IO (Array Nat) := do
  let mut out : Option (Std.HashSet Nat) := none
  for t in terms do
    let rows ← (← db query!"SELECT block, ids FROM search_block WHERE term = {t}"
      as (Int64 × ByteArray)).toArray
    let mut hits : Std.HashSet Nat := {}
    for (b, ids) in rows do
      for i in searchIds b ids do
        if out.all (·.contains i) then hits := hits.insert i
    out := some hits
    if hits.isEmpty then break
  return (out.getD {}).toArray.qsort (· < ·)

/-- Insert a prepared notification derived from raw event `rawId`, or refresh its derived
    columns if it exists (a replay), leaving the user's read/archived/starred state alone. With
    `index := false` the caller indexes it (`writeIndex`), with others stored alongside. -/
def upsertPrepared (db : Conn) (rawId : Int) (source : String) (p : PreparedNotification)
    (receivedAt : Int) (read archived : Bool) (index := true) : IO Int := do
  let rows ← (← db query!"INSERT INTO notification
      (raw_id, source, external_id, kind, thread_key, content, sent_at, received_at, read, archived,
       outgoing)
    VALUES ({i64 rawId}, {source}, {p.kid}, {p.kind}, {p.threadKey}, {p.content}, {p.sentAt},
       {i64 receivedAt}, {read}, {archived}, {p.outgoing})
    ON CONFLICT (raw_id) DO UPDATE SET kind = excluded.kind, thread_key = excluded.thread_key,
       content = excluded.content, sent_at = excluded.sent_at, outgoing = excluded.outgoing
    RETURNING id" as Int64).toArray
  let id := rows[0]!.toInt
  if index then writeIndex db #[(id, p.terms)]
  pure id

/-- Insert the notification derived from raw event `rawId`, or refresh its derived columns if it
    exists (a replay), leaving the user's read/archived/starred state alone. -/
def upsertNotification (db : Conn) (rawId : Int) (source externalId : String)
    (n : NotificationData) (receivedAt : Int) (read archived : Bool) : IO Int := do
  upsertPrepared db rawId source (← prepareNotification source externalId n) receivedAt read archived

private def openRaw (k : Vault.Keys) (source kid : String) (payload : ByteArray) :
    IO (String × Json) := do
  let j ← IO.ofExcept (Json.parse (← Vault.open k s!"raw\x00{source}\x00{kid}" payload))
  return (← IO.ofExcept (j.getObjValAs? String "externalId"),
    (j.getObjVal? "payload").toOption.getD .null)

/-- The ids of the raw events of a source (or of all sources) after id `after`, oldest first, at
    most `limit`. Replay pages through ids and reads the events one by one (`rawEvent`), since an
    event can be a whole message with its attachments. -/
def rawEventIds (db : Conn) (source : Option String) (after : Int) (limit : Nat) :
    IO (Array Int) := do
  let rows ← (← db query!"SELECT id FROM raw_event
    WHERE ({source} IS NULL OR source = {source}) AND id > {i64 after} ORDER BY id
    LIMIT {Int64.ofNat limit}" as Int64).toArray
  return rows.map (·.toInt)

/-- A raw event, decrypted: `(id, source, externalId, receivedAt, payload)`. -/
def rawEvent (db : Conn) (id : Int) : IO (Option (Int × String × String × Int × Json)) := do
  let k ← Vault.keys
  let rows ← (← db query!"SELECT id, source, external_id, received_at, payload FROM raw_event
    WHERE id = {i64 id}" as (Int64 × String × String × Int64 × ByteArray)).toArray
  rows[0]?.mapM fun (a, src, kid, d, payload) => do
    let (externalId, p) ← openRaw k src kid payload
    return (a.toInt, src, externalId, d.toInt, p)

private structure NotificationRow where
  id : Int64
  source : String
  keyedId : String
  kind : String
  threadKey : Option String
  content : ByteArray
  sentAt : Option Int64
  receivedAt : Int64
  read : Bool
  archived : Bool
  starred : Bool
  labels : Option String
  time : Int64
  /-- When its thread was last answered: the time of the thread's latest outgoing message. -/
  lastOutgoing : Option Int64
deriving SQLite.Row, Inhabited

/-- The decrypted content: the external id and the normalised fields, with the thread key in the
    clear (which rules match on). -/
private def NotificationRow.decrypt (k : Vault.Keys) (r : NotificationRow) :
    IO (String × NotificationData) := do
  let j ← IO.ofExcept (Json.parse (← Vault.open k (contentAad r.source r.keyedId) r.content))
  let str (f : String) := (j.getObjValAs? String f).toOption
  return ((str "externalId").getD "",
    { kind := r.kind, threadKey := str "threadKey", author := (str "author").getD ""
      title := (str "title").getD "", body := (str "body").getD "", url := str "url"
      sentAt := r.sentAt.map (·.toInt), read := r.read
      attachments := (j.getObjValAs? (Array Attachment) "attachments").toOption.getD #[]
      outgoing := (j.getObjValAs? Bool "outgoing").toOption.getD false
      recipients := (str "recipients").getD "" })

/-- The time a notification is shown by, whatever the list's sort: when it was sent, unless
    that is unknown or later than its arrival. What answers are compared with. -/
def shownTime (sentAt : Option Int) (receivedAt : Int) : Int :=
  match sentAt with
  | some t => if t > receivedAt then receivedAt else t
  | none => receivedAt

/-- Whether a message was answered: something was sent in its thread at or after it, given the
    time of the thread's latest outgoing message. So in a thread answered and then written to
    again, the newer messages are unanswered and the older ones answered. -/
def answeredAt (sentAt : Option Int) (receivedAt : Int) (lastOutgoing : Option Int) : Bool :=
  match lastOutgoing with
  | some t => t ≥ shownTime sentAt receivedAt
  | none => false

/-- As the API shows it. The thread key is the keyed hash, which groups just as well. -/
private def NotificationRow.toNotification (k : Vault.Keys) (r : NotificationRow) :
    IO Notification := do
  let (externalId, data) ← r.decrypt k
  return { id := r.id.toInt, source := r.source, externalId
           data := { data with threadKey := r.threadKey }
           receivedAt := r.receivedAt.toInt, read := r.read, archived := r.archived
           starred := r.starred
           labels := ((r.labels.getD "").splitOn ",").filterMap String.toInt? |>.toArray
           time := r.time.toInt
           lastOutgoingAt := r.lastOutgoing.map (·.toInt)
           -- What was sent is not itself waiting for an answer.
           answered := if data.outgoing then none
             else some (answeredAt (r.sentAt.map (·.toInt)) r.receivedAt.toInt
               (r.lastOutgoing.map (·.toInt))) }

/-- A notification list query. `none` means "don't filter on this". -/
structure Filter where
  /-- A text search (see `Angelia.Search`). -/
  q : Option Search.Query := none
  source : Option String := none
  /-- Only of this kind (`mail`, `message`, `PullRequest`, …). -/
  kind : Option String := none
  /-- Only by an author whose name or address has these words, in the query syntax. -/
  author : Option Search.Query := none
  /-- Only from this time on (Unix seconds, by the time shown: see `Notification.time`). -/
  since : Option Int := none
  /-- Only from before this time. -/
  «until» : Option Int := none
  label : Option Int := none
  /-- `inbox` (not archived, not sent), `unread`, `sent`, `archived`, `starred`, or `all`. -/
  state : String := "inbox"
  /-- `in` (received only), `out` (sent only), or `all`; `none` leaves it to `state`. -/
  direction : Option String := none
  /-- Only received messages not answered (`answeredAt`), from sources other than these: the
      ones that cannot tell (they do not store what is sent, `Connector.Kind.outgoing`). -/
  unanswered : Bool := false
  unknownAnswers : Array String := #[]
  thread : Option String := none
  /-- `newest` (by the time it was sent), `oldest`, or `arrived` (newest by when it arrived). -/
  sort : String := "newest"
  /-- Keyset pagination: only rows after this `(time, id)` in the sort order. -/
  before : Option (Int × Int) := none
  limit : Nat := 100
  /-- Bodies cut to `previewChars`, for a list that shows a line of each and fetches the one
      opened whole. A text search still matches on the whole body. -/
  preview : Bool := false
deriving Inhabited

/-- Whether every notification is in the search index, as it is once `indexPending` has run:
    each one stored since is indexed as it is stored. Until then a search also checks those not
    yet indexed, on their text. -/
initialize indexComplete : IO.Ref Bool ← IO.mkRef false

/-- The scope's time limit as an SQL argument, evaluated now: a window moves with the clock. -/
private def scopeMinTime (scope : Scope) : IO (Option Int64) := do
  return (scope.minTime (← nowSeconds)).map Int64.ofInt

/-- One page of a notification query, in the filter's sort order. With `candidates` (a JSON
    array of ids), only those, and those not yet indexed: the candidates of a text search, which
    `listNotifications` checks on their text.

    In two steps, in one statement: the page is chosen sorting only ids and times, and only its
    rows are then read whole. Sorting the rows themselves -- every notification's sealed content
    carried through the sort to keep a hundred -- took seconds once the mailboxes were in. -/
private def queryPage (db : Conn) (scope : Scope) (f : Filter) (candidates : Option String)
    (limit : Nat) : IO (Array NotificationRow) := do
  let (srcs, lbls) := scope.sqlArgs
  let pending := !(← indexComplete.get)
  let since := f.since.map i64
  let «until» := f.until.map i64
  let minT ← scopeMinTime scope
  let label := f.label.map i64
  let bt := f.before.map (i64 ·.1)
  let bid := f.before.map (i64 ·.2)
  let limit : Int64 := Int64.ofNat limit
  let unknown := (toJson f.unknownAnswers).compress
  (← db query!"SELECT n.id, n.source, n.external_id, n.kind, n.thread_key,
      n.content, n.sent_at, n.received_at, n.read, n.archived, n.starred,
      (SELECT group_concat(label_id) FROM notification_label WHERE notification_id = n.id),
      page.t, (SELECT max(CASE WHEN o.sent_at IS NULL OR o.sent_at > o.received_at THEN o.received_at
        ELSE o.sent_at END) FROM notification o
        WHERE o.source = n.source AND o.thread_key = n.thread_key AND o.outgoing = 1
          AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label ol
            WHERE ol.notification_id = o.id AND ol.label_id IN (SELECT value FROM json_each({lbls}))))
          AND ({minT} IS NULL OR (CASE WHEN o.sent_at IS NULL OR o.sent_at > o.received_at
            THEN o.received_at ELSE o.sent_at END) >= {minT}))
    FROM (SELECT id, t FROM (SELECT n.id,
      CASE WHEN {f.sort} = 'arrived' OR n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END AS t
    FROM notification n
    WHERE ({f.source} IS NULL OR n.source = {f.source})
      AND ({f.kind} IS NULL OR n.kind = {f.kind})
      AND ({f.thread} IS NULL OR n.thread_key = {f.thread})
      AND ({since} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {since})
      AND ({«until»} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) < {«until»})
      -- The `+` keeps SQLite scanning `notification_list` for the rest of the filter and the
      -- order, rather than reading each candidate's row (and its sealed content) by id.
      AND ({candidates} IS NULL OR +n.id IN (SELECT value FROM json_each({candidates}))
          OR ({pending} AND NOT EXISTS (SELECT 1 FROM search_doc d
            WHERE d.notification_id = n.id AND d.version = {Search.version})))
      AND ({label} IS NULL OR EXISTS (SELECT 1 FROM notification_label l
            WHERE l.notification_id = n.id AND l.label_id = {label}))
      AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
      AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT})
      AND CASE {f.state}
        WHEN 'inbox' THEN n.archived = 0 AND n.outgoing = 0
        WHEN 'unread' THEN n.archived = 0 AND n.read = 0 AND n.outgoing = 0
        WHEN 'sent' THEN n.outgoing = 1
        WHEN 'archived' THEN n.archived = 1
        WHEN 'starred' THEN n.starred = 1
        ELSE 1 END
      AND CASE {f.direction} WHEN 'in' THEN n.outgoing = 0 WHEN 'out' THEN n.outgoing = 1
        ELSE 1 END
      AND (NOT {f.unanswered} OR (n.outgoing = 0
        AND n.source NOT IN (SELECT value FROM json_each({unknown}))
        AND NOT EXISTS (SELECT 1 FROM notification o
          WHERE o.source = n.source AND o.thread_key = n.thread_key AND o.outgoing = 1
            AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label ol
              WHERE ol.notification_id = o.id AND ol.label_id IN (SELECT value FROM json_each({lbls}))))
            AND (CASE WHEN o.sent_at IS NULL OR o.sent_at > o.received_at THEN o.received_at
              ELSE o.sent_at END) >= (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
              THEN n.received_at ELSE n.sent_at END)))))
    WHERE {bt} IS NULL OR CASE WHEN {f.sort} = 'oldest'
      THEN t > {bt} OR (t = {bt} AND id > {bid})
      ELSE t < {bt} OR (t = {bt} AND id < {bid}) END
    ORDER BY CASE WHEN {f.sort} = 'oldest' THEN t ELSE -t END,
      CASE WHEN {f.sort} = 'oldest' THEN id ELSE -id END
    LIMIT {limit}) page
    JOIN notification n ON n.id = page.id
    ORDER BY CASE WHEN {f.sort} = 'oldest' THEN page.t ELSE -page.t END,
      CASE WHEN {f.sort} = 'oldest' THEN n.id ELSE -n.id END" as NotificationRow).toArray

/-- How much of a body a preview keeps: enough for the line a list shows of it. -/
def previewChars : Nat := 1000

/-- Run a notification query, newest first. A text search (`q`, on title, body, author and
    attachment names; `author`) looks its words up in the index and checks the candidates on
    their decrypted text, page by page until it has `limit` matches. With `preview`, the bodies
    are cut (`previewChars`) once matched. -/
def listNotifications (db : Conn) (scope : Scope) (f : Filter) : IO (Array Notification) := do
  let ns ← listMatching db scope f
  if !f.preview then return ns
  return ns.map fun n =>
    { n with data := { n.data with body := truncate n.data.body previewChars } }
where
  listMatching (db : Conn) (scope : Scope) (f : Filter) : IO (Array Notification) := do
    let k ← Vault.keys
    let limit := min f.limit 500
    if f.q.isNone && f.author.isNone then
      return ← (← queryPage db scope f none limit).mapM (·.toNotification k)
    let q : Search.Query := f.q.getD {}
    let author : Search.Query := f.author.getD {}
    let terms := (q.terms k.search ++ author.terms k.search).toList.eraseDups.toArray
    let candidates := (toJson (← searchCandidates db terms)).compress
    let mut pageSize := limit
    let mut out := #[]
    let mut f := f
    repeat
      let rows ← queryPage db scope f (some candidates) pageSize
      for r in rows do
        if out.size ≥ limit then break
        let n ← r.toNotification k
        if q.matches (searchFields n.data) && author.matches #[Search.words n.data.author] then
          out := out.push n
      if rows.size < pageSize || out.size ≥ limit then break
      f := { f with before := rows.back?.map fun r => (r.time.toInt, r.id.toInt) }
      -- Candidates that do not match are few once the index is complete, many before.
      pageSize := 500
    return out

/-- Index the notifications the search index lacks (stored before there was one, or indexed by
    an earlier `Search.version`), newest first, `batch` at a time, each batch its own short
    transaction. Returns how many it indexed, and records the index complete. -/
def indexPending (db : Conn) (batch : Nat := 1000) : IO Nat := do
  let k ← Vault.keys
  let mut done := 0
  let mut below : Int64 := Int64.ofInt (2 ^ 62)
  repeat
    let rows ← (← db query!"SELECT n.id, n.source, n.external_id, n.kind, n.thread_key, n.content,
        n.sent_at, n.received_at, n.read, n.archived, n.starred, NULL, n.received_at, NULL
      FROM notification n WHERE n.id < {below} AND NOT EXISTS (SELECT 1 FROM search_doc d
        WHERE d.notification_id = n.id AND d.version = {Search.version})
      ORDER BY n.id DESC LIMIT {Int64.ofNat batch}" as NotificationRow).toArray
    let some last := rows.back? | break
    let prepared ← rows.mapM fun r => do
      let (_, data) ← r.decrypt k
      return (r.id, Search.indexTerms k.search (searchFields data))
    withTransaction db do
      -- Unless it was indexed meanwhile, by a replay with newer content, or deleted.
      let new ← prepared.filterM fun (id, _) => do
        return !(← (← db query!"SELECT 1 FROM notification n WHERE n.id = {id}
          AND NOT EXISTS (SELECT 1 FROM search_doc d WHERE d.notification_id = n.id)"
          as Int64).toArray).isEmpty
      writeIndex db (new.map fun (id, terms) => (id.toInt, terms))
      -- Indexed by an earlier version: what it has now, beside what it had.
      for (id, terms) in prepared do
        let stale ← (← db query!"SELECT 1 FROM search_doc WHERE notification_id = {id}
          AND version != {Search.version}" as Int64).toArray
        if !stale.isEmpty then writeTerms db id.toInt terms
    done := done + rows.size
    below := last.id
  indexComplete.set true
  return done

/-- What a source knows a notification by, to be told it was read (see `Db.insertRefs`). -/
structure ReadTarget where
  id : Int
  source : String
  externalId : String
  /-- In the clear, as the source gave it. -/
  threadKey : Option String
  refs : Array String
deriving Inhabited, Repr

/-- The read targets of these notifications. Decrypts only their content, never a raw event:
    what a source needs to be told is there or in the refs. -/
def readTargets (db : Conn) (ids : Array Int) : IO (Array ReadTarget) := do
  let k ← Vault.keys
  ids.filterMapM fun id => do
    let rows ← (← db query!"SELECT n.id, n.source, n.external_id, n.kind, n.thread_key, n.content,
        n.sent_at, n.received_at, n.read, n.archived, n.starred, NULL, n.received_at, NULL
      FROM notification n WHERE n.id = {i64 id}" as NotificationRow).toArray
    let some r := rows[0]? | return none
    let (externalId, data) ← r.decrypt k
    let refs ← (← db query!"SELECT ref FROM ref WHERE source = {r.source}
      AND external_id = {r.keyedId}" as String).toArray
    return some { id := r.id.toInt, source := r.source, externalId, threadKey := data.threadKey,
                  refs }

/-- A notification, if it exists and is visible under `scope`. -/
def getNotification (db : Conn) (scope : Scope) (id : Int) : IO (Option Notification) := do
  let (srcs, lbls) := scope.sqlArgs
  let minT ← scopeMinTime scope
  let rows ← (← db query!"SELECT n.id, n.source, n.external_id, n.kind, n.thread_key, n.content,
      n.sent_at, n.received_at, n.read, n.archived, n.starred,
      (SELECT group_concat(label_id) FROM notification_label WHERE notification_id = n.id),
      CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at THEN n.received_at
        ELSE n.sent_at END, (SELECT max(CASE WHEN o.sent_at IS NULL OR o.sent_at > o.received_at THEN o.received_at
        ELSE o.sent_at END) FROM notification o
        WHERE o.source = n.source AND o.thread_key = n.thread_key AND o.outgoing = 1
          AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label ol
            WHERE ol.notification_id = o.id AND ol.label_id IN (SELECT value FROM json_each({lbls}))))
          AND ({minT} IS NULL OR (CASE WHEN o.sent_at IS NULL OR o.sent_at > o.received_at
            THEN o.received_at ELSE o.sent_at END) >= {minT}))
    FROM notification n WHERE n.id = {i64 id}
      AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
      AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT})" as NotificationRow).toArray
  rows[0]?.mapM (·.toNotification (← Vault.keys))

/-- Whether any of these notifications is visible under `scope`. -/
def anyVisible (db : Conn) (scope : Scope) (ids : Array Int) : IO Bool := do
  let (srcs, lbls) := scope.sqlArgs
  let minT ← scopeMinTime scope
  let idList := (toJson ids).compress
  let rows ← (← db query!"SELECT 1 FROM notification n
    WHERE n.id IN (SELECT value FROM json_each({idList}))
      AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
      AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT})
    LIMIT 1" as Int64).toArray
  pure !rows.isEmpty

/-- The raw payload behind a notification. -/
def rawPayload (db : Conn) (id : Int) : IO (Option Json) := do
  let rows ← (← db query!"SELECT r.source, r.external_id, r.payload FROM raw_event r
    JOIN notification n ON n.raw_id = r.id WHERE n.id = {i64 id}"
    as (String × String × ByteArray)).toArray
  let k ← Vault.keys
  rows[0]?.mapM fun (src, kid, payload) => return (← openRaw k src kid payload).2

/-- Set the user-state flags given; absent ones are unchanged. Notifications outside `scope` are
    left alone. Returns the ids of those changed. -/
def setFlags (db : Conn) (scope : Scope) (ids : Array Int) (read archived starred : Option Bool) :
    IO (Array Int) := do
  let (srcs, lbls) := scope.sqlArgs
  let minT ← scopeMinTime scope
  withTransaction db do
    let mut changed := #[]
    for id in ids do
      let rows ← (← db query!"UPDATE notification SET read = coalesce({read}, read),
        archived = coalesce({archived}, archived), starred = coalesce({starred}, starred)
        WHERE id IN (SELECT n.id FROM notification n WHERE n.id = {i64 id}
          AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
          AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT}))
        RETURNING id" as Int64).toArray
      changed := changed ++ rows.map (·.toInt)
    return changed

/-- Unread count per source and per label, for the sidebar, counting only what `scope` sees. -/
def counts (db : Conn) (scope : Scope) : IO Json := do
  let (srcs, lbls) := scope.sqlArgs
  let minT ← scopeMinTime scope
  let bySource ← (← db query!"SELECT n.source, count(*) FROM notification n
    WHERE n.archived = 0 AND n.read = 0 AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
      AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT}) GROUP BY n.source"
    as (String × Int64)).toArray
  let byLabel ← (← db query!"SELECT l.label_id, count(*) FROM notification_label l
    JOIN notification n ON n.id = l.notification_id WHERE n.archived = 0 AND n.read = 0
      AND ({lbls} IS NULL OR l.label_id IN (SELECT value FROM json_each({lbls})))
      AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
      AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT})
    GROUP BY l.label_id" as (Int64 × Int64)).toArray
  let total ← (← db query!"SELECT count(*) FROM notification n
    WHERE n.archived = 0 AND n.read = 0 AND ({srcs} IS NULL OR n.source IN (SELECT value FROM json_each({srcs})))
      AND ({lbls} IS NULL OR EXISTS (SELECT 1 FROM notification_label sl
            WHERE sl.notification_id = n.id AND sl.label_id IN (SELECT value FROM json_each({lbls}))))
      AND ({minT} IS NULL OR (CASE WHEN n.sent_at IS NULL OR n.sent_at > n.received_at
        THEN n.received_at ELSE n.sent_at END) >= {minT})" as Int64).toArray
  return Json.mkObj [
    ("unread", total[0]!.toInt),
    ("sources", Json.mkObj (bySource.toList.map fun (s, c) => (s, toJson c.toInt))),
    ("labels", Json.mkObj (byLabel.toList.map fun (l, c) => (toString l.toInt, toJson c.toInt)))]

/-! ## Labels -/

def listLabels (db : Conn) : IO (Array Label) := do
  let rows ← (← db query!"SELECT id, name, color FROM label ORDER BY name"
    as (Int64 × String × String)).toArray
  pure (rows.map fun (id, name, color) => { id := id.toInt, name, color })

def createLabel (db : Conn) (name color : String) : IO Label := do
  let rows ← (← db query!"INSERT INTO label (name, color) VALUES ({name}, {color}) RETURNING id"
    as Int64).toArray
  pure { id := rows[0]!.toInt, name, color }

def updateLabel (db : Conn) (id : Int) (name color : Option String) : IO Unit :=
  db exec!"UPDATE label SET name = coalesce({name}, name), color = coalesce({color}, color)
    WHERE id = {i64 id}"

def deleteLabel (db : Conn) (id : Int) : IO Unit :=
  db exec!"DELETE FROM label WHERE id = {i64 id}"

/-- Attach (or detach) a label by hand. A manual attach takes the label over from a rule, so a
    later rule re-run will not remove it. -/
def setLabel (db : Conn) (notification label : Int) (on : Bool) : IO Unit :=
  if on then
    db exec!"INSERT INTO notification_label (notification_id, label_id, rule_id)
      VALUES ({i64 notification}, {i64 label}, NULL)
      ON CONFLICT DO UPDATE SET rule_id = NULL"
  else
    db exec!"DELETE FROM notification_label
      WHERE notification_id = {i64 notification} AND label_id = {i64 label}"

/-! ## Rules -/

private def toRule (row : Int64 × String × Bool × Int64 × String) : Option Rule :=
  let (id, name, enabled, position, spec) := row
  match Json.parse spec >>= fromJson? with
  | .ok spec => some { id := id.toInt, name, enabled, position := position.toInt, spec }
  | .error _ => none

def listRules (db : Conn) : IO (Array Rule) := do
  let rows ← (← db query!"SELECT id, name, enabled, position, spec FROM rule
    ORDER BY position, id" as (Int64 × String × Bool × Int64 × String)).toArray
  pure (rows.filterMap toRule)

def createRule (db : Conn) (name : String) (enabled : Bool) (position : Int) (spec : RuleSpec) :
    IO Int := do
  let s := (toJson spec).compress
  let rows ← (← db query!"INSERT INTO rule (name, enabled, position, spec)
    VALUES ({name}, {enabled}, {i64 position}, {s}) RETURNING id" as Int64).toArray
  pure rows[0]!.toInt

def updateRule (db : Conn) (id : Int) (name : Option String) (enabled : Option Bool)
    (position : Option Int) (spec : Option RuleSpec) : IO Unit :=
  let s := spec.map fun sp => (toJson sp).compress
  let pos := position.map i64
  db exec!"UPDATE rule SET name = coalesce({name}, name), enabled = coalesce({enabled}, enabled),
    position = coalesce({pos}, position), spec = coalesce({s}, spec) WHERE id = {i64 id}"

def deleteRule (db : Conn) (id : Int) : IO Unit :=
  db exec!"DELETE FROM rule WHERE id = {i64 id}"

/-- Record the labels a rule evaluation produced. Never overrides a label set by hand. -/
def applyOutcomeLabels (db : Conn) (notification : Int) (o : Outcome) : IO Unit := do
  for (rule, label) in o.labels do
    db exec!"INSERT INTO notification_label (notification_id, label_id, rule_id)
      SELECT {i64 notification}, {i64 label}, {i64 rule}
      WHERE EXISTS (SELECT 1 FROM label WHERE id = {i64 label})
      ON CONFLICT DO NOTHING"

/-- Re-run every rule over every notification: drop the rule-assigned labels and assign them
    afresh. Archive/mark-read actions are *not* re-applied, since that would undo what the user did
    to old notifications. Returns how many notifications matched at least one rule. -/
def rerunRules (db : Conn) : IO Nat := withTransaction db do
  let rules ← listRules db
  db.exec "DELETE FROM notification_label WHERE rule_id IS NOT NULL"
  let k ← Vault.keys
  let rows ← (← db query!"SELECT n.id, n.source, n.external_id, n.kind, n.thread_key, n.content,
      n.sent_at, n.received_at, n.read, n.archived, n.starred, NULL, n.received_at, NULL
    FROM notification n" as NotificationRow).toArray
  let mut matched := 0
  for r in rows do
    let o := evaluate rules r.source (← r.decrypt k).2
    if !o.labels.isEmpty then
      matched := matched + 1
      applyOutcomeLabels db r.id.toInt o
  return matched

/-! ## Views -/

def listViews (db : Conn) : IO (Array View) := do
  let rows ← (← db query!"SELECT id, name, query FROM view ORDER BY id"
    as (Int64 × String × String)).toArray
  pure (rows.map fun (id, name, q) => { id := id.toInt, name, query := (Json.parse q).toOption.getD .null })

def createView (db : Conn) (name : String) (query : Json) : IO Int := do
  let rows ← (← db query!"INSERT INTO view (name, query) VALUES ({name}, {query.compress})
    RETURNING id" as Int64).toArray
  pure rows[0]!.toInt

def deleteView (db : Conn) (id : Int) : IO Unit :=
  db exec!"DELETE FROM view WHERE id = {i64 id}"

/-! ## Cursors and health -/

def getCursor (db : Conn) (source key : String) : IO (Option Json) := do
  let rows ← (← db query!"SELECT value FROM cursor WHERE source = {source} AND key = {key}"
    as String).toArray
  pure (rows[0]?.bind fun s => (Json.parse s).toOption)

def setCursor (db : Conn) (source key : String) (value : Json) : IO Unit := do
  let now ← nowSeconds
  db exec!"INSERT INTO cursor (source, key, value, updated_at)
    VALUES ({source}, {key}, {value.compress}, {i64 now})
    ON CONFLICT (source, key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at"

/-- Record a connector's state. `ok` also stamps `last_ok`; an error stamps `last_error`. -/
def reportHealth (db : Conn) (source kind state : String) (detail : Option String)
    (error : Option String := none) : IO Unit := do
  let now ← nowSeconds
  let ok : Option Int64 := if error.isNone && state != "starting" then some (i64 now) else none
  let errAt : Option Int64 := error.map fun _ => i64 now
  db exec!"INSERT INTO health (source, kind, state, detail, last_ok, last_error, last_error_at)
    VALUES ({source}, {kind}, {state}, {detail}, {ok}, {error}, {errAt})
    ON CONFLICT (source) DO UPDATE SET kind = excluded.kind, state = excluded.state,
      detail = excluded.detail, last_ok = coalesce(excluded.last_ok, last_ok),
      last_error = coalesce(excluded.last_error, last_error),
      last_error_at = coalesce(excluded.last_error_at, last_error_at)"

def countEvents (db : Conn) (source : String) (n : Nat) : IO Unit :=
  db exec!"UPDATE health SET events = events + {Int64.ofNat n} WHERE source = {source}"

def listHealth (db : Conn) : IO Json := do
  let rows ← (← db query!"SELECT source, kind, state, detail, last_ok, last_error, last_error_at,
      events FROM health ORDER BY source"
    as (String × String × String × Option String × Option Int64 × Option String × Option Int64 ×
      Int64)).toArray
  return toJson (rows.map fun (source, kind, state, detail, lastOk, lastError, lastErrorAt, events) =>
    Json.mkObj [("source", source), ("kind", kind), ("state", state), ("detail", toJson detail),
      ("lastOk", toJson (lastOk.map Int64.toInt)), ("lastError", toJson lastError),
      ("lastErrorAt", toJson (lastErrorAt.map Int64.toInt)), ("events", events.toInt)])

/-! ## Connector secrets -/

private def secretAad (source key : String) : String := s!"secret\x00{source}\x00{key}"

def getSecret (db : Conn) (source key : String) : IO (Option String) := do
  let rows ← (← db query!"SELECT value FROM secret WHERE source = {source} AND key = {key}"
    as ByteArray).toArray
  let k ← Vault.keys
  rows[0]?.mapM (Vault.open k (secretAad source key))

def setSecret (db : Conn) (source key value : String) : IO Unit := do
  let sealed ← Vault.seal (← Vault.keys) (secretAad source key) value
  db exec!"INSERT INTO secret (source, key, value) VALUES ({source}, {key}, {sealed})
    ON CONFLICT (source, key) DO UPDATE SET value = excluded.value"

/-! ## Drafts -/

private def draftAad (source : String) (id : Int) : String := s!"draft\x00{source}\x00{id}"

/-- A draft stored through the API, as listed: its id here, and `content` (see `addDraft`). -/
structure ApiDraft where
  id : Int
  source : String
  /-- The API token that stored it; `none` for a logged-in session. -/
  tokenId : Option Int
  createdAt : Int
  /-- `messageId` and `folder` (a `SavedDraft`), and what was written. -/
  content : Json

def ApiDraft.saved (d : ApiDraft) : Option SavedDraft := (fromJson? d.content).toOption

instance : ToJson ApiDraft where
  toJson d := (d.content.setObjVal! "id" d.id).setObjVal! "source" d.source
    |>.setObjVal! "createdAt" d.createdAt

/-- Remember a draft stored in a source through the API, by the token `tokenId` (`none`: a
    session); `content` carries at least the `SavedDraft` fields. Returns its id. -/
def addDraft (db : Conn) (source : String) (tokenId : Option Int) (content : Json) :
    IO ApiDraft := do
  let now ← nowSeconds
  let k ← Vault.keys
  withTransaction db do
    let rows ← (← db query!"INSERT INTO api_draft (source, token_id, created_at, content)
      VALUES ({source}, {tokenId.map i64}, {i64 now}, {ByteArray.empty}) RETURNING id"
      as Int64).toArray
    let id := rows[0]!.toInt
    let sealed ← Vault.seal k (draftAad source id) content.compress
    db exec!"UPDATE api_draft SET content = {sealed} WHERE id = {i64 id}"
    return { id, source, tokenId, createdAt := now, content }

/-- Who may see a draft stored through the API: a session every one, a token its own. -/
inductive DraftOwner where
  | anyone
  | token (id : Int)

def DraftOwner.allows : DraftOwner → ApiDraft → Bool
  | .anyone, _ => true
  | .token t, d => d.tokenId == some t

/-- The drafts stored through the API in `source` that `owner` may see, newest first. -/
def listDrafts (db : Conn) (source : String) (owner : DraftOwner := .anyone) :
    IO (Array ApiDraft) := do
  let rows ← (← db query!"SELECT id, token_id, created_at, content FROM api_draft
    WHERE source = {source} ORDER BY id DESC"
    as (Int64 × Option Int64 × Int64 × ByteArray)).toArray
  let k ← Vault.keys
  let rows := rows.filterMap fun (id, tokenId, createdAt, sealed) =>
    let d : ApiDraft := { id := id.toInt, source, tokenId := tokenId.map (·.toInt)
                          createdAt := createdAt.toInt, content := .null }
    if owner.allows d then some (d, sealed) else none
  rows.mapM fun (d, sealed) => do
    let text ← Vault.open k (draftAad source d.id) sealed
    return { d with content := (Json.parse text).toOption.getD (Json.mkObj []) }

/-- One draft stored through the API in `source` that `owner` may see, by id. -/
def getDraft (db : Conn) (source : String) (id : Int) (owner : DraftOwner := .anyone) :
    IO (Option ApiDraft) := do
  return (← listDrafts db source owner).find? (·.id == id)

/-- Whether angelia still has a draft stored through the API in `source`, whoever stored it and
    whether or not it can be read: it forgets one only once deleting it in the source was done. -/
def draftExists (db : Conn) (source : String) (id : Int) : IO Bool := do
  let rows ← (← db query!"SELECT id FROM api_draft WHERE source = {source} AND id = {i64 id}"
    as Int64).toArray
  return !rows.isEmpty

def deleteDraft (db : Conn) (source : String) (id : Int) : IO Bool := do
  let rows ← (← db query!"DELETE FROM api_draft WHERE source = {source} AND id = {i64 id}
    RETURNING id" as Int64).toArray
  return !rows.isEmpty

/-! ## Drafts being written -/

/-- Bound to the row and its source, so a sealed draft cannot be moved to another. -/
private def composeAad (source : String) (id : Int) : String := s!"compose\x00{source}\x00{id}"

/-- A message being written (see `ComposeDraft`), as stored. -/
structure StoredCompose where
  id : Int
  /-- The API token that saved it; `none` for a logged-in session. -/
  tokenId : Option Int
  createdAt : Int
  updatedAt : Int
  /-- The key the web interface gave it, and its count of saves under that key (`saveCompose`). -/
  key : Option String := none
  rev : Nat := 0
  draft : ComposeDraft

instance : ToJson StoredCompose where
  toJson d := (toJson d.draft).mergeObj (Json.mkObj [("id", d.id), ("createdAt", d.createdAt),
    ("updatedAt", d.updatedAt), ("key", toJson d.key), ("rev", d.rev)])

def DraftOwner.allowsToken : DraftOwner → Option Int → Bool
  | .anyone, _ => true
  | .token t, tokenId => tokenId == some t

/-- The token a new draft of `owner` is kept for; `none` for a session. -/
def DraftOwner.tokenId : DraftOwner → Option Int
  | .anyone => none
  | .token t => some t

/-- The most messages being written kept for one token, or for the session: far more than anyone
    leaves unsent, and a bound on what a token can fill the database with. -/
def maxComposePerOwner : Nat := 200

private abbrev ComposeRow :=
  Int64 × String × Option Int64 × Int64 × Int64 × Option String × Int64 × ByteArray

private def ComposeRow.id (r : ComposeRow) : Int := r.1.toInt
private def ComposeRow.source (r : ComposeRow) : String := r.2.1
private def ComposeRow.tokenId (r : ComposeRow) : Option Int := r.2.2.1.map (·.toInt)

/-- A row as stored, opened; `none`, logged by its id alone, if it does not open (it was moved,
    or the key is not the one it was sealed with) or does not read as a draft. Such a row is left
    out rather than failing every other: it can still be deleted. -/
private def openCompose (k : Vault.Keys) (r : ComposeRow) : IO (Option StoredCompose) := do
  let (id, source, tokenId, createdAt, updatedAt, key, rev, sealed) := r
  let text ← try Vault.open k (composeAad source id.toInt) sealed
    catch _ =>
      log "db" s!"draft being written {id} does not open; left out"
      return none
  let some draft := (Json.parse text >>= fromJson?).toOption
    | log "db" s!"draft being written {id} does not read as one; left out"
      return none
  return some { id := id.toInt, tokenId := tokenId.map (·.toInt), createdAt := createdAt.toInt
                updatedAt := updatedAt.toInt, key, rev := rev.toInt.toNat, draft }

private def composeRow (db : Conn) (id : Int) : IO (Option ComposeRow) := do
  let rows ← (← db query!"SELECT id, source, token_id, created_at, updated_at, client_key,
    client_rev, content FROM compose_draft WHERE id = {i64 id}" as ComposeRow).toArray
  return rows[0]?

/-- The messages being written that `owner` may see, last changed first; one that cannot be read
    is left out (and logged). -/
def listCompose (db : Conn) (owner : DraftOwner := .anyone) : IO (Array StoredCompose) := do
  let rows ← (← db query!"SELECT id, source, token_id, created_at, updated_at, client_key,
    client_rev, content FROM compose_draft ORDER BY updated_at DESC, id DESC" as ComposeRow).toArray
  let k ← Vault.keys
  (rows.filter fun r => owner.allowsToken r.tokenId).filterMapM (openCompose k)

/-- A message being written that `owner` may see, by id: its source, which is stored plain, and
    the draft, `none` if it cannot be read. -/
def getComposeRow (db : Conn) (id : Int) (owner : DraftOwner := .anyone) :
    IO (Option (String × Option StoredCompose)) := do
  let some r ← composeRow db id | return none
  if !owner.allowsToken r.tokenId then return none
  return some (r.source, ← openCompose (← Vault.keys) r)

def getCompose (db : Conn) (id : Int) (owner : DraftOwner := .anyone) :
    IO (Option StoredCompose) := do
  return (← getComposeRow db id owner).bind (·.2)

private def writeCompose (db : Conn) (k : Vault.Keys) (id : Int) (d : ComposeDraft) : IO Unit := do
  let sealed ← Vault.seal k (composeAad d.source id) (toJson d).compress
  db exec!"UPDATE compose_draft SET source = {d.source}, content = {sealed} WHERE id = {i64 id}"

/-- What `saveCompose` did. -/
inductive ComposeSave where
  /-- Kept: `created` if it is a new one. -/
  | saved (stored : StoredCompose) (created : Bool)
  /-- Not kept: a later save under the same key is there already, `stored`. -/
  | stale (stored : StoredCompose)
  /-- There is no such draft for the owner. -/
  | missing
  /-- A new one, and the owner has `maxComposePerOwner` already. -/
  | full

/-- Keep what a message being written holds, for `owner`: in the draft `id`, or with none, in
    the one saved with `key` before, or else in a new one. All in one transaction, read and
    written together, so a save never undoes what another did meanwhile:

    * which copies in the drafts folder it has (`mailDraft`, `staleMailDrafts`) is taken from the
      row as it is now, never from `d`; if the source changed, its copy goes to `staleMailDrafts`,
      to be deleted;
    * with the same `key` as the row, a save whose `rev` is lower than the row's is older than
      what is kept, and changes nothing. -/
def saveCompose (db : Conn) (owner : DraftOwner) (id : Option Int) (key : Option String)
    (rev : Nat) (d : ComposeDraft) (limit : Nat := maxComposePerOwner) : IO ComposeSave := do
  let now ← nowSeconds
  let k ← Vault.keys
  withTransaction db do
    let row ← match id, key with
      | some id, _ => composeRow db id
      | none, some key => do
        let rows ← (← db query!"SELECT id, source, token_id, created_at, updated_at, client_key,
          client_rev, content FROM compose_draft WHERE client_key = {key} ORDER BY id"
          as ComposeRow).toArray
        pure (rows.find? fun r => owner.allowsToken r.tokenId)
      | none, none => pure none
    match row.filter fun r => owner.allowsToken r.tokenId with
    | none =>
      if id.isSome then return .missing
      let tokenId := owner.tokenId
      let count ← (← db query!"SELECT count(*) FROM compose_draft WHERE token_id IS {tokenId.map i64}"
        as Int64).toArray
      if (count[0]?.getD 0).toInt ≥ (limit : Int) then return .full
      let rows ← (← db query!"INSERT INTO compose_draft (source, token_id, created_at, updated_at,
        client_key, client_rev, content) VALUES ({d.source}, {tokenId.map i64}, {i64 now},
        {i64 now}, {key}, {i64 rev}, {ByteArray.empty}) RETURNING id" as Int64).toArray
      let id := rows[0]!.toInt
      writeCompose db k id d
      return .saved { id, tokenId, createdAt := now, updatedAt := now, key, rev, draft := d } true
    | some r =>
      let before ← openCompose k r
      let (_, _, _, createdAt, _, storedKey, storedRev, _) := r
      if let some b := before then
        if key.isSome && key == storedKey && rev < storedRev.toInt.toNat then return .stale b
      let d := match before with
        | some b =>
          let old := b.draft
          if old.source == d.source then
            { d with mailDraft := old.mailDraft, staleMailDrafts := old.staleMailDrafts }
          else
            -- A copy in another source's folder is not this message's any more.
            { d with mailDraft := none, staleMailDrafts := old.staleMailDrafts ++
                (old.mailDraft.map ({ source := old.source, id := · } : Int → MailCopy)).toArray }
        -- What could not be read is replaced.
        | none => d
      let (key, rev) := if key.isSome then (key, rev) else (storedKey, storedRev.toInt.toNat)
      db exec!"UPDATE compose_draft SET updated_at = {i64 now}, client_key = {key},
        client_rev = {i64 rev} WHERE id = {i64 r.id}"
      writeCompose db k r.id d
      return .saved { id := r.id, tokenId := r.tokenId, createdAt := createdAt.toInt
                      updatedAt := now, key, rev, draft := d } false

/-- Change only which copies in the drafts folder a message being written has, as it is now:
    `none` if it is not there for `owner` (any more), cannot be read, or `f` says so. -/
private def updateCopies (db : Conn) (id : Int) (owner : DraftOwner)
    (f : ComposeDraft → Option (ComposeDraft × β)) : IO (Option (StoredCompose × β)) := do
  let k ← Vault.keys
  withTransaction db do
    let some r ← composeRow db id | return none
    if !owner.allowsToken r.tokenId then return none
    let some stored ← openCompose k r | return none
    let some (d, b) := f stored.draft | return none
    writeCompose db k id d
    return some ({ stored with draft := d }, b)

/-- `copy` is the draft's copy in the drafts folder now, if the draft is still there, through the
    source the copy is in; the one before it (returned) goes to `staleMailDrafts`, to be deleted.
    The rest of the draft is left as it is now: it may have been saved again while the copy was
    made. -/
def setComposeMail (db : Conn) (id : Int) (owner : DraftOwner) (copy : MailCopy) :
    IO (Option (StoredCompose × Option MailCopy)) :=
  updateCopies db id owner fun d =>
    if d.source != copy.source then none else
    let previous := d.mailDraft.map ({ source := d.source, id := · } : Int → MailCopy)
    some ({ d with mailDraft := some copy.id, staleMailDrafts := d.staleMailDrafts ++ previous.toArray },
      previous)

/-- Forget the `removed` copies from those to delete. -/
def dropStaleCopies (db : Conn) (id : Int) (owner : DraftOwner) (removed : Array MailCopy) :
    IO Unit :=
  discard <| updateCopies db id owner fun d =>
    some ({ d with staleMailDrafts := d.staleMailDrafts.filter (!removed.contains ·) }, ())

/-- Forget a message being written, even one that cannot be read: `none` if it is not there for
    `owner`, else what it held, if it could be read. -/
def deleteCompose (db : Conn) (id : Int) (owner : DraftOwner := .anyone) :
    IO (Option (Option ComposeDraft)) := do
  let k ← Vault.keys
  withTransaction db do
    let some r ← composeRow db id | return none
    if !owner.allowsToken r.tokenId then return none
    let d ← openCompose k r
    db exec!"DELETE FROM compose_draft WHERE id = {i64 id}"
    return some (d.map (·.draft))

/-! ## Meta -/

def getMeta (db : Conn) (key : String) : IO (Option String) := do
  let rows ← (← db query!"SELECT value FROM meta WHERE key = {key}" as String).toArray
  return rows[0]?

def setMeta (db : Conn) (key value : String) : IO Unit :=
  db exec!"INSERT INTO meta (key, value) VALUES ({key}, {value})
    ON CONFLICT (key) DO UPDATE SET value = excluded.value"

/-! ## Second factors -/

/-- Every second factor, without key material. -/
def listFactors (db : Conn) : IO Json := do
  let rows ← (← db query!"SELECT id, kind, name, created_at, last_used FROM second_factor
    ORDER BY id" as (Int64 × String × String × Int64 × Option Int64)).toArray
  return toJson (rows.map fun (id, kind, name, createdAt, lastUsed) =>
    Json.mkObj [("id", id.toInt), ("kind", kind), ("name", name), ("createdAt", createdAt.toInt),
      ("lastUsed", toJson (lastUsed.map Int64.toInt))])

def webauthnCredentials (db : Conn) : IO (Array (Int × SecondFactor.Credential)) := do
  let rows ← (← db query!"SELECT id, handle, public_key, sign_count FROM second_factor
    WHERE kind = 'webauthn' ORDER BY id" as (Int64 × String × ByteArray × Int64)).toArray
  return rows.map fun (id, handle, publicKey, count) =>
    (id.toInt, { id := handle, publicKey, signCount := count.toNatClampNeg })

private def totpAad (handle : String) : String := s!"totp\x00{handle}"

/-- Every authenticator app's id, secret and last accepted step. -/
def totpSecrets (db : Conn) : IO (Array (Int × ByteArray × Nat)) := do
  let k ← Vault.keys
  let rows ← (← db query!"SELECT id, handle, secret, last_step FROM second_factor
    WHERE kind = 'totp' ORDER BY id" as (Int64 × String × ByteArray × Int64)).toArray
  rows.mapM fun (id, handle, sealed, lastStep) => do
    let hex ← Vault.open k (totpAad handle) sealed
    return (id.toInt, Crypto.unhex hex, lastStep.toNatClampNeg)

def addWebAuthn (db : Conn) (name : String) (c : SecondFactor.Credential) : IO Unit := do
  let now ← nowSeconds
  db exec!"INSERT INTO second_factor (kind, name, handle, public_key, sign_count, created_at)
    VALUES ('webauthn', {name}, {c.id}, {c.publicKey}, {Int64.ofNat c.signCount}, {i64 now})"

def addTotp (db : Conn) (name : String) (secret : ByteArray) : IO Unit := do
  let now ← nowSeconds
  let handle ← randomToken 16
  let sealed ← Vault.seal (← Vault.keys) (totpAad handle) (Crypto.toHex secret)
  db exec!"INSERT INTO second_factor (kind, name, handle, secret, created_at)
    VALUES ('totp', {name}, {handle}, {sealed}, {i64 now})"

/-- Record a successful use: the new signature counter or TOTP step, and when. -/
def factorUsed (db : Conn) (id : Int) (signCount lastStep : Option Nat) : IO Unit := do
  let now ← nowSeconds
  let count := signCount.map Int64.ofNat
  let step := lastStep.map Int64.ofNat
  db exec!"UPDATE second_factor SET last_used = {i64 now},
    sign_count = coalesce({count}, sign_count), last_step = coalesce({step}, last_step)
    WHERE id = {i64 id}"

def deleteFactor (db : Conn) (id : Int) : IO Bool := do
  let rows ← (← db query!"DELETE FROM second_factor WHERE id = {i64 id} RETURNING id"
    as Int64).toArray
  pure !rows.isEmpty

/-- Remove every second factor, for `angelia reset-second-factors`. -/
def deleteAllFactors (db : Conn) : IO Nat := do
  let rows ← (← db query!"DELETE FROM second_factor RETURNING id" as Int64).toArray
  pure rows.size

/-! ## Sessions -/

def createSession (db : Conn) (tokenHash : String) : IO Unit := do
  let now ← nowSeconds
  db exec!"INSERT INTO session (token_hash, created_at, last_seen) VALUES ({tokenHash}, {i64 now}, {i64 now})"

/-- Whether a session is live; touches it if so. -/
def checkSession (db : Conn) (tokenHash : String) (maxIdleSeconds : Int) : IO Bool := do
  let now ← nowSeconds
  let cutoff := i64 (now - maxIdleSeconds)
  let rows ← (← db query!"UPDATE session SET last_seen = {i64 now}
    WHERE token_hash = {tokenHash} AND last_seen > {cutoff} RETURNING 1" as Int64).toArray
  pure !rows.isEmpty

def deleteSession (db : Conn) (tokenHash : String) : IO Unit :=
  db exec!"DELETE FROM session WHERE token_hash = {tokenHash}"

/-! ## API tokens -/

def createToken (db : Conn) (name tokenHash : String) (scope : Scope) : IO Int := do
  let now ← nowSeconds
  let scopeJson := (toJson scope).compress
  let rows ← (← db query!"INSERT INTO api_token (name, token_hash, created_at, scope)
    VALUES ({name}, {tokenHash}, {i64 now}, {scopeJson}) RETURNING id" as Int64).toArray
  pure rows[0]!.toInt

/-- The id and scope of the token with this hash, if there is one; stamps its last use. A scope that
    fails to parse denies the token rather than widening it. -/
def checkToken (db : Conn) (tokenHash : String) : IO (Option (Int × Scope)) := do
  let now ← nowSeconds
  let rows ← (← db query!"UPDATE api_token SET last_used = {i64 now}
    WHERE token_hash = {tokenHash} RETURNING id, scope" as (Int64 × String)).toArray
  pure <| rows[0]?.bind fun (id, scope) =>
    (Json.parse scope >>= fromJson?).toOption.map (id.toInt, ·)

/-- All tokens, without their hashes. -/
def listTokens (db : Conn) : IO Json := do
  let rows ← (← db query!"SELECT id, name, created_at, last_used, scope FROM api_token ORDER BY id"
    as (Int64 × String × Int64 × Option Int64 × String)).toArray
  return toJson (rows.map fun (id, name, createdAt, lastUsed, scope) =>
    Json.mkObj [("id", id.toInt), ("name", name), ("createdAt", createdAt.toInt),
      ("lastUsed", toJson (lastUsed.map Int64.toInt)),
      ("scope", (Json.parse scope).toOption.getD .null)])

def deleteToken (db : Conn) (id : Int) : IO Bool := do
  let rows ← (← db query!"DELETE FROM api_token WHERE id = {i64 id} RETURNING id" as Int64).toArray
  pure !rows.isEmpty

/-! ## Keyring -/

private def wrappedKey (db : Conn) : IO (Option Vault.WrappedKey) := do
  let rows ← (← db query!"SELECT salt, iterations, wrapped FROM keyring"
    as (ByteArray × Int64 × ByteArray)).toArray
  return rows[0]?.map fun (salt, iterations, wrapped) =>
    { salt, iterations := iterations.toNatClampNeg, wrapped }

private def unlockWrapped (db : Conn) : IO (Option ByteArray) := do
  let rows ← (← db query!"SELECT wrapped FROM unlock_key" as ByteArray).toArray
  return rows[0]?

/-- Wrap the data key (the server has to be unlocked) under `unlockKey`, replacing any earlier
    wrapping, so a changed unlock key takes effect at the next sign-in. -/
def wrapForUnlockKey (db : Conn) (unlockKey : ByteArray) : IO Unit := do
  let wrapped ← Vault.wrapUnder unlockKey (← Vault.keys).dataKey
  db exec!"INSERT INTO unlock_key (id, wrapped) VALUES (1, {wrapped})
    ON CONFLICT (id) DO UPDATE SET wrapped = excluded.wrapped"

/-- Wrap the data key under the password too, if it is not yet: the fallback for a database
    that was created unlocked by the unlock key. -/
def ensurePasswordWrap (db : Conn) (password : String) : IO Unit := do
  if (← wrappedKey db).isSome then return
  let w ← Vault.WrappedKey.wrap (← Vault.keys).dataKey password
  db exec!"INSERT INTO keyring (id, salt, iterations, wrapped)
    VALUES (1, {w.salt}, {Int64.ofNat w.iterations}, {w.wrapped})"

/-- Unlock at start with the configured unlock key. A new database gets its data key here.
    Returns why it could not, in which case the first sign-in unlocks with the password -- and
    then wraps the key under the unlock key, which is how an existing database takes one up. -/
def unlockAtStart (db : Conn) (unlockKey : ByteArray) : IO (Except String Unit) := do
  match ← unlockWrapped db with
  | some w =>
    let some key := Vault.unwrapUnder unlockKey w
      | return .error "the unlock key does not open the database key (was it changed?)"
    Vault.install key
    return .ok ()
  | none =>
    if (← wrappedKey db).isSome then
      return .error "the database key is not yet wrapped under the unlock key"
    Vault.install (← IO.getRandomBytes 32)
    wrapForUnlockKey db unlockKey
    return .ok ()

/-- Unlock with the login password: unwrap the data key, or on the first unlock of a new database
    create one. With an unlock key configured, the data key is (re-)wrapped under it as well. -/
def unlock (db : Conn) (password : String) (unlockKey : Option ByteArray := none) : IO Unit := do
  match ← wrappedKey db with
  | some w =>
    let some key := w.unwrap password
      | throw (IO.userError "the password does not unlock the database key; if the password was \
          changed, it has to be changed with `angelia change-password`")
    Vault.install key
  | none =>
    if (← unlockWrapped db).isSome then
      throw (IO.userError "the database key is wrapped only under the unlock key, which did not \
        open it; configure the unlock key it was created with")
    let key ← IO.getRandomBytes 32
    let w ← Vault.WrappedKey.wrap key password
    db exec!"INSERT INTO keyring (id, salt, iterations, wrapped)
      VALUES (1, {w.salt}, {Int64.ofNat w.iterations}, {w.wrapped})"
    Vault.install key
  if let some k := unlockKey then wrapForUnlockKey db k

/-- Re-wrap the data key under a new password. The content stays as it is. -/
def changePassword (db : Conn) (old new : String) : IO Unit := do
  let some w ← wrappedKey db | return
  let some key := w.unwrap old
    | throw (IO.userError "the old password does not unlock the database key")
  let w ← Vault.WrappedKey.wrap key new
  db exec!"UPDATE keyring SET salt = {w.salt}, iterations = {Int64.ofNat w.iterations},
    wrapped = {w.wrapped} WHERE id = 1"

end Angelia.Db
