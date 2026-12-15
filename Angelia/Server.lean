import Std.Http
import Std.Sync.Mutex
import Angelia.Connector.Registry
import Angelia.Crypto
import Angelia.SecondFactor

/-!
# HTTP server

The read/write API for the frontend, a server-sent-events stream for live updates, the ingest
endpoint for out-of-process sources, and the static frontend — all on `Std.Http`'s HTTP/1.1
server. TLS is left to a reverse proxy in front.

Authentication is a single password (stored as a salted PBKDF2 hash in the configuration)
exchanged for an opaque session token in an `HttpOnly` cookie, or — for clients other than the
browser — an API token sent as `Authorization: Bearer agl_…`. A token carries a `Scope`: the
sources and labels it may see, whether it may change anything, whether it may send messages
(replies and new ones, through the sources it sees), and whether it may keep drafts in them --
which is apart from sending, on paths of its own (see "Drafts" below). The scope is applied inside
the database queries, so nothing outside it is ever read on a token's behalf. Labels, rules, views and tokens
themselves are managed from a logged-in session only, so a leaked token cannot widen itself or
mint more tokens. Only hashes of sessions and tokens are stored.
`/api/ingest/<source>` is authenticated separately, by that source's own bearer token, since the
programs posting to it are not clients of the inbox.

When second factors are registered, a sign-in takes the password and then a tap on a security
key or a code from an authenticator app (see `Angelia.SecondFactor`); registering or removing
one takes the password again, so a stolen session cookie cannot swap in its own.

## Answered threads

Every notification says whether it was answered (`answered`): whether something was sent in its
thread, from the same source, at or after it; `lastOutgoingAt` is when the thread's latest
outgoing message was sent. `null` where that cannot be known -- a source that does not store what
is sent (`outgoing` in `/api/sources`: an IMAP account whose sent folder is `missing` or `off`,
GitHub). What was sent (`direction: "out"`) is listed only when asked for (`direction=out` or
`all`), so a client polling for new mail sees only what came in. See `docs/answered.md`.

With an unlock key configured the server unlocks itself at start (see `Angelia.Vault`).
Otherwise, or until the first sign-in with an existing database takes the key up, it is locked:
the first sign-in unwraps the database key and starts the sources, and everything else answers
503 meanwhile.
-/

open Std.Http Std.Http.Server Std.Async Std.Net Lean

namespace Angelia.Server

/-- A challenge waiting for its answer, under a key saying what it is for. -/
structure Pending where
  key : String
  value : String
  expires : Int
  attempts : Nat := 0

structure AppContext where
  config : Config
  db : Std.Mutex Db.Conn
  /-- Starts the sources; run once, by the sign-in that unlocks the server. -/
  onUnlock : IO Unit
  /-- The configured unlock key, which a sign-in wraps the database key under. -/
  unlockKey : Option ByteArray := none
  /-- Held while a password is checked, so attempts are made one at a time. -/
  loginLock : Std.Mutex Unit
  /-- Challenges in flight: a sign-in waiting for its second factor, or a factor being
      registered. Kept in memory only; a restart simply makes them start over. -/
  pending : IO.Ref (Array Pending)

def AppContext.withDb (ctx : AppContext) (act : Db.Conn → IO α) : IO α :=
  ctx.db.atomically do act (← get)

/-! ## Requests and responses -/

structure Req where
  method : Method
  segments : List String
  query : String → Option String
  body : String
  header : String → Option String

def Req.cookie (r : Req) (name : String) : Option String := do
  let raw ← r.header "cookie"
  (raw.splitOn ";").findSome? fun pair =>
    match pair.trimAscii.toString.splitOn "=" with
    | [k, v] => if k == name then some v else none
    | _ => none

def Req.bearer (r : Req) : Option String := do
  let h ← r.header "authorization"
  if h.startsWith "Bearer " then some (h.drop 7).toString else none

structure ApiResponse where
  status : Status := .ok
  body : Json := Json.mkObj []
  headers : Array (String × String) := #[]
  /-- Sent instead of `body`, for the one endpoint that answers with a file. -/
  bytes : Option ByteArray := none

inductive ApiError where
  | badRequest (msg : String)
  | unauthorized (msg : String)
  | forbidden (msg : String)
  | notFound (msg : String)
  | server (msg : String)
  /-- A server further on (an SMTP server) refused or failed. -/
  | badGateway (msg : String)
  /-- More than angelia takes in one request, such as files over the attachment limits. -/
  | tooLarge (msg : String)
  /-- Not done because of what is there already, such as too many drafts kept. -/
  | conflict (msg : String)
  /-- There, but not to be had any more, such as a draft that cannot be read. -/
  | gone (msg : String)
  | locked

def ApiError.toResponse : ApiError → ApiResponse
  | .badRequest m => { status := .badRequest, body := Json.mkObj [("error", m)] }
  | .unauthorized m => { status := .unauthorized, body := Json.mkObj [("error", m)] }
  | .forbidden m => { status := .forbidden, body := Json.mkObj [("error", m)] }
  | .notFound m => { status := .notFound, body := Json.mkObj [("error", m)] }
  | .server m => { status := .internalServerError, body := Json.mkObj [("error", m)] }
  | .badGateway m => { status := .badGateway, body := Json.mkObj [("error", m)] }
  | .tooLarge m => { status := .payloadTooLarge, body := Json.mkObj [("error", m)] }
  | .conflict m => { status := .conflict, body := Json.mkObj [("error", m)] }
  | .gone m => { status := .gone, body := Json.mkObj [("error", m)] }
  | .locked => { status := .serviceUnavailable
                 body := Json.mkObj [("error", "angelia was restarted: sign in to unlock it"),
                   ("locked", true)] }

abbrev ApiM := ExceptT ApiError IO

def fail (e : ApiError) : ApiM α := throwThe ApiError e

def ok (j : Json) : ApiM ApiResponse := pure { body := j }

def liftIO (act : IO α) : ApiM α := ExceptT.lift act

def AppContext.dbM (ctx : AppContext) (act : Db.Conn → IO α) : ApiM α := liftIO (ctx.withDb act)

def parseJson (body : String) : ApiM Json :=
  match Json.parse body with
  | .ok j => pure j
  | .error e => fail (.badRequest s!"invalid JSON: {e}")

def field? {α} [FromJson α] (j : Json) (k : String) : ApiM (Option α) :=
  match j.getObjVal? k with
  | .error _ => pure none
  | .ok .null => pure none
  | .ok v => match fromJson? v with
    | .ok a => pure (some a)
    | .error e => fail (.badRequest s!"'{k}': {e}")

def field {α} [FromJson α] (j : Json) (k : String) : ApiM α := do
  match ← field? j k with
  | some a => pure a
  | none => fail (.badRequest s!"'{k}' is required")

def parseId (s : String) : ApiM Int :=
  match s.toInt? with
  | some n => pure n
  | none => fail (.badRequest s!"invalid id: {s}")

/-! ## Authentication -/

def sessionCookie : String := "angelia_session"

/-- API tokens carry a recognisable prefix, so a leaked one can be found by secret scanners. -/
def tokenPrefix : String := "agl_"

/-- Who a request is from. -/
inductive Principal where
  | session
  | token (id : Int) (scope : Scope)

def Principal.scope : Principal → Scope
  | .session => Scope.full
  | .token _ s => s

def Principal.toJson : Principal → Json
  | .session => Json.mkObj [("authenticated", true), ("via", "session"), ("scope", Lean.toJson Scope.full)]
  | .token id s => Json.mkObj [("authenticated", true), ("via", "token"), ("tokenId", id),
      ("scope", Lean.toJson s)]

/-- Authenticate by API token if the request carries one, else by session cookie. A request with
    a bad token is refused even if it also has a valid cookie, so a client is never silently
    acting under a different identity than it presented. -/
def AppContext.authenticate (ctx : AppContext) (r : Req) : IO (Option Principal) := do
  if let some token := r.bearer then
    if !token.startsWith tokenPrefix then return none
    return (← ctx.withDb (Db.checkToken · (Crypto.sha256Hex token))).map fun (id, s) => .token id s
  let some token := r.cookie sessionCookie | return none
  if ← ctx.withDb (Db.checkSession · (Crypto.sha256Hex token) (ctx.config.sessionDays * 86400)) then
    return some .session
  return none

def cookieAttrs (ctx : AppContext) : String :=
  "; Path=/; HttpOnly; SameSite=Strict" ++ (if ctx.config.secureCookies then "; Secure" else "")

def AppContext.rp (ctx : AppContext) : SecondFactor.RelyingParty :=
  .ofOrigin ctx.config.publicOrigin

/-- How long a challenge stays answerable, in seconds. -/
def pendingSeconds : Int := 300

/-- How many answers one sign-in challenge takes before it is spent; with a six-digit code and a
    password needed for every new challenge, guessing a code is hopeless. -/
def pendingAttempts : Nat := 5

def AppContext.putPending (ctx : AppContext) (key value : String) : IO Unit := do
  let now ← nowSeconds
  ctx.pending.modify fun ps =>
    (ps.filter fun p => p.key != key && p.expires > now).push
      { key, value, expires := now + pendingSeconds }

/-- The challenge under `key`, counting this as one attempt at answering it. -/
def AppContext.attemptPending (ctx : AppContext) (key : String) : IO (Option Pending) := do
  let now ← nowSeconds
  ctx.pending.modifyGet fun ps =>
    let ps := ps.filter (·.expires > now)
    match ps.find? (·.key == key) with
    | none => (none, ps)
    | some p =>
      let others := ps.filter (·.key != key)
      if p.attempts + 1 ≥ pendingAttempts then (some p, others)
      else (some p, others.push { p with attempts := p.attempts + 1 })

def AppContext.dropPending (ctx : AppContext) (key : String) : IO Unit :=
  ctx.pending.modify (·.filter (·.key != key))

/-- Check the password, one attempt at a time; a wrong one holds the lock a second longer, so
    guessing runs at about one try per second however many connections it uses. -/
def checkPassword (ctx : AppContext) (password : String) : ApiM Unit := do
  let some stored := ctx.config.passwordHash
    | fail (.unauthorized "no password configured (set passwordHash)")
  let hash ← match Vault.PasswordHash.parse stored with
    | .ok h => pure h
    | .error e => fail (.server e)
  let correct ← liftIO <| ctx.loginLock.atomically do
    if hash.verify password then return true
    IO.sleep 1000
    return false
  if !correct then fail (.unauthorized "wrong password")

def startSession (ctx : AppContext) : ApiM ApiResponse := do
  let token ← liftIO (randomToken 32)
  ctx.dbM fun db => Db.createSession db (Crypto.sha256Hex token)
  pure { body := Json.mkObj [("ok", true)]
         headers := #[("Set-Cookie", s!"{sessionCookie}={token}{cookieAttrs ctx}; Max-Age={ctx.config.sessionDays * 86400}")] }

/-- A fresh WebAuthn challenge, base64url. -/
def newChallenge : IO String := return SecondFactor.base64url (← IO.getRandomBytes 32)

/-- Check the password and, on the first sign-in after a start, unlock the server with it. With
    second factors registered, the answer is a challenge for one of them instead of a session. -/
def login (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let password : String ← field (← parseJson r.body) "password"
  checkPassword ctx password
  liftIO <| ctx.loginLock.atomically do
    if !(← Vault.unlocked) then
      ctx.withDb (Db.unlock · password ctx.unlockKey)
      log "main" (if ctx.unlockKey.isSome then "unlocked; from now on at start, by the unlock key"
        else "unlocked")
      ctx.onUnlock
    else
      ctx.withDb (Db.ensurePasswordWrap · password)
  let keys ← ctx.dbM Db.webauthnCredentials
  let apps ← ctx.dbM Db.totpSecrets
  if keys.isEmpty && apps.isEmpty then return ← startSession ctx
  let id ← liftIO (randomToken 16)
  let challenge ← liftIO newChallenge
  liftIO (ctx.putPending s!"login:{id}" challenge)
  ok (Json.mkObj [("secondFactor", Json.mkObj [
    ("pending", id),
    ("webauthn", if keys.isEmpty then Json.null else Json.mkObj [
      ("challenge", challenge), ("rpId", ctx.rp.id),
      ("allowCredentials", toJson (keys.map (·.2.id)))]),
    ("totp", !apps.isEmpty)])])

def bytesField (j : Json) (k : String) : ApiM ByteArray := do
  let some b := SecondFactor.unbase64url (← field j k)
    | fail (.badRequest s!"'{k}' is not base64url")
  pure b

/-- `POST /api/login/second-factor`: answer the sign-in's challenge, with `{"pending", "code"}`
    from an app or `{"pending", "credentialId", "clientDataJSON", "authenticatorData",
    "signature"}` from a security key. -/
def loginSecondFactor (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  let id : String ← field j "pending"
  let key := s!"login:{id}"
  let some p ← liftIO (ctx.attemptPending key)
    | fail (.unauthorized "the sign-in expired; enter the password again")
  match (← field? j "code" : Option String) with
  | some code =>
    let now := (← liftIO nowSeconds).toNat
    let apps ← ctx.dbM Db.totpSecrets
    let some (factor, step) := apps.findSome? fun (fid, secret, last) =>
        (SecondFactor.totpMatch secret now last code).map (fid, ·)
      | fail (.unauthorized "wrong code")
    ctx.dbM (Db.factorUsed · factor none (some step))
  | none =>
    let credId : String ← field j "credentialId"
    let keys ← ctx.dbM Db.webauthnCredentials
    let some (factor, cred) := keys.find? (·.2.id == credId)
      | fail (.unauthorized "this security key is not registered")
    match SecondFactor.verifyAssertion ctx.rp p.value cred (← bytesField j "clientDataJSON")
        (← bytesField j "authenticatorData") (← bytesField j "signature") with
    | .ok count => ctx.dbM (Db.factorUsed · factor (some count) none)
    | .error e => fail (.unauthorized e)
  liftIO (ctx.dropPending key)
  startSession ctx

/-! ## Managing second factors

From a logged-in session only, and each change takes the password again. -/

def sessionKey (r : Req) : String := Crypto.sha256Hex ((r.cookie sessionCookie).getD "")

def webauthnChallenge (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let challenge ← liftIO newChallenge
  liftIO (ctx.putPending s!"webauthn:{sessionKey r}" challenge)
  let keys ← ctx.dbM Db.webauthnCredentials
  ok (Json.mkObj [("challenge", challenge),
    ("rp", Json.mkObj [("id", ctx.rp.id), ("name", "angelia")]),
    -- One account, so one fixed user handle.
    ("user", Json.mkObj [("id", SecondFactor.base64url "angelia owner".toUTF8),
      ("name", "angelia"), ("displayName", "angelia")]),
    ("excludeCredentials", toJson (keys.map (·.2.id)))])

/-- Body: `{"password", "name", "clientDataJSON", "authenticatorData", "publicKey", "alg"}`, the
    last four from the browser's `AuthenticatorAttestationResponse`. -/
def addWebAuthn (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  checkPassword ctx (← field j "password")
  let name : String ← field j "name"
  let key := s!"webauthn:{sessionKey r}"
  let some p ← liftIO (ctx.attemptPending key)
    | fail (.badRequest "the challenge expired; try again")
  let cred ← match SecondFactor.verifyRegistration ctx.rp p.value (← bytesField j "clientDataJSON")
      (← bytesField j "authenticatorData") (← bytesField j "publicKey") (← field j "alg") with
    | .ok c => pure c
    | .error e => fail (.badRequest e)
  if (← ctx.dbM Db.webauthnCredentials).any (·.2.id == cred.id) then
    fail (.badRequest "this security key is already registered")
  ctx.dbM (Db.addWebAuthn · name cred)
  liftIO (ctx.dropPending key)
  ok (Json.mkObj [("ok", true)])

def totpSecret (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let secret ← liftIO (IO.getRandomBytes 20)
  liftIO (ctx.putPending s!"totp:{sessionKey r}" (Crypto.toHex secret))
  ok (Json.mkObj [("secret", SecondFactor.base32 secret),
    ("uri", SecondFactor.totpUri "angelia" ctx.rp.id secret)])

/-- Body: `{"password", "name", "code"}`; the code proves the app has the secret. -/
def addTotp (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  checkPassword ctx (← field j "password")
  let name : String ← field j "name"
  let key := s!"totp:{sessionKey r}"
  let some p ← liftIO (ctx.attemptPending key) | fail (.badRequest "the setup expired; start again")
  let secret := Crypto.unhex p.value
  let now := (← liftIO nowSeconds).toNat
  let some _ := SecondFactor.totpMatch secret now 0 (← field j "code")
    | fail (.badRequest "wrong code; check that the phone's clock is right")
  ctx.dbM (Db.addTotp · name secret)
  liftIO (ctx.dropPending key)
  ok (Json.mkObj [("ok", true)])

def deleteFactor (ctx : AppContext) (r : Req) (id : Int) : ApiM ApiResponse := do
  checkPassword ctx (← field (← parseJson r.body) "password")
  if ← ctx.dbM (Db.deleteFactor · id) then ok (Json.mkObj [("ok", true)])
  else fail (.notFound "no such second factor")

def logout (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  if let some token := r.cookie sessionCookie then
    ctx.dbM fun db => Db.deleteSession db (Crypto.sha256Hex token)
  pure { body := Json.mkObj [("ok", true)]
         headers := #[("Set-Cookie", s!"{sessionCookie}={cookieAttrs ctx}; Max-Age=0")] }

/-! ## Handlers -/

/-- Whether each configured source stores what is sent (`Connector.Kind.outgoing`). -/
def outgoingStatuses (ctx : AppContext) : ApiM (Array (String × Json)) :=
  ctx.dbM fun db => ctx.config.sources.mapM fun s => do
    let some k := Connector.kind? s.kind | return (s.name, Json.mkObj [("state", "unsupported")])
    return (s.name, ← k.outgoing s db)

/-- Sources whose notifications cannot be known to be answered. -/
def unknownAnswers (statuses : Array (String × Json)) : Array String :=
  statuses.filterMap fun (n, st) => if Connector.answersKnown st then none else some n

/-- Not answered, from a source that cannot tell, is unknown: `answered` is `null`. -/
def withAnswers (unknown : Array String) (n : Notification) : Notification :=
  if unknown.contains n.source && n.answered == some false then { n with answered := none }
  else n

/-- A time in a query: Unix seconds, a day (`2026-12-05`, its start in UTC), or an ISO 8601
    timestamp (`2026-12-05T08:00:00+01:00`). -/
def parseTime (s : String) : Option Int :=
  s.toInt? <|> parseIso8601 s <|> parseIso8601 (s ++ "T00:00:00Z")

/-- `GET /api/notifications`: a page of notifications, newest first, and the cursor of the next
    one (`next`, passed back as `before`). Filters, all optional and combinable: `state` (`inbox`,
    `unread`, `sent`, `archived`, `starred`, `all`), `direction` (`in`, the default -- or `out`
    with `state=sent` --, `out`, `all`), `unanswered=1` (received and not answered, from sources
    that can tell), `source`, `kind`, `label`, `thread`, `since` and `until` (see `parseTime`;
    `until` is exclusive), `author` and `q` (a text search, see `Angelia.Search` for the syntax;
    a query it cannot read is a 400). Also `sort` (`newest`, `oldest`, `arrived`), `limit` (at
    most 500) and `preview=1`. -/
def listNotifications (ctx : AppContext) (scope : Scope) (r : Req) : ApiM ApiResponse := do
  let num (k : String) : ApiM (Option Int) := match r.query k with
    | some v => if v.isEmpty then pure none else some <$> parseId v
    | none => pure none
  let nonEmpty (k : String) := (r.query k).filter (!·.isEmpty)
  -- The cursor is `<time>.<id>` of the last item of the previous page.
  let before ← match nonEmpty "before" with
    | none => pure none
    | some c => match c.splitOn "." |>.map String.toInt? with
      | [some t, some id] => pure (some (t, id))
      | _ => fail (.badRequest "invalid 'before' cursor")
  let sort := (nonEmpty "sort").getD "newest"
  if !["newest", "oldest", "arrived"].contains sort then
    fail (.badRequest "'sort' is one of newest, oldest, arrived")
  let state := (nonEmpty "state").getD "inbox"
  -- What was sent is shown only when asked for, or in the sent folder.
  let direction := (nonEmpty "direction").getD (if state == "sent" then "out" else "in")
  if !["in", "out", "all"].contains direction then
    fail (.badRequest "'direction' is one of in, out, all")
  let unanswered := ["1", "true"].contains ((r.query "unanswered").getD "")
  let unknown := unknownAnswers (← outgoingStatuses ctx)
  let search (k : String) : ApiM (Option Search.Query) := match nonEmpty k with
    | none => pure none
    | some v => match Search.parse v with
      | .ok q => pure (some q)
      | .error e => fail (.badRequest s!"'{k}': {e}")
  let time (k : String) : ApiM (Option Int) := match nonEmpty k with
    | none => pure none
    | some v => match parseTime v with
      | some t => pure (some t)
      | none => fail (.badRequest s!"'{k}' is Unix seconds, a date or an ISO 8601 time")
  let f : Db.Filter := {
    q := ← search "q", author := ← search "author", kind := nonEmpty "kind"
    since := ← time "since", «until» := ← time "until"
    source := nonEmpty "source", thread := nonEmpty "thread"
    label := ← num "label", before, sort, state, direction, unanswered
    unknownAnswers := unknown
    limit := ((← num "limit").map Int.toNat).getD 100
    preview := ["1", "true"].contains ((r.query "preview").getD "") }
  let ns := (← ctx.dbM (Db.listNotifications · scope f)).map (withAnswers unknown)
  ok (Json.mkObj [("notifications", toJson ns),
    ("next", toJson (if ns.size < f.limit then none
      else ns.back?.map fun n => s!"{n.time}.{n.id}"))])

/-- A notification the scope cannot see is reported as missing, not as forbidden, so a token cannot
    probe which ids exist outside its scope. -/
def visible (ctx : AppContext) (scope : Scope) (id : Int) : ApiM Notification := do
  let some n ← ctx.dbM (Db.getNotification · scope id) | fail (.notFound "no such notification")
  pure n

def getNotification (ctx : AppContext) (scope : Scope) (id : Int) (withRaw : Bool) :
    ApiM ApiResponse := do
  let n := withAnswers (unknownAnswers (← outgoingStatuses ctx)) (← visible ctx scope id)
  let raw ← if withRaw then ctx.dbM (Db.rawPayload · id) else pure none
  ok ((toJson n).setObjVal! "raw" (toJson raw))

/-- A `Content-Disposition` that makes the browser save the file, under its name: an ASCII
    fallback, and the name itself in RFC 5987 form. -/
def downloadDisposition (name : String) : String :=
  let fallback := String.ofList (name.toList.map fun c =>
    if c.toNat ≥ 0x20 && c.toNat < 0x7F && c != '"' && c != '\\' then c else '_')
  let unreserved (b : UInt8) : Bool :=
    let c := Char.ofNat b.toNat
    c.isAlphanum || c == '-' || c == '.' || c == '_' || c == '~'
  let hex := "0123456789ABCDEF".toList.toArray
  let encoded := name.toUTF8.foldl (fun s b =>
    if unreserved b then s.push (Char.ofNat b.toNat)
    else s.push '%' |>.push hex[b.toNat / 16]! |>.push hex[b.toNat % 16]!) ""
  s!"attachment; filename=\"{fallback}\"; filename*=UTF-8''{encoded}"

/-- `GET /api/notifications/<id>/attachments/<n>`: attachment `n` of a mail, extracted from the
    stored message. What a sender put in a mail must never run as this site, so it is always a
    download -- never shown inline -- and its type is passed on only if it is a plain media type,
    with sniffing off and a sandboxing CSP should a browser render it anyway. -/
def getAttachment (ctx : AppContext) (scope : Scope) (id index : Int) : ApiM ApiResponse := do
  discard <| visible ctx scope id
  if index < 0 then fail (.notFound "no such attachment")
  let raw := (← ctx.dbM (Db.rawPayload · id)).bind (·.getObjValAs? String "raw" |>.toOption)
  let some (a, bytes) := raw.bind (Mail.attachmentAt · index.toNat)
    | fail (.notFound "no such attachment")
  let plain := a.mime.toList.all (fun c => c.isAlphanum || "/.+-_".toList.contains c)
    && (a.mime.splitOn "/").length == 2
  pure { bytes := some bytes, headers := #[
    ("Content-Type", if plain then a.mime else "application/octet-stream"),
    ("Content-Disposition", downloadDisposition a.name),
    ("X-Content-Type-Options", "nosniff"),
    ("Content-Security-Policy", "sandbox; default-src 'none'")] }

def patchNotifications (ctx : AppContext) (scope : Scope) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  let ids : Array Int ← field j "ids"
  let read ← field? j "read"
  let archived ← field? j "archived"
  let starred ← field? j "starred"
  let changed ← ctx.dbM fun db => Db.setFlags db scope ids read archived starred
  liftIO (bumpChanges (some changed))
  -- Read here, read where it came from.
  if read.isSome then liftIO (Connector.writeBackRead ctx.config.sources ctx.config.dbPath changed)
  ok (Json.mkObj [("updated", changed.size)])

/-- Attach or detach a label. Under a label scope only the scope's own labels can be touched;
    detaching one may take the notification out of the token's sight, which is allowed. -/
def setLabel (ctx : AppContext) (scope : Scope) (id label : Int) (on : Bool) : ApiM ApiResponse := do
  discard <| visible ctx scope id
  if !scope.allowsLabel label then fail (.forbidden "label outside this token's scope")
  ctx.dbM (Db.setLabel · id label on)
  liftIO (bumpChanges (some #[id]))
  ok (Json.mkObj [("ok", true)])

def createLabel (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  let name : String ← field j "name"
  let color := ((← field? j "color") : Option String).getD "#6b7280"
  ok (toJson (← ctx.dbM fun db => Db.createLabel db name color))

def createRule (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  let id ← ctx.dbM fun db => do
    Db.createRule db (← IO.ofExcept (j.getObjValAs? String "name"))
      ((j.getObjValAs? Bool "enabled").toOption.getD true)
      ((j.getObjValAs? Int "position").toOption.getD 0)
      (← IO.ofExcept (j.getObjValAs? RuleSpec "spec"))
  ok (Json.mkObj [("id", id)])

def updateRule (ctx : AppContext) (id : Int) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  let name ← field? j "name"
  let enabled ← field? j "enabled"
  let position ← field? j "position"
  let spec ← field? j "spec"
  ctx.dbM fun db => Db.updateRule db id name enabled position spec
  ok (Json.mkObj [("ok", true)])

def sources (ctx : AppContext) (scope : Scope) : ApiM ApiResponse := do
  let health ← match ← ctx.dbM Db.listHealth with
    | .arr hs => pure (hs.filter fun h =>
        scope.allowsSource ((h.getObjValAs? String "source").toOption.getD ""))
    | _ => pure #[]
  let outgoing ← outgoingStatuses ctx
  ok (Json.mkObj [
    ("configured", toJson ((ctx.config.sources.filter (scope.allowsSource ·.name)).map fun s =>
      let st := ((outgoing.find? (·.1 == s.name)).map (·.2)).getD Json.null
      Json.mkObj [("name", s.name), ("kind", s.kind), ("enabled", s.enabled),
        ("canSend", ((Connector.kind? s.kind).map (·.canSend s)).getD false),
        ("canDraft", ((Connector.kind? s.kind).map (·.canDraft s)).getD false),
        ("outgoing", st), ("answersKnown", Connector.answersKnown st)])),
    ("health", toJson health)])

/-- `POST /api/tokens` body: `{"name": ..., "scope": {"sources": [...]|null,
    "labels": [...]|null, "write": bool}}`. Unknown sources and labels are refused rather than
    stored, since a typo would otherwise silently produce a token that sees nothing. -/
def createToken (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  let j ← parseJson r.body
  let name : String ← field j "name"
  if name.trimAscii.isEmpty then fail (.badRequest "a token needs a name")
  let scope : Scope := (← field? j "scope").getD {}
  for src in scope.sources.getD #[] do
    if !ctx.config.sources.any (·.name == src) then fail (.badRequest s!"no source named '{src}'")
  let labels ← ctx.dbM Db.listLabels
  for l in scope.labels.getD #[] do
    if !labels.any (·.id == l) then fail (.badRequest s!"no label with id {l}")
  let token := tokenPrefix ++ (← liftIO (randomToken 32))
  let id ← ctx.dbM (Db.createToken · name (Crypto.sha256Hex token) scope)
  -- The only time the token itself is ever seen.
  ok (Json.mkObj [("id", id), ("name", name), ("token", token), ("scope", toJson scope)])

/-- `POST /api/ingest/<source>` — the extension point for sources implemented outside angelia.
    Body: `{"externalId": "...", "notification": {"title": ..., ...}, ...anything else}`; the
    whole body is stored as the raw event. A batch is a JSON array of such objects. -/
def ingest (ctx : AppContext) (sourceName : String) (r : Req) : ApiM ApiResponse := do
  let some source := ctx.config.sources.find? (·.name == sourceName)
    | fail (.notFound s!"no source named '{sourceName}'")
  let some kind := Connector.kind? source.kind | fail (.server s!"unknown kind '{source.kind}'")
  let some expected ← liftIO (secret source.settings "token")
    | fail (.unauthorized s!"source '{sourceName}' has no ingest token configured")
  -- Compared as digests, so the time taken says nothing about how much of the token matched.
  let digest (t : String) := Crypto.sha256 t.toUTF8
  if (r.bearer.map digest) != some (digest expected) then fail (.unauthorized "invalid ingest token")
  let j ← parseJson r.body
  let items := match j with
    | .arr xs => xs
    | x => #[x]
  let events ← items.mapM fun item => do
    let externalId : String ← field item "externalId"
    -- Reject what would not normalise, rather than storing an event that never shows up.
    match kind.normalize item with
    | .error e => fail (.badRequest s!"{externalId}: {e}")
    | .ok _ => pure ({ externalId, payload := item } : RawEvent)
  let n ← ctx.dbM fun db => do
    let cctx : ConnectorCtx := { source, dbPath := ctx.config.dbPath, db
                                 normalize := kind.normalize, stop := ← IO.mkRef false }
    cctx.health "ok" (some "last push accepted")
    cctx.ingest events
  ok (Json.mkObj [("received", events.size), ("new", n)])

/-! ## Sending

The same for every source: a draft (`Angelia.Draft`) goes to the source's kind, which sends it its
own way and returns the raw event of what it sent; that is stored like anything received, as an
outgoing notification, and returned. Which sources can send is the kind's to say
(`Connector.Kind.canSend`), and `/api/sources` reports it. A token sends only with `send` in its
scope, only through sources in it, and answers only what it can see. -/

/-- A source by name, its kind, and whether it can send. -/
def sendingSource (ctx : AppContext) (scope : Scope) (name : String) :
    ApiM (SourceConfig × Connector.Kind) := do
  let some source := ctx.config.sources.find? (·.name == name)
    | fail (.notFound s!"no source named '{name}'")
  if !scope.allowsSource name then fail (.notFound s!"no source named '{name}'")
  let some kind := Connector.kind? source.kind | fail (.server s!"unknown kind '{source.kind}'")
  if !kind.canSend source then fail (.badRequest s!"source '{name}' cannot send")
  pure (source, kind)

/-- A notification to reply to, its source and kind, and its raw payload. -/
def replyContext (ctx : AppContext) (scope : Scope) (id : Int) :
    ApiM (Notification × SourceConfig × Connector.Kind × Json) := do
  let n ← visible ctx scope id
  let (source, kind) ← sendingSource ctx scope n.source
  let some payload ← ctx.dbM (Db.rawPayload · id) | fail (.notFound "no such notification")
  pure (n, source, kind, payload)

/-- The prefilled reply, `?all=1` to everyone the original went to. -/
def replyDraft (ctx : AppContext) (scope : Scope) (id : Int) (all : Bool) : ApiM Draft := do
  let (_, source, kind, payload) ← replyContext ctx scope id
  let some d := kind.replyDraft source payload all
    | fail (.badRequest "this notification cannot be answered")
  pure d

/-- That no recipient is blank and nothing carries a line break into a header. -/
def checkHeaderFields (d : Draft) : ApiM Unit := do
  for a in d.to ++ d.cc ++ d.bcc do
    if a.trimAscii.isEmpty || a.any (fun c => c == '\r' || c == '\n') then
      fail (.badRequest s!"not a recipient: {a}")
  if d.subject.any (fun c => c == '\r' || c == '\n') then
    fail (.badRequest "the subject cannot contain a line break")

/-- A draft from a request body, each field taken from `base` where the body leaves it out. Whether
    its recipients are ones the source can send to is the source's to say (`Kind.checkDraft`);
    here, only that there is one, and that nothing carries a line break into a header. -/
def draftFrom (j : Json) (base : Draft := {}) : ApiM Draft := do
  let d : Draft := {
    to := (← field? j "to").getD base.to, cc := (← field? j "cc").getD base.cc
    bcc := (← field? j "bcc").getD base.bcc
    subject := (← field? j "subject").getD base.subject
    body := (← field? j "body").getD base.body }
  if (d.to ++ d.cc ++ d.bcc).isEmpty then
    fail (.badRequest "a message needs a recipient ('to', 'cc' or 'bcc')")
  checkHeaderFields d
  pure d

/-- Send through a source, store what was sent, and answer with its notification. -/
def sendAndStore (ctx : AppContext) (source : SourceConfig) (kind : Connector.Kind) (d : Draft)
    (original : Option Json) : ApiM ApiResponse := do
  if let .error e := kind.checkDraft d then fail (.badRequest e)
  -- Not under the database lock: talking to a mail server takes seconds.
  let ev ← match ← liftIO ((kind.send source ctx.config.dbPath d original).toBaseIO) with
    | .ok ev => pure ev
    | .error e => fail (.badGateway s!"not sent: {e}")
  let n ← ctx.dbM fun db => do
    let cctx : ConnectorCtx := { source, dbPath := ctx.config.dbPath, db
                                 normalize := kind.normalize, stop := ← IO.mkRef false }
    discard <| cctx.ingest #[ev]
    let some id ← Db.notificationIdOf db source.name ev.externalId | return none
    Db.getNotification db Scope.full id
  match n with
  | some n => ok (toJson n)
  -- Sent, but what was sent did not normalise: not the sender's problem.
  | none => ok (Json.mkObj [("sent", true)])

/-! ## Drafts

Kept apart from sending, so that a client -- or a proxy in front of angelia, such as kleis -- can
be allowed one and not the other. Drafts have paths of their own, which nothing else uses:

* `POST /api/sources/<name>/drafts` stores a draft in the source -- for mail, in the drafts
  folder, flagged `\Draft` -- and never sends it. Body: `{"to", "cc", "bcc": [addresses],
  "subject", "body", "in_reply_to": <notification id>, "all": bool, "quote": bool,
  "attachments": [{"filename", "contentType", "content": <base64>}]}`, every field optional.
  With `in_reply_to` (a notification of the same source the token can see) the draft answers
  it: `In-Reply-To` and `References` from the original, and whatever the body leaves out from
  the prefilled reply -- recipients (`all` for everyone), `Re: <subject>`, and the original
  quoted under the body unless `quote` is false. Answers `201` with the draft as listed. Files
  over `maxAttachmentBytes` each, or `maxTotalAttachmentBytes` together, are a `413`.
* `GET /api/sources/<name>/drafts`: the drafts stored so, newest first: `id`, `source`,
  `createdAt`, `messageId`, `folder`, `to`, `cc`, `bcc`, `subject`, `inReplyTo`, `attachments`
  (file names).
* `DELETE /api/sources/<name>/drafts/<id>`: deletes one of those -- only those: it is found in
  the folder by its `Message-ID` and the `\Draft` flag. `found` says whether it was still there
  (it may have been sent or deleted in a mail program meanwhile), `removed` whether it is gone
  now: a server without UIDPLUS gets it only marked `\Deleted` (`markedDeleted`). Either way it
  is no longer listed.

A token lists and deletes only the drafts it stored; a session all of them.

A token needs `drafts` in its scope, and the source in it; `send` neither gives nor needs it.
Which sources can keep drafts is the kind's to say (`Connector.Kind.canDraft`; every IMAP
source), and `/api/sources` reports it as `canDraft`. `docs/drafts.md` documents all of it,
with routes for a kleis manifest that allow drafts and not sending. -/

/-- A source by name, its kind, and whether it can keep drafts. -/
def draftingSource (ctx : AppContext) (scope : Scope) (name : String) :
    ApiM (SourceConfig × Connector.Kind) := do
  let some source := ctx.config.sources.find? (·.name == name)
    | fail (.notFound s!"no source named '{name}'")
  if !scope.allowsSource name then fail (.notFound s!"no source named '{name}'")
  let some kind := Connector.kind? source.kind | fail (.server s!"unknown kind '{source.kind}'")
  if !kind.canDraft source then fail (.badRequest s!"source '{name}' cannot keep drafts")
  pure (source, kind)

/-- The size of what base64 text decodes to, if it is base64 as RFC 4648 writes it, line breaks
    allowed: decoding skips anything else, which would silently turn a mistake into a different
    file. A fold over the text, which keeps nothing per character: it can be megabytes. -/
def base64Size? (s : String) : Option Nat :=
  -- Characters (padding included), padding so far, whether it is base64 so far.
  let (count, pad, ok) := s.foldl (fun (st : Nat × Nat × Bool) c =>
    let (count, pad, ok) := st
    if !ok || c.isWhitespace then st
    else if c == '=' then (count + 1, pad + 1, pad < 2)
    else if pad == 0 && (c.isAlphanum || c == '+' || c == '/') then (count + 1, pad, true)
    else (count, pad, false)) (0, 0, true)
  if ok && count % 4 == 0 then some (count / 4 * 3 - pad) else none

def isBase64 (s : String) : Bool := (base64Size? s).isSome

def formatBytes (n : Nat) : String :=
  if n ≥ 1024 * 1024 && n % (1024 * 1024) == 0 then s!"{n / (1024 * 1024)} MiB"
  else if n ≥ 1024 && n % 1024 == 0 then s!"{n / 1024} KiB"
  else s!"{n} bytes"

/-- The attachments of a request: `[{"filename", "contentType", "content": <base64>}]`, each
    checked -- its size from the base64 text, before anything is decoded -- against the
    configured limits: one file at most `maxAttachmentBytes`, all of them together at most
    `maxTotalAttachmentBytes`. -/
def attachmentsFrom (config : Config) (files : Array Json) :
    ApiM (Array Mail.OutgoingAttachment) := do
  let mut out := #[]
  let mut total := 0
  for j in files do
    let filename : String ← field j "filename"
    if filename.trimAscii.isEmpty then fail (.badRequest "an attachment needs a 'filename'")
    let contentType : String := ((← field? j "contentType").getD "application/octet-stream").toLower
    if !Mail.validContentType contentType then
      fail (.badRequest s!"not a content type: {contentType}")
    let content : String ← field j "content"
    let some size := base64Size? content
      | fail (.badRequest s!"'{filename}': 'content' is not base64")
    if size > config.maxAttachmentBytes then
      fail (.tooLarge s!"'{filename}' is {size} bytes; a file may be at most \
        {formatBytes config.maxAttachmentBytes}")
    total := total + size
    if total > config.maxTotalAttachmentBytes then
      fail (.tooLarge s!"the attachments come to more than \
        {formatBytes config.maxTotalAttachmentBytes}, the most a draft may carry")
    out := out.push { filename, contentType, data := Mail.base64Decode content }
  pure out

/-- Store a draft in the source and list it as stored through the API, by `owner`. -/
def storeInSource (ctx : AppContext) (owner : Db.DraftOwner) (source : SourceConfig)
    (kind : Connector.Kind) (d : Draft) (attachments : Array Mail.OutgoingAttachment)
    (original : Option Json) (inReplyTo : Option Int) : ApiM Db.ApiDraft := do
  -- Not under the database lock: talking to a mail server takes seconds.
  let saved ← match ← liftIO ((kind.saveDraft source ctx.config.dbPath d attachments original).toBaseIO) with
    | .ok saved => pure saved
    | .error e => fail (.badGateway s!"draft not stored: {e}")
  let content := (toJson saved).mergeObj (Json.mkObj [
    ("to", toJson d.to), ("cc", toJson d.cc), ("bcc", toJson d.bcc), ("subject", d.subject),
    ("inReplyTo", toJson inReplyTo), ("attachments", toJson (attachments.map (·.filename)))])
  let tokenId := match owner with
    | .token t => some t
    | .anyone => none
  ctx.dbM (Db.addDraft · source.name tokenId content)

/-- `POST /api/sources/<name>/drafts`: store a draft in the source, never send it. -/
def createDraft (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (name : String)
    (r : Req) : ApiM ApiResponse := do
  let (source, kind) ← draftingSource ctx scope name
  let j ← parseJson r.body
  let inReplyTo : Option Int ← match ← field? j "in_reply_to" with
    | some id => pure (some id)
    | none => field? j "inReplyTo"
  let all := ((← field? j "all") : Option Bool).getD false
  let quote := ((← field? j "quote") : Option Bool).getD true
  let (base, original) ← match inReplyTo with
    | none => pure (({} : Draft), none)
    | some id =>
      let n ← visible ctx scope id
      if n.source != name then
        fail (.badRequest s!"notification {id} is not from source '{name}'")
      let some payload ← ctx.dbM (Db.rawPayload · id) | fail (.notFound "no such notification")
      let some d := kind.replyDraft source payload all
        | fail (.badRequest "this notification cannot be answered")
      pure (d, some payload)
  let quoted := if quote then base.body else ""
  let body := match ← field? j "body" with
    | some b => b ++ quoted
    | none => quoted
  let d : Draft := {
    to := (← field? j "to").getD base.to, cc := (← field? j "cc").getD base.cc
    bcc := (← field? j "bcc").getD #[], subject := (← field? j "subject").getD base.subject
    body }
  checkHeaderFields d
  if let .error e := kind.checkDraft d then fail (.badRequest e)
  let attachments ← attachmentsFrom ctx.config (((← field? j "attachments") : Option (Array Json)).getD #[])
  let stored ← storeInSource ctx owner source kind d attachments original inReplyTo
  pure { status := .created, body := toJson stored }

/-- Delete a draft stored through the API, in the source and from the list. -/
def removeFromSource (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (name : String)
    (id : Int) : ApiM DraftDeletion := do
  let (source, kind) ← draftingSource ctx scope name
  let some stored ← ctx.dbM (Db.getDraft · name id owner) | fail (.notFound "no such draft")
  let some saved := stored.saved | fail (.server "the stored draft is unreadable")
  let result ← match ← liftIO ((kind.deleteDraft source ctx.config.dbPath saved).toBaseIO) with
    | .ok result => pure result
    | .error e => fail (.badGateway s!"draft not deleted: {e}")
  discard <| ctx.dbM (Db.deleteDraft · name id)
  pure result

/-- What deleting a draft in its source did, as `DELETE /api/sources/<name>/drafts/<id>` says. -/
def deletionJson (result : DraftDeletion) : Json :=
  Json.mkObj <| [("deleted", (true : Json)), ("found", toJson (result != .gone)),
    ("removed", toJson (result == .removed))] ++
    if result == .marked then [("markedDeleted", (true : Json)), ("note", toJson
      "the server cannot remove one message alone (no UIDPLUS), so the draft is only flagged \
       \\Deleted; your mail program removes it when it next expunges the folder")]
    else []

/-- `DELETE /api/sources/<name>/drafts/<id>`: delete a draft stored through the API, in the
    source and from the list. -/
def deleteDraft (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (name : String)
    (id : Int) : ApiM ApiResponse := do
  ok (deletionJson (← removeFromSource ctx scope owner name id))

/-! ## Messages being written

What the web interface saves while a message is written -- a new one or a reply, through any
source that can send -- so that closing it, a reload or another device loses nothing:

* `GET /api/drafts`: the messages being written, last changed first; each a `ComposeDraft`
  (`source`, `to`, `cc`, `bcc`, `subject`, `body`, `inReplyTo`, `all`, `mailDraft`,
  `staleMailDrafts`) with its `id`, `createdAt`, `updatedAt`, `key` and `rev`.
  `GET /api/drafts/<id>`: one of them. One that cannot be read is left out (and logged), and
  is `410` by its id.
* `POST /api/drafts` keeps a new one (`201`); `PUT /api/drafts/<id>` replaces what one holds.
  Body: a `ComposeDraft`, every field optional but `source`, which must be one that can send;
  `inReplyTo` a notification of that source. Nothing need be finished: an address half typed is
  kept as typed. At most `ComposeDraft.maxBytes` of text (`413`), and `Db.maxComposePerOwner`
  drafts for a token or the session (`409`). With `key` and `rev`, as the web interface saves:
  a `POST` with a key kept before changes that draft, and an older save under the same key
  changes nothing (`Db.saveCompose`).
* `DELETE /api/drafts/<id>` discards one, even one that cannot be read.
* `POST /api/drafts/<id>/mail` stores a copy in the source's drafts folder, as
  `POST /api/sources/<name>/drafts` does (with the text as written, the quote already in it),
  for a mail program to finish; the copy stored before is deleted, and `mailDraft` is the new
  one. A copy that cannot be deleted is kept in `staleMailDrafts`, to try again. Only for sources
  that keep drafts (`canDraft`).

Sending with `"draft": <id>` in the body of `POST /api/notifications/<id>/reply` or
`POST /api/sources/<name>/messages` discards that draft once the message is sent -- if it is that
message's (`400` before sending otherwise) -- and so does `DELETE /api/drafts/<id>`: both also
delete its copies in the drafts folder; that failing does not fail them (the answer says so,
under `mailDraft`).

They are kept here and not in the source: saving as one types would store a new message in the
drafts folder every few seconds, and on a server without UIDPLUS leave each old one only
flagged `\Deleted` (see "Drafts" above). The copy in the folder is made when asked for.

The same permission as drafts kept in a source: `drafts` in a token's scope, and the source in
it; a token sees only the drafts it saved, a session all of them; a draft whose source, or whose
notification answered, is outside the scope is `404`. Sealed in the database like everything
else (`Db.StoredCompose`). -/

/-- A message being written, from a request body: through a source the scope sees and that can
    send, answering a notification of it the scope sees; with the web interface's `key` and `rev`
    for it, if it gives them (see `Db.saveCompose`). -/
def composeFrom (ctx : AppContext) (scope : Scope) (r : Req) :
    ApiM (ComposeDraft × Option String × Nat) := do
  let j ← parseJson r.body
  let d : ComposeDraft ← match fromJson? j with
    | .ok d => pure d
    | .error e => fail (.badRequest e)
  let key : Option String ← field? j "key"
  if let some k := key then
    if k.isEmpty || k.length > 100 then fail (.badRequest "key: 1 to 100 characters")
  let rev : Nat := ((← field? j "rev") : Option Nat).getD 0
  discard <| sendingSource ctx scope d.source
  if d.size > ComposeDraft.maxBytes then
    fail (.tooLarge s!"a draft may hold at most {formatBytes ComposeDraft.maxBytes} of text")
  if let some id := d.inReplyTo then
    let n ← visible ctx scope id
    if n.source != d.source then
      fail (.badRequest s!"notification {id} is not from source '{d.source}'")
  -- Which copies in the drafts folder it has are for angelia to keep track of.
  pure ({ d with mailDraft := none, staleMailDrafts := #[] }, key, rev)

/-- Whether the scope sees a message being written: its source, and the notification it answers. -/
def composeInScope (ctx : AppContext) (scope : Scope) (d : ComposeDraft) : ApiM Bool := do
  if !scope.allowsSource d.source then return false
  match d.inReplyTo with
  | none => return true
  | some id => return (← ctx.dbM (Db.getNotification · scope id)).isSome

/-- The messages being written that `owner` may see and that are within the scope. -/
def composeDrafts (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) :
    ApiM (Array Db.StoredCompose) := do
  (← ctx.dbM (Db.listCompose · owner)).filterM (composeInScope ctx scope ·.draft)

/-- A message being written that `owner` may see within the scope, by id, to change or discard:
    `none` if it cannot be read, which may still be replaced or discarded if its source -- stored
    plain -- is in the scope. -/
def composeRow (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (id : Int) :
    ApiM (Option Db.StoredCompose) := do
  let some (source, d) ← ctx.dbM (Db.getComposeRow · id owner) | fail (.notFound "no such draft")
  if !scope.allowsSource source then fail (.notFound "no such draft")
  if let some d := d then
    if !(← composeInScope ctx scope d.draft) then fail (.notFound "no such draft")
  pure d

def composeDraft (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (id : Int) :
    ApiM Db.StoredCompose := do
  let some d ← composeRow ctx scope owner id
    | fail (.gone s!"draft {id} cannot be read; it can only be replaced or discarded")
  pure d

/-- Delete a copy of a message being written in a drafts folder: what that did, or why it did not
    (an `error`, to try again). Only what the source said settles it -- that the copy is deleted,
    or was not there -- or a copy angelia has no record of any more, which was deleted in the
    source before its record was (through `DELETE /api/sources/<name>/drafts/<id>`). One this
    request cannot reach -- a source outside the scope, or a copy another token or the session
    stored -- is not gone, and is an `error`. -/
def removeCopy (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (c : MailCopy) :
    IO (Except Json Json) := do
  match ← (removeFromSource ctx scope owner c.source c.id).run with
  | .ok result => return .ok (deletionJson result)
  | .error (.notFound m) =>
    if ← ctx.withDb (Db.draftExists · c.source c.id) then
      return .error (Json.mkObj [("error", toJson s!"copy {c.id} in '{c.source}' not reachable: {m}")])
    return .ok (Json.mkObj [("deleted", true), ("found", false)])
  | .error e => return .error e.toResponse.body

def copyJson : Except Json Json → Json
  | .ok j | .error j => j

/-- Delete the copies a message being written has to delete (`staleMailDrafts`), and forget those
    that went; the others are tried again next time. What each did. -/
def cleanStale (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (d : Db.StoredCompose) :
    IO (Array (MailCopy × Except Json Json)) := do
  let results ← d.draft.staleMailDrafts.mapM fun c => return (c, ← removeCopy ctx scope owner c)
  let removed := results.filterMap fun (c, r) => if r matches .ok _ then some c else none
  if !removed.isEmpty then
    try ctx.withDb (Db.dropStaleCopies · d.id owner removed)
    catch e => log "server" s!"draft {d.id}: deleted copies not forgotten: {e}"
  for (c, r) in results do
    if let .error j := r then
      log "server" s!"draft {d.id}: copy {c.id} in '{c.source}' not deleted, kept to try again: \
        {j.compress}"
  return results

/-- Discard a message being written, and its copies in the drafts folder: what deleting those did,
    for the answer. Deleting a copy failing does not fail this, since what it follows -- sending,
    or discarding the draft -- is done; it is still listed under `/api/sources/<name>/drafts`. -/
def discardCompose (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (id : Int) :
    ApiM (List (String × Json)) := do
  discard <| composeRow ctx scope owner id
  let some d ← ctx.dbM (Db.deleteCompose · id owner) | fail (.notFound "no such draft")
  let some d := d | return []
  let copy ← match d.mailDraft with
    | some c => pure (some (copyJson (← liftIO (removeCopy ctx scope owner { source := d.source, id := c }))))
    | none => pure none
  let older ← d.staleMailDrafts.mapM fun c => do
    return copyJson (← liftIO (removeCopy ctx scope owner c))
  return [("mailDraft", toJson copy)] ++ if older.isEmpty then [] else [("olderMailDrafts", toJson older)]

/-- `POST /api/drafts` (`id` `none`) and `PUT /api/drafts/<id>`: keep what a message being written
    holds. A `POST` with the `key` of one kept already changes that one. -/
def saveCompose (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (id : Option Int)
    (r : Req) : ApiM ApiResponse := do
  if let some id := id then discard <| composeRow ctx scope owner id
  let (d, key, rev) ← composeFrom ctx scope r
  match ← ctx.dbM (Db.saveCompose · owner id key rev d) with
  | .saved stored created =>
    -- With a new source, its copy in the old one's folder is to go.
    let stored ← if stored.draft.staleMailDrafts.isEmpty then pure stored else
      discard <| liftIO (cleanStale ctx scope owner stored)
      pure ((← ctx.dbM (Db.getCompose · stored.id owner)).getD stored)
    pure { status := if created then .created else .ok, body := toJson stored }
  | .stale stored => ok (toJson stored)
  | .missing => fail (.notFound "no such draft")
  | .full => fail (.conflict s!"at most {Db.maxComposePerOwner} drafts are kept for each token, \
      and for the session: send or discard some first")

/-- `POST /api/drafts/<id>/mail`: a copy of a message being written in its source's drafts folder,
    in place of the one stored before. Only which copy it has is changed: the draft may be saved
    again while the copy is made, and is not undone. -/
def mailCopy (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (id : Int) :
    ApiM ApiResponse := do
  let stored ← composeDraft ctx scope owner id
  let d := stored.draft
  let (source, kind) ← draftingSource ctx scope d.source
  checkHeaderFields d.message
  if let .error e := kind.checkDraft d.message then fail (.badRequest e)
  -- Whether the scope sees it was checked with the draft.
  let original ← match d.inReplyTo with
    | some nid => ctx.dbM (Db.rawPayload · nid)
    | none => pure none
  let copy ← storeInSource ctx owner source kind d.message #[] original d.inReplyTo
  let mine : MailCopy := { source := d.source, id := copy.id }
  let some (updated, previous) ← ctx.dbM (Db.setComposeMail · id owner mine)
    | -- Discarded or sent, or moved to another source, while the copy was made: it is no one's.
      discard <| liftIO (removeCopy ctx scope owner mine)
      fail (.notFound "the draft was discarded, or its source changed, while the copy was made")
  -- The copy before this one, and any not deleted before.
  let results ← liftIO (cleanStale ctx scope owner updated)
  let previous := previous.bind fun p => (results.find? (·.1 == p)).map (copyJson ·.2)
  let updated := (← ctx.dbM (Db.getCompose · id owner)).getD updated
  ok (Json.mkObj [("draft", toJson updated), ("mailDraft", toJson copy), ("previous", toJson previous)])

/-- The draft a send request names (`"draft": <id>`), to discard once it is sent: only if it is
    this message's, through `source` and answering `inReplyTo`; another message's is refused before
    anything is sent. One not there (any more) is nothing to discard. -/
def draftToDiscard (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (j : Json)
    (source : String) (inReplyTo : Option Int) : ApiM (Option Int) := do
  let some id ← (field? j "draft" : ApiM (Option Int)) | return none
  -- A token without `drafts` has none.
  if !scope.drafts then return none
  let some d ← ctx.dbM (Db.getCompose · id owner) | return none
  if !(← composeInScope ctx scope d.draft) then return none
  if d.draft.source != source || d.draft.inReplyTo != inReplyTo then
    fail (.badRequest s!"draft {id} is not this message's: it is written through \
      '{d.draft.source}'{match d.draft.inReplyTo with
        | some n => s!", answering notification {n}" | none => ", as a new message"}")
  return some id

/-- Discard the draft of what was sent, if it named one; deleting it failing fails nothing. -/
def afterSending (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (draft : Option Int)
    (resp : ApiResponse) : ApiM ApiResponse := do
  let some id := draft | return resp
  match ← liftIO (discardCompose ctx scope owner id).run with
  | .ok fields => return { resp with body := fields.foldl (fun b (k, v) => b.setObjVal! k v) resp.body }
  | .error _ => return resp

/-- `POST /api/notifications/<id>/reply`: the prefilled reply (`"all": true` for everyone), with
    whatever the body gives instead -- usually just `body`. With `"draft": <id>`, that message
    being written is discarded once this is sent. -/
def reply (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (id : Int) (r : Req) :
    ApiM ApiResponse := do
  let j ← parseJson r.body
  let all := ((← field? j "all") : Option Bool).getD false
  let (_, source, kind, payload) ← replyContext ctx scope id
  let draft ← draftToDiscard ctx scope owner j source.name (some id)
  let base := (kind.replyDraft source payload all).getD {}
  afterSending ctx scope owner draft (← sendAndStore ctx source kind (← draftFrom j base) (some payload))

/-- `POST /api/sources/<name>/messages`: a new message, `{"to", "cc", "bcc", "subject", "body"}`,
    and `"draft"` as for `reply`. -/
def compose (ctx : AppContext) (scope : Scope) (owner : Db.DraftOwner) (name : String) (r : Req) :
    ApiM ApiResponse := do
  let (source, kind) ← sendingSource ctx scope name
  let j ← parseJson r.body
  let draft ← draftToDiscard ctx scope owner j source.name none
  afterSending ctx scope owner draft (← sendAndStore ctx source kind (← draftFrom j) none)

/-- The first path segments of the routes only a logged-in session may use. -/
def sessionOnly : List String := ["second-factors", "tokens", "labels", "rules", "views"]

def dispatch (ctx : AppContext) (r : Req) : ApiM ApiResponse := do
  match r.method, r.segments with
  | .post, ["login"] => login ctx r
  | .post, ["logout"] => logout ctx r
  | .post, ["login", "second-factor"] => loginSecondFactor ctx r
  | _, _ =>
  if !(← liftIO Vault.unlocked) then fail .locked
  match r.method, r.segments with
  | .post, ["ingest", source] => ingest ctx source r
  | _, _ =>
  let some principal ← liftIO (ctx.authenticate r) | fail (.unauthorized "not logged in")
  let scope := principal.scope
  -- Everything that shapes the whole inbox (labels, rules, views, tokens) is the owner's, i.e. a
  -- logged-in session's. Tokens read and triage notifications within their scope, nothing else.
  let requireSession : ApiM Unit := match principal with
    | .session => pure ()
    | .token .. => fail (.forbidden "only a logged-in session may do this")
  let requireWrite : ApiM Unit :=
    if scope.write then pure () else fail (.forbidden "this token is read-only")
  let requireSend : ApiM Unit :=
    if scope.send then pure () else fail (.forbidden "this token may not send messages")
  let requireDrafts : ApiM Unit :=
    if scope.drafts then pure () else fail (.forbidden "this token may not keep drafts")
  -- A token sees the drafts it stored, and no other's; a session sees them all.
  let draftOwner : Db.DraftOwner := match principal with
    | .session => .anyone
    | .token id _ => .token id
  match r.method, r.segments with
  | .get, ["me"] => ok principal.toJson
  | .get, ["notifications"] => listNotifications ctx scope r
  | .patch, ["notifications"] => requireWrite; patchNotifications ctx scope r
  | .get, ["notifications", id] =>
    getNotification ctx scope (← parseId id) (["1", "true"].contains ((r.query "raw").getD ""))
  | .get, ["notifications", id, "attachments", n] =>
    getAttachment ctx scope (← parseId id) (← parseId n)
  | .get, ["notifications", id, "reply"] =>
    let all := ["1", "true"].contains ((r.query "all").getD "")
    ok (toJson (← replyDraft ctx scope (← parseId id) all))
  | .post, ["notifications", id, "reply"] => requireSend; reply ctx scope draftOwner (← parseId id) r
  | .post, ["sources", name, "messages"] => requireSend; compose ctx scope draftOwner name r
  | .get, ["drafts"] => requireDrafts; ok (toJson (← composeDrafts ctx scope draftOwner))
  | .post, ["drafts"] => requireDrafts; saveCompose ctx scope draftOwner none r
  | .get, ["drafts", id] => requireDrafts; ok (toJson (← composeDraft ctx scope draftOwner (← parseId id)))
  | .put, ["drafts", id] => requireDrafts; saveCompose ctx scope draftOwner (some (← parseId id)) r
  | .delete, ["drafts", id] =>
    requireDrafts
    ok (Json.mkObj ([("deleted", (true : Json))] ++ (← discardCompose ctx scope draftOwner (← parseId id))))
  | .post, ["drafts", id, "mail"] => requireDrafts; mailCopy ctx scope draftOwner (← parseId id)
  | .post, ["sources", name, "drafts"] => requireDrafts; createDraft ctx scope draftOwner name r
  | .get, ["sources", name, "drafts"] =>
    requireDrafts
    discard <| draftingSource ctx scope name
    ok (toJson (← ctx.dbM (Db.listDrafts · name draftOwner)))
  | .delete, ["sources", name, "drafts", id] =>
    requireDrafts; deleteDraft ctx scope draftOwner name (← parseId id)
  | .put, ["notifications", id, "labels", label] =>
    requireWrite; setLabel ctx scope (← parseId id) (← parseId label) true
  | .delete, ["notifications", id, "labels", label] =>
    requireWrite; setLabel ctx scope (← parseId id) (← parseId label) false
  | .get, ["counts"] => ok (← ctx.dbM (Db.counts · scope))
  | .get, ["labels"] =>
    ok (toJson ((← ctx.dbM Db.listLabels).filter (scope.allowsLabel ·.id)))
  | .get, ["sources"] => sources ctx scope
  | _, _ =>
  -- Past here only the owner's settings. A path that is not one of them is unknown to a token
  -- as much as to a session, and said so: a 403 would read as "tokens may not do this".
  if !sessionOnly.contains (r.segments.headD "") then fail (.notFound "no such endpoint")
  requireSession
  match r.method, r.segments with
  | .get, ["second-factors"] => ok (← ctx.dbM Db.listFactors)
  | .post, ["second-factors", "webauthn", "challenge"] => webauthnChallenge ctx r
  | .post, ["second-factors", "webauthn"] => addWebAuthn ctx r
  | .post, ["second-factors", "totp", "secret"] => totpSecret ctx r
  | .post, ["second-factors", "totp"] => addTotp ctx r
  | .delete, ["second-factors", id] => deleteFactor ctx r (← parseId id)
  | .get, ["tokens"] => ok (← ctx.dbM Db.listTokens)
  | .post, ["tokens"] => createToken ctx r
  | .delete, ["tokens", id] =>
    if ← ctx.dbM (Db.deleteToken · (← parseId id)) then ok (Json.mkObj [("ok", true)])
    else fail (.notFound "no such token")
  | .post, ["labels"] => createLabel ctx r
  | .patch, ["labels", id] =>
    let j ← parseJson r.body
    ctx.dbM (Db.updateLabel · (← parseId id) (← field? j "name") (← field? j "color"))
    ok (Json.mkObj [("ok", true)])
  | .delete, ["labels", id] =>
    ctx.dbM (Db.deleteLabel · (← parseId id))
    ok (Json.mkObj [("ok", true)])
  | .get, ["rules"] => ok (toJson (← ctx.dbM Db.listRules))
  | .post, ["rules"] => createRule ctx r
  | .post, ["rules", "rerun"] =>
    let n ← ctx.dbM Db.rerunRules
    liftIO (bumpChanges none)
    ok (Json.mkObj [("matched", n)])
  | .patch, ["rules", id] => updateRule ctx (← parseId id) r
  | .delete, ["rules", id] =>
    ctx.dbM (Db.deleteRule · (← parseId id))
    ok (Json.mkObj [("ok", true)])
  | .get, ["views"] => ok (toJson (← ctx.dbM Db.listViews))
  | .post, ["views"] =>
    let j ← parseJson r.body
    let name : String ← field j "name"
    let query : Json ← field j "query"
    ok (Json.mkObj [("id", ← ctx.dbM (Db.createView · name query))])
  | .delete, ["views", id] =>
    ctx.dbM (Db.deleteView · (← parseId id))
    ok (Json.mkObj [("ok", true)])
  | _, _ => fail (.notFound "no such endpoint")

def runApi (ctx : AppContext) (r : Req) : IO ApiResponse := do
  try
    match ← (dispatch ctx r).run with
    | .ok resp => pure resp
    | .error e => pure e.toResponse
  catch e =>
    log "http" s!"{r.method} /{"/".intercalate r.segments}: {e}"
    pure (ApiError.server (toString e)).toResponse

/-! ## Wire -/

def headerValue (r : Request Body.Stream) (name : String) : Option String :=
  (Header.Name.ofString? name).bind (r.line.headers.get? ·) |>.map toString

/-- A JSON answer, with an `ETag` from its content when it is a successful read: a client that
    sends it back in `If-None-Match` and has the same gets `304` and no body, which is what keeps
    a refresh that changed nothing cheap. `no-store` stays: the client keeps what it shows in
    memory, and nothing of the mail reaches a browser's disk cache. -/
def buildResponse (r : ApiResponse) (method : Method) (ifNoneMatch : Option String) :
    Async (Response Body.Full) :=
  let base := Response.withStatus r.status |>.header! "Cache-Control" "no-store"
  let b := r.headers.foldl (fun b (k, v) => b.header! k v) base
  match r.bytes with
  | some bytes => b.fromBytes bytes
  | none =>
    let body := r.body.compress
    if method != .get || r.status != .ok then b.json body else
    let tag := s!"W/\"{body.hash}\""
    if ifNoneMatch == some tag then
      (Response.withStatus .notModified |>.header! "Cache-Control" "no-store"
        |>.header! "ETag" tag).text ""
    else (b.header! "ETag" tag).json body

def contentTypeOf (name : String) : String :=
  if name.endsWith ".html" then "text/html; charset=utf-8"
  else if name.endsWith ".js" then "text/javascript; charset=utf-8"
  else if name.endsWith ".css" then "text/css; charset=utf-8"
  else if name.endsWith ".svg" then "image/svg+xml"
  else if name.endsWith ".woff2" then "font/woff2"
  else if name.endsWith ".txt" then "text/plain; charset=utf-8"
  else "application/octet-stream"

/-- Security headers for the frontend: the app loads nothing from anywhere else. -/
def withPageHeaders (b : Response.Builder) : Response.Builder :=
  b |>.header! "Content-Security-Policy"
      "default-src 'self'; img-src 'self' data:; style-src 'self'; frame-ancestors 'none'"
    |>.header! "X-Content-Type-Options" "nosniff"
    |>.header! "Referrer-Policy" "no-referrer"

def serveStatic (ctx : AppContext) (segs : List String) : Async (Response Body.Full) := do
  if segs.any (fun s => s == ".." || s.startsWith ".") then
    return ← Response.notFound.text "not found"
  let rel := if segs.isEmpty then "index.html" else "/".intercalate segs
  let path := ctx.config.staticDir / rel
  let file := if (← (path.pathExists : IO Bool)) && !(← (path.isDir : IO Bool)) then path
    else ctx.config.staticDir / "index.html"
  if !(← (file.pathExists : IO Bool)) then
    return ← Response.notFound.text s!"no frontend at {ctx.config.staticDir}"
  let bytes ← (IO.FS.readBinFile file : IO ByteArray)
  (withPageHeaders Response.ok
    |>.header! "Content-Type" (contentTypeOf file.toString)
    |>.header! "Cache-Control" "no-cache").fromBytes bytes

/-- `GET /api/events`: a server-sent-events stream that says `change` whenever notifications the
    principal may see change, and pings every 15 s: well inside the server's own idle limit (see
    `serve`) and a proxy's read timeout, either of which would otherwise end a quiet stream. The
    event carries nothing else, so a scoped token learns nothing about activity outside its
    scope. -/
def eventStream (ctx : AppContext) (principal : Principal) : Async (Response Body.Stream) :=
  let relevant : Change → IO Bool := fun c => match principal, c with
    | .session, _ | _, none => pure true
    | .token _ scope, some ids => ctx.withDb (Db.anyVisible · scope ids)
  (Response.ok
    |>.header! "Content-Type" "text/event-stream"
    |>.header! "Cache-Control" "no-store"
    |>.header! "X-Accel-Buffering" "no").stream fun s => do
    let send (text : String) : Async Unit := s.send (Chunk.ofByteArray text.toUTF8)
    send "retry: 3000\n\n"
    let mut seen := (← (changeLog.get : IO _)).1
    let mut ticks := 0
    while !(← s.isClosed) do
      Std.Async.sleep ⟨500⟩
      let (now, change) ← (changesSince seen : IO _)
      if now != seen then
        seen := now
        if ← (relevant change : IO Bool) then send "event: change\ndata: 1\n\n"
      ticks := ticks + 1
      if ticks % 30 == 0 then send ": ping\n\n"

structure AppHandler where
  ctx : AppContext

instance : Handler AppHandler where
  ResponseBody := Body.Any
  onRequest h req := do
    let segs := (req.line.uri.path.toDecodedSegments.filter (· ≠ "")).toList
    match segs with
    | ["api", "events"] =>
      let r : Req := { method := req.line.method, segments := [], query := fun _ => none
                       body := "", header := headerValue req }
      if !(← (Vault.unlocked : IO Bool)) then
        return ((← (Response.withStatus .serviceUnavailable).text "locked" : Response Body.Full) :
          Response Body.Any)
      if let some p ← (h.ctx.authenticate r : IO (Option Principal)) then
        return ((← eventStream h.ctx p : Response Body.Stream) : Response Body.Any)
      else
        return ((← (Response.withStatus .unauthorized).text "not logged in" : Response Body.Full) :
          Response Body.Any)
    | "api" :: rest =>
      let body ← req.body.readAll (maximumSize := some (16 * 1024 * 1024 : UInt64))
      let r : Req := { method := req.line.method, segments := rest
                       query := fun k => req.line.uri.query.get k, body
                       header := headerValue req }
      let resp ← (runApi h.ctx r : IO ApiResponse)
      return ((← buildResponse resp r.method (r.header "if-none-match") : Response Body.Full) :
        Response Body.Any)
    | _ => return ((← serveStatic h.ctx segs : Response Body.Full) : Response Body.Any)
  onFailure _ err := do
    log "http" s!"connection error: {err}"

def serve (ctx : AppContext) : Async Server := do
  let ip := IPv4Addr.ofString ctx.config.host |>.getD (IPv4Addr.ofParts 127 0 0 1)
  let addr : SocketAddress := .v4 { addr := ip, port := ctx.config.port }
  -- `lingeringTimeout` is how long a connection may go without traffic while a request is in
  -- progress, and an event stream is a request in progress for as long as it is open. Its 10 s
  -- default is shorter than the ping interval, which ended every quiet stream; 30 s is twice it.
  Std.Http.Server.serve addr (AppHandler.mk ctx) { maxHeaders := 256, lingeringTimeout := 30000 }

end Angelia.Server