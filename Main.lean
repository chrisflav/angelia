import Angelia

open Angelia Angelia.Server Std.Async

def usage : String := "usage: angelia [serve | replay [--source NAME] | hash-password
              | change-password | reset-second-factors] [--config PATH]

  serve             run the server and its sources (default); without an unlock key, the
                    sources start at the first sign-in
  replay            re-derive notifications from the stored raw events; reads the password
                    on stdin
  hash-password     read a password on stdin, print the passwordHash for the config
  change-password   read the old and the new password on stdin (one per line), re-encrypt the
                    database key under the new one, print the new passwordHash
  reset-second-factors
                    read the password on stdin and remove every security key and
                    authenticator app, for when all of them are lost"

def flag (args : List String) (name : String) : Option String :=
  match args.dropWhile (· != name) with
  | _ :: v :: _ => some v
  | _ => none

def loadConfig (args : List String) : IO Config := do
  let path := (flag args "--config").getD "config.json"
  try Config.load path catch e =>
    IO.eprintln s!"configuration error: {e}"
    IO.Process.exit 1

def readLine : IO String := do
  return ((← (← IO.getStdin).getLine).dropEndWhile (· == '\n')).toString

/-- Unlock from a password on stdin, as the CLI commands that touch content do. -/
def loadUnlockKey (config : Config) : IO (Option ByteArray) := do
  let some s ← config.unlockKey | return none
  return some (← IO.ofExcept (Vault.parseUnlockKey s))

def unlockFromStdin (config : Config) (db : Db.Conn) : IO Unit := do
  let password ← readLine
  let some stored := config.passwordHash | throw (IO.userError "no passwordHash configured")
  if !(← IO.ofExcept (Vault.PasswordHash.parse stored)).verify password then
    throw (IO.userError "wrong password")
  Db.unlock db password (← loadUnlockKey config)

/-- Re-derive the stored notifications if the normalisers changed since they were derived. -/
def rederiveIfNeeded (config : Config) : IO Unit := do
  let db ← Db.connect config.dbPath
  let current := toString Connector.normalizerVersion
  if (← Db.getMeta db "normalizers") == some current then return
  let (n, failed) ← replay db (Connector.normalizerFor config.sources) none
  Db.setMeta db "normalizers" current
  log "main" s!"re-derived {n} notification(s) with the current normalisers, {failed} failed"

def startSources (config : Config) : IO Unit := do
  -- In the background: with every message stored whole, re-deriving takes minutes, and the
  -- server should answer and the sources sync meanwhile (it commits a page at a time).
  -- A failure (a page that could not be written) is tried again a minute later: re-deriving is
  -- idempotent, and until it is done the stored notifications lack what the normalisers add.
  discard <| IO.asTask (prio := .dedicated) do
    let mut done := false
    while !done do
      try
        rederiveIfNeeded config
        done := true
      catch e =>
        log "main" s!"re-deriving failed, trying again in a minute: {e}"
        IO.sleep 60000
  let stop ← IO.mkRef false
  for source in config.sources do
    if !source.enabled then continue
    let some kind := Connector.kind? source.kind
      | log "main" s!"source '{source.name}': unknown kind '{source.kind}', skipped"
    let some run := kind.run | continue
    let cdb ← Db.connect config.dbPath
    let ctx : ConnectorCtx := { source, dbPath := config.dbPath, db := cdb
                                normalize := kind.normalize, stop
                                markedRead := fun ids =>
                                  Connector.writeBackRead config.sources config.dbPath cdb ids true }
    ctx.health "starting"
    -- Supervised, so a start that fails -- the database busy, a token refresh refused -- is tried
    -- again with backoff rather than ending the source until angelia restarts.
    discard <| IO.asTask (prio := .dedicated) (ctx.supervise (run ctx))
    log "main" s!"source '{source.name}' ({source.kind}) started"

def serve (config : Config) : IO Unit := do
  let db ← Db.connect config.dbPath
  Db.migrate db
  if config.passwordHash.isNone then
    log "main" "no passwordHash configured: the API will refuse every login"
  let unlockKey ← loadUnlockKey config
  let unlocked ← match unlockKey with
    | none => pure false
    | some k => match ← Db.unlockAtStart db k with
      | .ok () => pure true
      | .error why =>
        log "main" s!"{why}; the first sign-in unlocks with the password"
        pure false
  let ctx : AppContext := { config, db := ← Std.Mutex.new db, onUnlock := startSources config
                            loginLock := ← Std.Mutex.new (), pending := ← IO.mkRef #[]
                            unlockKey }
  if unlocked then startSources config
  log "main" (s!"listening on http://{config.host}:{config.port}" ++
    (if unlocked then "; unlocked by the unlock key" else "; locked until the first sign-in"))
  Async.block do
    let server ← Server.serve ctx
    server.waitShutdown

def main (args : List String) : IO UInt32 := do
  match args.filter (!·.startsWith "-") |>.filter (fun a => flag args "--config" != some a
      && flag args "--source" != some a) with
  | [] | ["serve"] => serve (← loadConfig args); return 0
  | ["replay"] =>
    let config ← loadConfig args
    let db ← Db.connect config.dbPath
    Db.migrate db
    unlockFromStdin config db
    let (n, failed) ← replay db (Connector.normalizerFor config.sources) (flag args "--source")
    IO.println s!"replayed {n} event(s), {failed} failed"
    return (if failed == 0 then 0 else 1)
  | ["hash-password"] =>
    IO.println (← Vault.PasswordHash.create (← readLine)).toString
    return 0
  | ["reset-second-factors"] =>
    let config ← loadConfig args
    let db ← Db.connect config.dbPath
    Db.migrate db
    unlockFromStdin config db
    let n ← Db.deleteAllFactors db
    IO.println s!"removed {n} second factor(s); signing in takes the password alone"
    return 0
  | ["change-password"] =>
    let config ← loadConfig args
    let db ← Db.connect config.dbPath
    Db.migrate db
    let old ← readLine
    let new ← readLine
    if new.isEmpty then throw (IO.userError "the new password is empty")
    let some stored := config.passwordHash | throw (IO.userError "no passwordHash configured")
    if !(← IO.ofExcept (Vault.PasswordHash.parse stored)).verify old then
      throw (IO.userError "wrong password")
    Db.changePassword db old new
    IO.println (← Vault.PasswordHash.create new).toString
    IO.eprintln "set passwordHash in the configuration to the line above, then restart"
    return 0
  | _ => IO.eprintln usage; return 2