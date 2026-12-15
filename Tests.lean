import Angelia

/-!
# Tests

Pure-function tests over recorded or hand-written protocol data, and end-to-end tests against
the fake servers in `test/` (which need `python3` and `nc`), the IMAP connector's with a database
in a temporary directory. `lake test` runs them, from the repository's root.
-/

open Lean Angelia Angelia.Mail Angelia.Imap Angelia.SecondFactor

structure Suite where
  failures : IO.Ref (Array String)

def Suite.check (s : Suite) (name : String) (cond : Bool) (detail : String := "") : IO Unit := do
  if cond then IO.println s!"  ok  {name}"
  else
    IO.println s!"  FAIL {name} {detail}"
    s.failures.modify (·.push name)

def Suite.eq [BEq α] [Repr α] (s : Suite) (name : String) (actual expected : α) : IO Unit :=
  s.check name (actual == expected) s!"\n    expected {repr expected}\n    actual   {repr actual}"

/-- Lines joined with CRLF, as on the wire. -/
def crlf (lines : List String) : String := "\r\n".intercalate lines

def multipartMail : String := crlf [
  "From: =?UTF-8?B?SsO8cmdlbiBNw7xsbGVy?= <jm@example.org>",
  "To: me@example.org",
  "Subject: =?ISO-8859-1?Q?Gr=FC=DFe?= =?ISO-8859-1?Q?_aus_K=F6ln?=",
  "Date: Tue, 20 Oct 2026 14:03:07 +0200",
  "Message-ID: <abc@example.org>",
  "References: <root@example.org> <mid@example.org>",
  "MIME-Version: 1.0",
  "Content-Type: multipart/alternative;",
  " boundary=\"XYZ\"",
  "",
  "preamble",
  "--XYZ",
  "Content-Type: text/plain; charset=utf-8",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  "Hallo Welt, sch=C3=B6n =",
  "hier.",
  "--XYZ",
  "Content-Type: text/html; charset=utf-8",
  "",
  "<p>Hallo</p>",
  "--XYZ--",
  "epilogue"]

def htmlMail : String := crlf [
  "From: Shop <noreply@shop.example>",
  "Subject: Your order",
  "Content-Type: text/html; charset=windows-1252",
  "Content-Transfer-Encoding: base64",
  "",
  "PGh0bWw+PHN0eWxlPnB7Y29sb3I6cmVkfTwvc3R5bGU+PHA+T3JkZXIgJmFtcDsgc2hpcHBpbmc8",
  "L3A+PHA+NSAmZXVybzsgY2hhcmdlZCCAPC9wPjwvaHRtbD4="]

/-- A report with a PDF (RFC 2231 name), a text file (encoded-word name), an inline image in a
    nested `multipart/related`, a forwarded message without a name, and a binary part. -/
def attachmentMail : String := crlf [
  "From: a@example.org",
  "Subject: report",
  "Message-ID: <att@example.org>",
  "Content-Type: multipart/mixed; boundary=\"OUT\"",
  "",
  "--OUT",
  "Content-Type: multipart/related; boundary=\"REL\"",
  "",
  "--REL",
  "Content-Type: text/html; charset=utf-8",
  "",
  "<p>See <img src=\"cid:logo\"></p>",
  "--REL",
  "Content-Type: image/png; name=\"logo.png\"",
  "Content-Transfer-Encoding: base64",
  "Content-ID: <logo>",
  "",
  "iVBORw0K",
  "--REL--",
  "--OUT",
  "Content-Type: application/pdf",
  "Content-Disposition: attachment; filename*=UTF-8''Pr%C3%BCfung%202026.pdf",
  "Content-Transfer-Encoding: base64",
  "",
  "aGVsbG8g",
  "d29ybGQ=",
  "--OUT",
  "Content-Type: text/plain; name=\"=?UTF-8?B?w5xiZXJzaWNodC50eHQ=?=\"",
  "Content-Disposition: attachment",
  "Content-Transfer-Encoding: quoted-printable",
  "",
  "Gr=C3=BC=C3=9Fe",
  "--OUT",
  "Content-Type: message/rfc822",
  "",
  "Subject: inner",
  "",
  "inner body",
  "--OUT",
  "Content-Type: application/octet-stream; name=\"../../bin.dat\"",
  "Content-Transfer-Encoding: binary",
  "",
  "\x00\xff\r",
  "--OUT--",
  ""]

def attachmentTests (s : Suite) : IO Unit := do
  IO.println "attachments"
  let m := parseMessage attachmentMail
  s.eq "the html is the text, not an attachment" m.text "See"
  s.eq "attachment names" (m.attachments.map (·.name))
    #["logo.png", "Prüfung 2026.pdf", "Übersicht.txt", "attachment-4.eml", "bin.dat"]
  s.eq "attachment types" (m.attachments.map (·.mime))
    #["image/png", "application/pdf", "text/plain", "message/rfc822", "application/octet-stream"]
  s.eq "sizes: base64 exact, qp decoded" ((m.attachments.map (·.size)).extract 0 3) #[6, 11, 7]
  s.eq "none partial in a closed message" (m.attachments.map (·.partial)) #[false, false, false, false, false]
  s.eq "pdf content" ((attachmentAt attachmentMail 1).map (·.2.toList)) (some "hello world".toUTF8.toList)
  s.eq "qp content" ((attachmentAt attachmentMail 2).map (fun (_, b) => String.fromUTF8? b))
    (some (some "Grüße"))
  -- The CRLF before a delimiter is the delimiter's; the part's own trailing CR stays.
  s.eq "binary content is exact" ((attachmentAt attachmentMail 4).map (·.2.toList))
    (some [0x00, 0xff, 0x0d])
  s.eq "forwarded message content" ((attachmentAt attachmentMail 3).map (fun (_, b) => latin1 b))
    (some "Subject: inner\r\n\r\ninner body")
  s.eq "no attachment past the last" ((attachmentAt attachmentMail 5).map (·.1.name)) none
  s.eq "rfc 2231 continuations" (paramValue (parseContentType
      "attachment; filename*0*=UTF-8''%C3%A4; filename*1=\"bc.txt\"") "filename") (some "äbc.txt")
  s.eq "plain mail has none" (parseMessage multipartMail).attachments #[]
  s.eq "no directories in a file name" (cleanFileName "C:\\Users\\x\\..\\a.doc") (some "a.doc")
  s.eq "a name of dots is none" (cleanFileName "..") none
  -- Cut off in the middle of the PDF: the PDF is the part that never closed.
  let cut := (attachmentMail.splitOn "d29ybGQ=").headD ""
  let c := parseMessage cut
  s.eq "cut: parts up to the cut" (c.attachments.map (·.name)) #["logo.png", "Prüfung 2026.pdf"]
  s.eq "cut: the last one is marked" (c.attachments.map (·.partial)) #[false, true]
  let normalizeCut (truncated : Bool) :=
    (Connector.ImapSource.normalize (Json.mkObj [("raw", cut), ("truncated", truncated)])).toOption
      |>.map (·.attachments.map (·.partial))
  s.eq "cut and truncated: partial" (normalizeCut true) (some #[false, true])
  s.eq "unclosed but whole (a sloppy sender): not partial" (normalizeCut false) (some #[false, false])
  s.eq "download disposition"
    (Server.downloadDisposition "Prüfung \"1\".pdf")
    "attachment; filename=\"Pr_fung _1_.pdf\"; filename*=UTF-8''Pr%C3%BCfung%20%221%22.pdf"
  IO.println "encodings"
  s.eq "base64 with line breaks" (String.fromUTF8? (base64Decode "aGVs\r\nbG8gd29y\r\nbGQ=")) (some "hello world")
  s.eq "base64, no padding" (base64Decode "aGk").toList "hi".toUTF8.toList
  let bytes := ByteArray.mk #[0, 0x41, 0x80, 0xff, 0x0d, 0x0a]
  s.eq "latin1 round trip" (toBytes (latin1 bytes)).toList bytes.toList

/-- A message to answer: a list's `Reply-To`, the account among the recipients. -/
def toAnswer : String := crlf [
  "From: =?UTF-8?Q?J=C3=BCrgen_M=C3=BCller?= <jm@example.org>",
  "Reply-To: list@example.org",
  "To: \"Doe, Jane\" <jane@example.org>, Me <me@example.org>",
  "Cc: bob@example.org, ME@example.org",
  "Subject: Treffen am Freitag",
  "Date: Tue, 20 Oct 2026 14:03:07 +0200",
  "Message-ID: <q@example.org>",
  "References: <root@example.org>",
  "",
  "Passt 15 Uhr?",
  "> earlier"]

def sendingTests (s : Suite) : IO Unit := do
  IO.println "sending"
  s.eq "address list"
    ((parseAddressList "\"Doe, Jane\" <jane@x.org>, bob@y.org, =?UTF-8?Q?M=C3=BCller?= <m@z.de>, undisclosed-recipients:;, c@d.org (Carl)").map
      fun a => (a.name, a.addr))
    #[("Doe, Jane", "jane@x.org"), ("", "bob@y.org"), ("Müller", "m@z.de"), ("Carl", "c@d.org")]
  s.eq "a phrase with specials is quoted" (encodePhrase "Doe, Jane") "\"Doe, Jane\""
  s.eq "a plain phrase is not" (encodePhrase "Jane Doe") "Jane Doe"
  let long := "Grüße aus Köln, und noch ein sehr langer Betreff mit Umlauten: äöüßÄÖÜ – 🎉 Ende"
  let words := encodedWords long
  s.check "encoded words are at most 75 characters" (words.all (·.length ≤ 75)) s!"{words}"
  s.eq "encoded words decode back" (decodeHeader (" ".intercalate words)) long
  s.eq "plain subjects stay plain" (encodeText "Hello there") "Hello there"
  let text := "Grüße,\nzweite Zeile mit Leerzeichen am Ende \n.\n" ++ String.ofList (List.replicate 120 'x') ++
    "\n= ist ein Gleichheitszeichen"
  let qp := quotedPrintableEncode text
  s.check "quoted-printable lines are at most 76 characters"
    ((qp.splitOn "\r\n").all (·.length ≤ 76)) qp
  s.check "quoted-printable is ASCII" (qp.all fun (c : Char) => c.toNat < 128)
  s.eq "quoted-printable decodes back"
    (String.fromUTF8? (quotedPrintableDecode qp)) (some (text.replace "\n" "\r\n"))
  s.check "a lone dot is escaped" ((qp.splitOn "\r\n").contains "=2E")
  s.eq "date" (formatDate 1792497787) "Tue, 20 Oct 2026 12:03:07 +0000"
  s.eq "epoch" (formatDate 0) "Thu, 1 Jan 1970 00:00:00 +0000"
  s.eq "a leap day" (formatDate 1709208000) "Thu, 29 Feb 2024 12:00:00 +0000"
  -- A reply, written and read back.
  let (inReplyTo, references) : Option String × List String := replyThreading toAnswer
  s.eq "reply threading" (inReplyTo, references)
    ((some "q@example.org", ["root@example.org", "q@example.org"]) : Option String × List String)
  let d := replyDraft toAnswer ["me@example.org"] (all := true)
  s.eq "reply all: to Reply-To" d.to #["list@example.org"]
  s.eq "reply all: the others copied, never the account"
    d.cc #["\"Doe, Jane\" <jane@example.org>", "bob@example.org"]
  s.eq "reply subject" d.subject "Re: Treffen am Freitag"
  s.check "reply quotes the original"
    ((d.body.splitOn "\n").contains "> Passt 15 Uhr?" && (d.body.splitOn "\n").contains ">> earlier") d.body
  s.check "reply says who wrote it" ((d.body.splitOn "Jürgen Müller wrote:").length == 2) d.body
  s.eq "reply to one: no copies" (replyDraft toAnswer ["me@example.org"] false).cc #[]
  s.eq "no second Re:" (replySubject "AW: Re: x") "AW: Re: x"
  let mine := crlf ["From: Me <me@example.org>", "To: ann@example.org", "Subject: Re: hi", "", "x"]
  s.eq "answering one's own message goes to its recipients"
    (replyDraft mine ["me@example.org"] false).to #["ann@example.org"]
  let envelope : Envelope := {
    «from» := { name := "Christian Merten", addr := "me@example.org" }
    date := 1792497787, messageId := "new@example.org", inReplyTo, references }
  let raw := compose envelope { d with bcc := #["hidden@example.org"], body := "Ja, gerne.\n\n" ++ d.body }
  s.check "the message is ASCII" (raw.all fun (c : Char) => c.toNat < 128)
  s.eq "no Bcc header" ((((raw.splitOn "\r\n\r\n").headD "").splitOn "hidden@").length) 1
  let m := parseMessage raw
  s.eq "written: subject" m.subject "Re: Treffen am Freitag"
  s.eq "written: from" m.from "Christian Merten <me@example.org>"
  s.eq "written: message id" m.messageId (some "new@example.org")
  s.eq "written: in the original's thread" m.threadKey (some "root@example.org")
  s.check "written: text" (m.text.startsWith "Ja, gerne.\n\n\n\nOn Tue, 20 Oct 2026") m.text
  s.eq "envelope recipients" (d.recipients.map (·.addr)) #["list@example.org", "jane@example.org", "bob@example.org"]
  -- SMTP.
  s.eq "smtp reply line" (Smtp.parseLine "250-AUTH PLAIN LOGIN") (some (250, true, "AUTH PLAIN LOGIN"))
  s.eq "smtp last line" (Smtp.parseLine "235 2.7.0 ok") (some (235, false, "2.7.0 ok"))
  s.eq "dot stuffing" (Smtp.dotStuff "a\r\n.b\r\n..\r\nc") "a\r\n..b\r\n...\r\nc\r\n"
  -- IMAP: the sent folder.
  s.eq "mailbox utf-7 decoded" (decodeMailbox "Entw&APw-rfe") "Entwürfe"
  s.eq "mailbox ampersand decoded" (decodeMailbox "A&-B") "A&B"
  s.eq "mailbox round trip" (decodeMailbox (encodeMailbox "Gesendete Elemente – 2026 🎉"))
    "Gesendete Elemente – 2026 🎉"
  let listed := #[
    Response.list? #[.text "* LIST (\\HasNoChildren) \"/\" INBOX"],
    Response.list? #[.text "* LIST (\\HasNoChildren \\Sent) \"/\" \"Gesendete Elemente\""]].filterMap id
  s.eq "list parsed" (listed.map (·.2)) #["INBOX", "Gesendete Elemente"]
  s.eq "the sent folder" (sentMailbox? listed) (some "Gesendete Elemente")
  -- What was sent, as a notification.
  match Connector.ImapSource.normalize (Json.mkObj [("raw", raw), ("outgoing", true)]) with
  | .ok n =>
    s.eq "outgoing" n.outgoing true
    s.eq "outgoing is read" n.read true
    s.eq "recipients" n.recipients "list@example.org, Doe, Jane, bob@example.org"
  | .error e => s.check "normalize outgoing" false e
  s.eq "scope: send" ((fromJson? (Json.mkObj [("send", true)]) : Except String Scope).toOption.map (·.send))
    (some true)
  s.eq "scope: send off by default" ((fromJson? (Json.mkObj []) : Except String Scope).toOption.map (·.send))
    (some false)

/-- Zulip messages as `/messages` returns them, with what the connector adds. -/
def zulipChannelMsg : Json := Json.mkObj [
  ("id", 501), ("type", "stream"), ("sender_id", 7), ("sender_full_name", "Ann Example"),
  ("sender_email", "ann@example.org"), ("display_recipient", "general"), ("stream_id", 3),
  ("subject", "Plans"), ("content", "@**Christian** see **this**"), ("timestamp", 1792497787),
  ("flags", toJson #["mentioned"]), ("site", "https://zulip.example.org"), ("ownId", 1),
  ("outgoing", false)]

def zulipDm : Json := Json.mkObj [
  ("id", 502), ("type", "private"), ("sender_id", 1), ("sender_full_name", "Christian"),
  ("display_recipient", Json.arr #[
    Json.mkObj [("id", 1), ("email", "me@example.org"), ("full_name", "Christian")],
    Json.mkObj [("id", 9), ("email", "bob@example.org"), ("full_name", "Bob")],
    Json.mkObj [("id", 7), ("email", "ann@example.org"), ("full_name", "Ann Example")]]),
  ("subject", ""), ("content", "hi"), ("timestamp", 1792497800), ("flags", toJson #["read"]),
  ("site", "https://zulip.example.org"), ("ownId", 1), ("outgoing", true)]

def readSyncTests (s : Suite) : IO Unit := do
  IO.println "zulip"
  match Connector.Zulip.normalize zulipChannelMsg with
  | .ok n =>
    s.eq "zulip channel title" n.title "#general > Plans"
    s.eq "zulip channel thread, topic without case" n.threadKey (some "stream:3:plans")
    s.eq "zulip author" n.author "Ann Example"
    s.eq "zulip unread" n.read false
    s.eq "zulip link" n.url (some "https://zulip.example.org/#narrow/id/501")
    s.eq "zulip body is the Markdown" n.body "@**Christian** see **this**"
  | .error e => s.check "zulip channel normalize" false e
  match Connector.Zulip.normalize zulipDm with
  | .ok n =>
    s.eq "zulip dm title: the others" n.title "Direct message with Bob, Ann Example"
    s.eq "zulip dm thread: everyone, by id" n.threadKey (some "dm:1,7,9")
    s.eq "zulip own message: outgoing and read" (n.outgoing, n.read) (true, true)
  | .error e => s.check "zulip dm normalize" false e
  let src : SourceConfig := { name := "zulip", kind := "zulip"
                              settings := Json.mkObj [("email", "me@example.org")] }
  s.eq "zulip reply to a channel: same channel and topic"
    (Connector.Zulip.replyDraft src zulipChannelMsg false) (some { to := #["#general"], subject := "Plans" })
  s.eq "zulip reply to a dm: the others"
    ((Connector.Zulip.replyDraft src zulipDm false).map (·.to)) (some #["bob@example.org", "ann@example.org"])
  s.eq "zulip draft: channel and topic" (Connector.Zulip.checkDraft { to := #["#general"], subject := "x" } |>.toOption) (some ())
  s.check "zulip draft: a channel needs a topic" (Connector.Zulip.checkDraft { to := #["#general"] } matches .error _)
  s.check "zulip draft: not channel and people" (Connector.Zulip.checkDraft { to := #["#general", "a@b.org"], subject := "x" } matches .error _)
  s.check "zulip draft: people" (Connector.Zulip.checkDraft { to := #["Ann <ann@example.org>"] } matches .ok _)
  let unread := Json.parse "{\"pms\":[{\"other_user_id\":7,\"unread_message_ids\":[1,2]}],\"streams\":[{\"stream_id\":3,\"topic\":\"x\",\"unread_message_ids\":[5]}],\"huddles\":[],\"mentions\":[5,9],\"count\":3,\"old_unreads_missing\":false}"
  s.eq "zulip unread ids" ((unread.toOption.map Connector.Zulip.unreadIds).map (·.qsort (· < ·))) (some #[1, 2, 5, 5, 9])
  IO.println "read sync"
  s.eq "imap ref round trip" (Connector.ImapSource.parseRef (Connector.ImapSource.refOf "Archiv: 2026/a" 14 812))
    (some ("Archiv: 2026/a", 14, 812))
  s.eq "imap ref of a fetched message"
    (Connector.ImapSource.toRawEvent "INBOX" 7 1000 false { seq := 1, uid := some 42, body := some "x" }).refs
    #["7:42:INBOX"]
  s.check "imap draft: addresses" (Connector.ImapSource.checkDraft { to := #["Ann <a@b.org>, c@d.org"] } matches .ok _)
  s.check "imap draft: not an address" (Connector.ImapSource.checkDraft { to := #["#general"] } matches .error _)
  s.eq "fetch: a header part is the body"
    ((Response.fetch? #[.text "* 3 FETCH (UID 17 BODY[HEADER.FIELDS (MESSAGE-ID)] {24}",
      .literal "Message-ID: <a@b>\r\n\r\n", .text ")"]).bind (·.body)) (some "Message-ID: <a@b>\r\n\r\n")

def mimeTests (s : Suite) : IO Unit := do
  s.eq "html: links keep their target"
    (htmlToText "see <a href=\"https://x.org/a?b=1&amp;c=2\" target=_blank>the slides</a>, <a href='https://y.org'>https://y.org</a>")
    "see [the slides](https://x.org/a?b=1&c=2), https://y.org"
  s.eq "html: blockquotes become quoted lines"
    (htmlToText "Fine.<div>On Monday A wrote:</div><blockquote>Sure.<br>Which room?</blockquote>")
    "Fine.\nOn Monday A wrote:\n\n> Sure.\n> Which room?"
  s.eq "html: list items and numeric entities"
    (htmlToText "<ul><li>one</li><li>two &#8211; &#x2603;</li></ul>") "- one\n- two – ☃"
  s.eq "html: script links are not kept" (htmlToText "<a href=\"javascript:alert(1)\">click</a>") "click"
  IO.println "mime"
  let m := parseMessage multipartMail
  s.eq "encoded-word from" m.from "Jürgen Müller <jm@example.org>"
  s.eq "adjacent encoded words joined" m.subject "Grüße aus Köln"
  s.eq "display name" (displayName m.from) "Jürgen Müller"
  s.eq "message id" m.messageId (some "abc@example.org")
  s.eq "thread key is the references root" m.threadKey (some "root@example.org")
  s.eq "date with offset" m.date (some 1792497787)
  s.eq "plain part preferred, QP soft breaks" m.text "Hallo Welt, schön hier."
  let h := parseMessage htmlMail
  s.eq "html fallback, base64, cp1252" h.text "Order & shipping\n\n5 € charged €"
  s.eq "thread key falls back to nothing" h.threadKey none
  s.eq "date without day name" (parseDate "1 Jan 2026 00:00:00 +0000") (some 1767225600)
  s.eq "two-digit year" (parseDate "Mon, 3 Feb 99 10:00 GMT") (some 918036000)
  s.eq "iso8601" (parseIso8601 "2026-10-20T12:34:56Z") (some 1792499696)
  s.eq "iso8601 offset" (parseIso8601 "2026-10-20T14:34:56+02:00") (some 1792499696)
  s.eq "plain header passes through" (decodeHeader "plain = text") "plain = text"
  s.eq "raw utf-8 header" (decodeHeader (latin1 "Café".toUTF8)) "Café"

def imapTests (s : Suite) : IO Unit := do
  IO.println "imap"
  let body := crlf ["Subject: hi", "", "x"]
  let fetchResp : Response := #[
    .text s!"* 12 FETCH (UID 4827 FLAGS (\\Seen \\Answered) INTERNALDATE \"17-Jul-2026 02:44:25 -0700\" BODY[]<0> \{{body.length}}",
    .literal body,
    .text ")"]
  match fetchResp.fetch? with
  | none => s.check "fetch parses" false
  | some f =>
    s.eq "fetch seq" f.seq 12
    s.eq "fetch uid" f.uid (some 4827)
    s.eq "fetch flags" f.flags #["\\Seen", "\\Answered"]
    s.eq "fetch body literal" f.body (some body)
    s.eq "fetch internaldate" f.internalDate (some "17-Jul-2026 02:44:25 -0700")
  s.eq "fetch rfc822.size" ((Response.fetch? #[.text "* 3 FETCH (UID 17 RFC822.SIZE 52011)"]).map
    fun f => (f.uid, f.size)) (some (some 17, some 52011))
  s.eq "batches by count" (Connector.ImapSource.planBatches #[(1, 10), (2, 10), (3, 10)] 2 100 100)
    #[#[1, 2], #[3]]
  s.eq "batches by bytes, a big one alone"
    (Connector.ImapSource.planBatches #[(1, 40), (2, 70), (3, 10), (4, 10)] 10 100 1000)
    #[#[1], #[2, 3, 4]]
  s.eq "batches count a message at most maxBytes"
    (Connector.ImapSource.planBatches #[(1, 500), (2, 500)] 10 100 50) #[#[1, 2]]
  s.eq "uid set ranges" (Connector.ImapSource.uidSet #[3, 4, 5, 9, 11, 12]) "3:5,9,11:12"
  s.eq "literal size" (literalSize? "* 1 FETCH (BODY[] {123}") (some 123)
  s.eq "literal+ size" (literalSize? "a LOGIN {5+}") (some 5)
  s.eq "no literal" (literalSize? "* OK done") none
  let ok : Response := #[.text "* OK [UIDVALIDITY 3857529045] UIDs valid"]
  s.eq "uidvalidity code" (ok.codeNat? "UIDVALIDITY") (some 3857529045)
  s.eq "exists" (Response.exists? #[.text "* 172 EXISTS"]) (some 172)
  s.eq "tagged" (Response.tagged? #[.text "h3 NO [AUTHENTICATIONFAILED] bad"])
    (some ("h3", "NO", "[AUTHENTICATIONFAILED] bad"))
  s.eq "capabilities" (Response.capabilities? #[.text "* OK [CAPABILITY IMAP4rev1 IDLE AUTH=PLAIN] hi"])
    (some ["IMAP4REV1", "IDLE", "AUTH=PLAIN"])
  s.eq "bracketed atom stays whole"
    (parseValues #[.text "BODY[HEADER.FIELDS (FROM TO)] NIL \"a\\\"b\""])
    #[.atom "BODY[HEADER.FIELDS (FROM TO)]", .nil, .str "a\"b"]
  s.eq "quote escapes" (quote "a\"b\\c").toOption (some "\"a\\\"b\\\\c\"")
  s.eq "sasl plain" (saslPlain "user" "pass") "AHVzZXIAcGFzcw=="
  s.eq "sasl xoauth2" (saslXOAuth2 "u@x.org" "tok") "dXNlcj11QHgub3JnAWF1dGg9QmVhcmVyIHRvawEB"
  s.eq "mailbox utf-7" (encodeMailbox "Entwürfe") "Entw&APw-rfe"
  s.eq "mailbox ampersand" (encodeMailbox "A&B") "A&-B"
  match Connector.ImapSource.normalize (Json.mkObj [("raw", multipartMail),
      ("flags", toJson #["\\Seen"])]) with
  | .ok n =>
    s.eq "imap normalize title" n.title "Grüße aus Köln"
    s.eq "imap normalize read from \\Seen" n.read true
    s.eq "imap normalize author" n.author "Jürgen Müller"
  | .error e => s.check "imap normalize" false e

def githubThread : String := "{
  \"id\": \"9001\", \"unread\": true, \"reason\": \"review_requested\",
  \"updated_at\": \"2026-10-20T12:34:56Z\",
  \"subject\": {\"title\": \"Add IMAP IDLE\", \"type\": \"PullRequest\",
    \"url\": \"https://api.github.com/repos/chrisflav/angelia/pulls/7\",
    \"latest_comment_url\": null},
  \"repository\": {\"full_name\": \"chrisflav/angelia\",
    \"html_url\": \"https://github.com/chrisflav/angelia\"}}"

def githubTests (s : Suite) : IO Unit := do
  IO.println "github"
  let t := (Json.parse githubThread).toOption.get!
  match Connector.GitHub.normalize t with
  | .ok n =>
    s.eq "title" n.title "Add IMAP IDLE"
    s.eq "kind" n.kind "PullRequest"
    s.eq "url" n.url (some "https://github.com/chrisflav/angelia/pull/7")
    s.eq "thread" n.threadKey (some "9001")
    s.eq "body without comment" n.body "PullRequest — review requested"
    s.eq "sentAt" n.sentAt (some 1792499696)
  | .error e => s.check "normalize" false e
  s.eq "external id" (Connector.GitHub.externalId t) "9001@2026-10-20T12:34:56Z"
  s.eq "next link" (Connector.GitHub.nextLink
    "<https://api.github.com/notifications?page=2>; rel=\"next\", <https://x?page=5>; rel=\"last\"")
    (some "https://api.github.com/notifications?page=2")
  let (hs, body) := Http.parseHeadersAndBody
    "HTTP/1.1 100 Continue\r\n\r\nHTTP/2 200\r\nLast-Modified: Tue\r\nX-Poll-Interval: 60\r\n\r\n[]" 5
  s.eq "curl headers" hs #[("last-modified", "Tue"), ("x-poll-interval", "60")]
  s.eq "curl body" body "[]"

def ruleTests (s : Suite) : IO Unit := do
  IO.println "rules"
  let n : NotificationData := { title := "CI failed on master", author := "github-actions" }
  let rule (id : Int) (spec : RuleSpec) : Rule := { id, name := "", enabled := true, position := 0, spec }
  let ci := rule 1 { conditions := #[{ field := .title, op := .contains, value := "ci failed" }],
                     labels := #[10], markRead := true }
  let notBot := rule 2 { conditions := #[{ field := .author, op := .startsWith, value := "github",
                                            negate := true }], labels := #[11] }
  let empty := rule 3 { labels := #[12] }
  s.eq "contains, case-insensitive, with actions"
    (evaluate #[ci, notBot, empty] "github" n) { labels := #[(1, 10)], markRead := true }
  s.eq "any" ((rule 4 { «match» := "any", conditions := #[
      { field := .source, op := .equals, value := "mail" },
      { field := .source, op := .equals, value := "github" }] }).spec.matches "github" n) true
  let j := toJson ci.spec
  s.check "spec json roundtrip" ((fromJson? j : Except String RuleSpec).toOption.map toJson == some j)

def scopeTests (s : Suite) : IO Unit := do
  IO.println "scopes"
  let parse (j : String) : Option Scope := (Json.parse j >>= fromJson?).toOption
  s.eq "empty scope: everything, read-only" (parse "{}") (some {})
  s.eq "explicit nulls are unrestricted" (parse "{\"sources\":null,\"labels\":null,\"write\":true}")
    (some { write := true })
  let sc : Scope := { sources := some #["mail"], labels := some #[1, 2] }
  s.eq "sql args" sc.sqlArgs (some "[\"mail\"]", some "[1,2]")
  s.eq "full scope has no sql restriction" Scope.full.sqlArgs (none, none)
  s.check "allows own label" (sc.allowsLabel 2)
  s.check "refuses other label" (!sc.allowsLabel 3)
  s.check "refuses other source" (!sc.allowsSource "github")
  s.check "empty source list sees nothing" (!({ sources := some #[] } : Scope).allowsSource "mail")
  s.eq "scope json roundtrip" (parse (toJson sc).compress) (some sc)
  let timed : Scope := { since := some 1000, within := some 3600 }
  s.eq "time scope json roundtrip" (parse (toJson timed).compress) (some timed)
  s.eq "no time limit" (({} : Scope).minTime 10000) none
  s.eq "since only" (({ since := some 1000 } : Scope).minTime 10000) (some 1000)
  s.eq "within only" (({ within := some 3600 } : Scope).minTime 10000) (some 6400)
  s.eq "both: the later wins" (timed.minTime 10000) (some 6400)
  s.eq "both: the later wins, other way" (timed.minTime 4000) (some 1000)
  s.eq "a zero window is refused" (parse "{\"within\":0}") none

def cryptoTests (s : Suite) : IO Unit := do
  IO.println "crypto"
  let bytes (l : List Nat) := ByteArray.mk (l.map Nat.toUInt8).toArray
  -- RFC 8439, section 2.8.2.
  let key := bytes ((List.range 32).map (0x80 + ·))
  let nonce := bytes [7, 0, 0, 0, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47]
  let aad := bytes [0x50, 0x51, 0x52, 0x53, 0xc0, 0xc1, 0xc2, 0xc3, 0xc4, 0xc5, 0xc6, 0xc7]
  let msg := "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the \
    future, sunscreen would be it.".toUTF8
  let sealed := Aead.encrypt key nonce aad msg
  s.eq "chacha20-poly1305 ciphertext" (Crypto.toHex (sealed.extract 0 16))
    "d31a8d34648e60db7b86afbc53ef7ec2"
  s.eq "chacha20-poly1305 tag" (Crypto.toHex (sealed.extract msg.size sealed.size))
    "1ae10b594f09e26a7e902ecbd0600691"
  s.eq "decrypts" ((Aead.decrypt key nonce aad sealed).map (·.data)) (some msg.data)
  s.eq "wrong aad is refused" ((Aead.decrypt key nonce (bytes [1]) sealed).map (·.data)) none
  let flipped := sealed.set! 3 (sealed[3]! ^^^ 1)
  s.eq "altered ciphertext is refused" ((Aead.decrypt key nonce aad flipped).map (·.data)) none
  s.eq "pbkdf2" (Crypto.toHex (Crypto.pbkdf2Sha256 "password".toUTF8 "salt".toUTF8 4096))
    "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"
  s.eq "pbkdf2, long key, two blocks"
    (Crypto.toHex (Crypto.pbkdf2Sha256 (bytes (List.replicate 100 120)) "salt".toUTF8 3 40))
    "59bfa49750dd5462ce38370a1e7abe0736ff334cf1c2f0d84f23a03435d660d1537367bcfb776a10"

def vaultTests (s : Suite) : IO Unit := do
  IO.println "vault"
  let h ← Vault.PasswordHash.create "correct horse" 1000
  s.check "password verifies" (h.verify "correct horse")
  s.check "wrong password fails" (!h.verify "correct hors")
  s.check "hash roundtrips"
    ((Vault.PasswordHash.parse h.toString).toOption.map (·.verify "correct horse") == some true)
  let other ← Vault.PasswordHash.create "correct horse" 1000
  s.check "salted" (h.hash.data != other.hash.data)
  let dataKey ← IO.getRandomBytes 32
  let w ← Vault.WrappedKey.wrap dataKey "pw" 1000
  s.eq "key unwraps" ((w.unwrap "pw").map (·.data)) (some dataKey.data)
  s.eq "key needs the password" ((w.unwrap "pW").map (·.data)) none
  let k := Vault.Keys.derive dataKey
  let id := Vault.keyedId k
  s.eq "keyed ids are stable" (id "mail" "mid:<a@b>") (id "mail" "mid:<a@b>")
  s.check "keyed ids depend on the source" (id "mail" "x" != id "work" "x")
  let c ← Vault.seal k "row 1" "Grüße"
  s.eq "content roundtrips" (← Vault.open k "row 1" c) "Grüße"
  s.check "content is bound to its row" ((← (Vault.open k "row 2" c).toBaseIO) matches .error _)

def searchTests (s : Suite) : IO Unit := do
  IO.println "search: words and queries"
  s.eq "case and umlauts fold" (Search.words "Müller, MÜLLER; Mueller muller")
    #["muller", "muller", "muller", "muller"]
  s.eq "sharp s, accents, ligatures" (Search.words "Straße Café Æsop ẞ")
    #["strasse", "cafe", "asop", "ss"]
  s.eq "punctuation separates" (Search.words "anna@faber.example: e-mail — „Grüße“ (2026)")
    #["anna", "faber", "example", "e", "mail", "grusse", "2026"]
  s.eq "other scripts stay" (Search.words "Привет мир") #["Привет", "мир"]
  let w (word : String) (p := false) : Search.Piece := { word, isPrefix := p }
  s.eq "words" (Search.parse "Bootcamp  Bonn").toOption (some { must := #[#[w "bootcamp"], #[w "bonn"]] })
  s.eq "phrase" (Search.parse "\"Bootcamp Bonn\" faber").toOption
    (some { must := #[#[w "bootcamp", w "bonn"], #[w "faber"]] })
  s.eq "prefix" (Search.parse "boot*").toOption (some { must := #[#[w "boot" true]] })
  s.eq "prefix in a phrase" (Search.parse "\"bootcamp bon*\"").toOption
    (some { must := #[#[w "bootcamp", w "bon" true]] })
  s.eq "punctuated term is a phrase" (Search.parse "anna@faber.example").toOption
    (some { must := #[#[w "anna", w "faber", w "example"]] })
  s.eq "exclusion" (Search.parse "bonn -bootcamp -\"x y\"").toOption
    (some { must := #[#[w "bonn"]], mustNot := #[#[w "bootcamp"], #[w "x", w "y"]] })
  s.eq "unterminated quote runs to the end" (Search.parse "\"a b").toOption
    (some { must := #[#[w "a", w "b"]] })
  s.check "short prefix refused" (Search.parse "b*" matches .error _)
  s.check "short once folded" (Search.parse "äe*" matches .error _)
  s.check "only exclusions refused" (Search.parse "-bonn" matches .error _)
  s.check "nothing to search refused" (Search.parse " !!! " matches .error _)
  let doc := #[Search.words "Bootcamp in Bonn", Search.words "Anna Faber <anna@faber.example>",
    Search.words "Die Anmeldung zum Bootcamp Bonn läuft. Grüße, Jürgen Müller", Search.words "plan.pdf"]
  let hit (q : String) := match Search.parse q with
    | .ok q => q.matches doc
    | .error _ => false
  s.check "word" (hit "bootcamp")
  s.check "words anywhere" (hit "faber anmeldung pdf")
  s.check "whole words only" (!hit "boot")
  s.check "prefix" (hit "boot*" && hit "anmeld*" && hit "BOOTCAMP*")
  s.check "phrase" (hit "\"bootcamp bonn\"" && hit "\"in bonn\"")
  s.check "phrase words apart" (!hit "\"bonn bootcamp\"")
  s.check "phrase does not span fields" (!hit "\"bonn anna\"")
  s.check "umlauts either way" (hit "mueller" && hit "MÜLLER" && hit "muller" && hit "grüsse"
    && hit "laeuft")
  s.check "exclusion" (!hit "bonn -faber" && hit "bonn -hamburg")
  s.check "every term" (!hit "bootcamp hamburg")
  -- The reference vectors of the SipHash paper: key 00 01 … 0f, messages 00 01 … of each length.
  let sk := Crypto.SipKey.ofBytes (ByteArray.mk ((List.range 16).map (·.toUInt8)).toArray)
  let msg (n : Nat) := ByteArray.mk ((List.range n).map (·.toUInt8)).toArray
  s.eq "siphash, empty" (Crypto.sipHash24 sk (msg 0)) 0x726fdb47dd0e0e31
  s.eq "siphash, one byte" (Crypto.sipHash24 sk (msg 1)) 0x74f839c593dc67fd
  s.eq "siphash, fifteen bytes" (Crypto.sipHash24 sk (msg 15)) 0xa129ca6149be45e5
  let hk := sk
  -- What a matching query looks up is always in what the document is indexed under.
  let terms := Search.indexTerms hk doc
  for q in ["bootcamp", "bo*", "mue*", "boo*", "boot*", "bootc*", "bootcamp*", "\"bootcamp bon*\"", "mueller",
      "anna@faber.example", "Grüße", "pla*"] do
    match Search.parse q with
    | .ok pq => s.check s!"index covers '{q}'" (pq.matches doc && (pq.terms hk).all terms.contains)
    | .error e => s.check s!"index covers '{q}'" false e
  s.check "terms are distinct" (terms.toList.eraseDups.length == terms.size)
  s.check "terms fit six bytes" (terms.all fun t => 0 ≤ t && t < 2 ^ 47)
  s.eq "time: seconds" (Server.parseTime "1796000000") (some 1796000000)
  s.eq "time: a day" (Server.parseTime "2026-12-05") (some 1796428800)
  s.eq "time: ISO 8601" (Server.parseTime "2026-12-05T01:00:00+01:00") (some 1796428800)
  s.eq "time: garbage" (Server.parseTime "yesterday") none

/-- The search index in a database: kept in step with inserts, replays and deletes, filled for
    notifications stored before it, and queried with filters and paging. -/
def searchDbTests (s : Suite) : IO Unit := do
  IO.println "search: database"
  let dir ← IO.FS.createTempDir
  let db ← Db.connect (dir / "test.sqlite")
  Db.migrate db
  Vault.install (← IO.getRandomBytes 32)
  let t0 := 1796000000
  let add (i : Nat) (src kind author title body : String) : IO Int := do
    let ev : RawEvent := { externalId := s!"e{i}", payload := Json.str "" }
    let some rawId ← Db.insertRaw db src ev (t0 + i * 100) | throw (IO.userError "duplicate")
    Db.upsertNotification db rawId src ev.externalId
      { kind, author, title, body, sentAt := some (t0 + i * 100) } (t0 + i * 100) false false
  let a ← add 1 "mail" "mail" "Anna Faber <anna@faber.example>" "Bootcamp" "Anmeldung zum Bootcamp in Bonn"
  let b ← add 2 "mail" "mail" "Jürgen Müller <jm@example.org>" "Re: Bootcamp" "Das Bootcamp Bonn beginnt"
  let c ← add 3 "zulip" "message" "Anna Faber" "#lean > bootcamp" "bonn? bootcamps are fun"
  let d ← add 4 "github" "PullRequest" "faber-bot" "Fix the boot loader" "nothing about camps"
  let e ← add 5 "mail" "mail" "Clara Klein" "Woche" "Grüße aus Köln"
  let ids (f : Db.Filter) : IO (Array Int) := do
    return (← Db.listNotifications db Scope.full { f with state := "all" }).map (·.id)
  let q (text : String) : Option Search.Query := (Search.parse text).toOption
  Db.indexComplete.set true
  s.eq "word" (← ids { q := q "bootcamp" }) #[c, b, a]
  s.eq "case and umlauts" (← ids { q := q "MUELLER" }) #[b]
  s.eq "umlauts in the text and the query" (← ids { q := q "grüsse koeln" }) #[e]
  s.eq "prefix" (← ids { q := q "bootc*" }) #[c, b, a]
  s.eq "prefix of six and more" (← ids { q := q "bootcam*" }) #[c, b, a]
  s.eq "prefix of two" (← ids { q := q "bo*" }) #[d, c, b, a]
  s.eq "prefix of folded umlaut" (← ids { q := q "mue*" }) #[b]
  s.eq "phrase" (← ids { q := q "\"bootcamp bonn\"" }) #[b]
  s.eq "both words, apart" (← ids { q := q "bootcamp bonn" }) #[c, b, a]
  s.eq "exclusion" (← ids { q := q "bootcamp -faber" }) #[b]
  s.eq "attachment-less author words" (← ids { q := q "faber" }) #[d, c, a]
  s.eq "no match" (← ids { q := q "hamburg" }) #[]
  s.eq "source" (← ids { q := q "faber", source := some "mail" }) #[a]
  s.eq "kind" (← ids { q := q "faber", kind := some "PullRequest" }) #[d]
  s.eq "kind without q" (← ids { kind := some "message" }) #[c]
  s.eq "author" (← ids { author := q "faber" }) #[d, c, a]
  s.eq "author phrase" (← ids { author := q "\"anna faber\"" }) #[c, a]
  s.eq "author with q" (← ids { author := q "faber", q := q "bonn*" }) #[c, a]
  s.eq "author and source" (← ids { author := q "faber", source := some "zulip" }) #[c]
  s.eq "since" (← ids { q := q "faber", since := some (t0 + 300) }) #[d, c]
  s.eq "until, exclusive" (← ids { q := q "faber", «until» := some (t0 + 300) }) #[a]
  s.eq "since and until" (← ids { since := some (t0 + 200), «until» := some (t0 + 400) }) #[c, b]
  let inScope ← Db.listNotifications db { sources := some #["zulip"] } { state := "all", q := q "faber" }
  s.eq "scope applies" (inScope.map (·.id)) #[c]
  -- Paging: two at a time, by the cursor of the last one.
  let mut seen := #[]
  let mut before := none
  repeat
    let page ← Db.listNotifications db Scope.full
      { state := "all", q := q "bootc*", limit := 2, before }
    seen := seen ++ page.map (·.id)
    let some last := page.back? | break
    if page.size < 2 then break
    before := some (last.time, last.id)
  s.eq "paged" seen #[c, b, a]
  s.eq "oldest first" (← ids { q := q "bootc*", sort := "oldest" }) #[a, b, c]
  -- A replay changes what is found.
  let some raw := (← (← db query!"SELECT raw_id FROM notification WHERE id = {Int64.ofInt e}"
    as Int64).toArray)[0]? | s.check "raw id" false
  let changed : NotificationData :=
    { kind := "mail", author := "Clara Klein", title := "Woche", body := "Grüße aus Hamburg" }
  discard <| Db.upsertNotification db raw.toInt "mail" "e5"
    { changed with sentAt := some (t0 + 500) } (t0 + 500) false false
  s.eq "replay: new words" (← ids { q := q "hamburg" }) #[e]
  s.eq "replay: old words gone" (← ids { q := q "koln" }) #[]
  let blockSize := (← (← db query!"SELECT sum(length(ids)) FROM search_block" as Int64).toArray)[0]!
  discard <| Db.upsertNotification db raw.toInt "mail" "e5"
    { changed with sentAt := some (t0 + 500) } (t0 + 500) false false
  s.eq "replay of the same: nothing added"
    (← (← db query!"SELECT sum(length(ids)) FROM search_block" as Int64).toArray)[0]! blockSize
  let indexed (id : Int) : IO Bool := do
    return !(← (← db query!"SELECT 1 FROM search_doc WHERE notification_id = {Int64.ofInt id}"
      as Int64).toArray).isEmpty
  s.check "indexed" (← indexed d)
  s.eq "found before the delete" (← ids { q := q "loader" }) #[d]
  db exec!"DELETE FROM notification WHERE id = {Int64.ofInt d}"
  s.check "delete: no longer indexed" (!(← indexed d))
  s.eq "delete: not found" (← ids { q := q "loader" }) #[]
  -- A database from before the index: version 3, nothing indexed.
  db.exec "DROP TABLE search_block; DROP TABLE search_doc; DROP TRIGGER notification_unindex;
    DROP INDEX notification_list; CREATE INDEX notification_list ON notification
    (archived, outgoing, read, starred, source, thread_key, sent_at, received_at);
    PRAGMA user_version = 3"
  Db.migrate db
  s.eq "migrated" (← (← db query!"PRAGMA user_version" as Int64).toArray) #[4]
  let idx ← (← db query!"SELECT sql FROM sqlite_master WHERE name = 'notification_list'"
    as String).toArray
  s.check "list index has kind" (idx.any (·.endsWith "received_at, kind)"))
  Db.indexComplete.set false
  s.eq "before indexing: found on the text" (← ids { q := q "bootcamp" }) #[c, b, a]
  s.eq "indexing" (← Db.indexPending db (batch := 2)) 4
  s.check "indexed then" (← Db.indexComplete.get)
  s.eq "after indexing" (← ids { q := q "bootcamp" }) #[c, b, a]
  s.eq "after indexing, prefix" (← ids { q := q "bootc*", source := some "zulip" }) #[c]
  s.eq "nothing left to index" (← Db.indexPending db) 0
  IO.FS.removeDirAll dir

def changeTests (s : Suite) : IO Unit := do
  IO.println "changes"
  let (start, _) ← changesSince 0
  bumpChanges (some #[1, 2])
  bumpChanges (some #[3])
  let (now, c) ← changesSince start
  s.eq "merged ids" (now, c) (start + 2, some #[1, 2, 3])
  bumpChanges none
  s.eq "unknown change" (← changesSince now).2 none
  for _ in [0:300] do bumpChanges (some #[4])
  s.eq "too far behind" (← changesSince now).2 none

def oauthTests (s : Suite) : IO Unit := do
  IO.println "oauth2"
  s.eq "form encoding" (OAuth2.formEncode "a b/c+d~é") "a%20b%2Fc%2Bd~%C3%A9"
  let err (r : Except String OAuth2.Grant) : Option String := match r with
    | .error e => some e
    | .ok _ => none
  s.eq "grant" (OAuth2.parseResponse 200
      "{\"token_type\":\"Bearer\",\"expires_in\":4049,\"access_token\":\"at\",\"refresh_token\":\"rt\"}").toOption
    (some { accessToken := "at", refreshToken := some "rt", expiresIn := 4049 })
  s.eq "grant without rotation" (OAuth2.parseResponse 200 "{\"access_token\":\"at\"}").toOption
    (some { accessToken := "at", refreshToken := none, expiresIn := 3600 })
  s.eq "error, first line of the description" (err (OAuth2.parseResponse 400
      "{\"error\":\"invalid_grant\",\"error_description\":\"AADSTS70008: expired.\\r\\nTrace ID: x\"}"))
    (some "invalid_grant: AADSTS70008: expired.")
  s.eq "curl config quoting" (Http.configQuote "a\"b\\c\nd") "\"a\\\"b\\\\c\\nd\""
  s.eq "curl config" (Http.configFor #[("Authorization", "Bearer t")] (some "x=1"))
    "header = \"Authorization: Bearer t\"\ndata-binary = \"x=1\"\n"

/-- Bytes from lowercase hex, for test vectors. -/
def unhex (s : String) : ByteArray := Id.run do
  let d (c : Char) : Nat := if c.isDigit then c.toNat - '0'.toNat else c.toNat - 'a'.toNat + 10
  let cs := s.toList.toArray
  let mut out := ByteArray.empty
  for i in [0:cs.size / 2] do
    out := out.push (d cs[2 * i]! * 16 + d cs[2 * i + 1]!).toUInt8
  return out

def secondFactorCryptoTests (s : Suite) : IO Unit := do
  IO.println "second-factor crypto"
  s.eq "sha1" (Crypto.toHex (Crypto.sha1 "abc".toUTF8)) "a9993e364706816aba3e25717850c26c9cd0d89d"
  s.eq "hmac-sha1, RFC 6238 seed at step 1"
    (Crypto.toHex (Crypto.hmacSha1 "12345678901234567890".toUTF8 (unhex "0000000000000001")))
    "75a48a19d4cbe100644e8ac1397eea747a2d33ab"
  -- From Python's `cryptography`: a P-256 key, a message and its ES256 signature.
  let spki := unhex "3059301306072a8648ce3d020106082a8648ce3d03010703420004471c3e758c4904285bba7e53118ed0f524adeb0757d25bd2f8e7b0d76dfa714cdd520f7aca8a8b917acc37f51de8f0c9bbe3ad858382e702dc25a12d09f7a858"
  let msg := "angelia webauthn test".toUTF8
  let sig := unhex "3045022070c834624418539efb019c0ec7b1d9de8eca92b7a2ff29209a6473592885e986022100946b54c9e5eb55764487d8e5093ae4dadebc5fe8167683d56ef74fe49f6cc781"
  let some key := P256.parseSpki spki | s.check "spki parses" false
  let some (r, sv) := P256.parseDerSignature sig | s.check "signature parses" false
  s.check "es256 verifies" (P256.verify key (Crypto.sha256 msg) r sv)
  s.check "es256 rejects another message" (!P256.verify key (Crypto.sha256 "angelia".toUTF8) r sv)
  s.check "es256 rejects another signature" (!P256.verify key (Crypto.sha256 msg) r (sv + 1))
  s.check "off-curve key refused" (P256.parseSpki (spki.set! 90 (spki[90]! ^^^ 1))).isNone
  s.eq "base64url" (base64url "any carnal pleas".toUTF8) "YW55IGNhcm5hbCBwbGVhcw"
  s.eq "base64url roundtrip" ((unbase64url (base64url (unhex "fbff00"))).map (·.data)) (some (unhex "fbff00").data)
  s.eq "base32" (base32 "foobar".toUTF8) "MZXW6YTBOI"
  let seed := "12345678901234567890".toUTF8
  s.eq "hotp, RFC 4226" ((List.range 3).map (hotp seed)) [755224, 287082, 359152]
  -- 59 s is step 1, whose code is 287082.
  s.eq "totp accepts the current code" (totpMatch seed 59 0 "287 082") (some 1)
  s.eq "totp accepts one step of drift" (totpMatch seed 89 0 "287082") (some 1)
  s.eq "totp refuses a spent code" (totpMatch seed 59 1 "287082") none
  s.eq "totp refuses a wrong code" (totpMatch seed 59 0 "287083") none
  let rp := RelyingParty.ofOrigin "http://localhost:8093"
  s.eq "relying party id" rp.id "localhost"
  -- Built in Python as a browser would hand them over, signed with the key above.
  let regAuth := unhex "49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97634100000000000000000000000000000000000000000010000102030405060708090a0b0c0d0e0fa5010203262001215820471c3e758c4904285bba7e53118ed0f524adeb0757d25bd2f8e7b0d76dfa714c225820dd520f7aca8a8b917acc37f51de8f0c9bbe3ad858382e702dc25a12d09f7a858"
  let regCd := unhex "7b2274797065223a2022776562617574686e2e637265617465222c20226368616c6c656e6765223a2022636d566e4c574e6f595778735a57356e5a51222c20226f726967696e223a2022687474703a2f2f6c6f63616c686f73743a38303933227d"
  match verifyRegistration rp "cmVnLWNoYWxsZW5nZQ" regCd regAuth spki (-7) with
  | .ok c => s.eq "registration: credential id" c.id (base64url (unhex "000102030405060708090a0b0c0d0e0f"))
  | .error e => s.check "registration verifies" false e
  s.check "registration with another challenge is refused"
    (verifyRegistration rp "b3RoZXI" regCd regAuth spki (-7) matches .error _)
  s.check "registration with a key not in the authenticator data is refused"
    (verifyRegistration rp "cmVnLWNoYWxsZW5nZQ" regCd regAuth
      (unhex "3059301306072a8648ce3d020106082a8648ce3d030107034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5")
      (-7) matches .error _)
  let auth := unhex "49960de5880e8c687434170f6476605b8fe4aeb9a28632c7995cf3ba831d97630100000005"
  let cd := unhex "7b2274797065223a2022776562617574686e2e676574222c20226368616c6c656e6765223a20226247396e61573474593268686247786c626d646c222c20226f726967696e223a2022687474703a2f2f6c6f63616c686f73743a38303933222c202263726f73734f726967696e223a2066616c73657d"
  let asig := unhex "304402204707e6064566433603c83d0cfa38ac5a94c939712e3178ef89e70ae8630fee1f02202c0770b1323c505aef2622b6587e8a878503df8a3fc9d713eff33c333febb768"
  let cred : Credential := { id := "", publicKey := spki, signCount := 4 }
  s.eq "assertion verifies, counter advances"
    (verifyAssertion rp "bG9naW4tY2hhbGxlbmdl" cred cd auth asig).toOption (some 5)
  s.check "assertion with a stale counter is refused"
    (verifyAssertion rp "bG9naW4tY2hhbGxlbmdl" { cred with signCount := 5 } cd auth asig matches .error _)
  s.check "assertion for another origin is refused"
    (verifyAssertion (RelyingParty.ofOrigin "http://localhost:9999") "bG9naW4tY2hhbGxlbmdl" cred cd auth asig
      matches .error _)
  s.check "assertion with a flipped byte is refused"
    (verifyAssertion rp "bG9naW4tY2hhbGxlbmdl" cred cd (auth.set! 36 6) asig matches .error _)

/-! ## Drafts -/

def draftTests (s : Suite) : IO Unit := do
  IO.println "drafts"
  s.check "valid address" (validAddress "ann.example+x@mail.example.org")
  s.check "address literal" (validAddress "a@[192.0.2.1]")
  s.check "no domain" (!validAddress "ann@")
  s.check "two @" (!validAddress "a@b@c.org")
  s.check "empty label" (!validAddress "a@b..org")
  s.check "dot at the end of the local part" (!validAddress "a.@b.org")
  s.check "hyphen at a label's end" (!validAddress "a@b-.org")
  s.eq "address list checked" ((checkAddressList "\"Doe, Jane\" <jane@x.org>, bob@y.org").toOption.map
      (·.map (·.addr))) (some #["jane@x.org", "bob@y.org"])
  s.check "one bad address in a list is an error"
    (checkAddressList "jane@x.org, not an address" matches .error _)
  s.check "a bad domain in brackets is an error" (checkAddressList "Ann <ann@exa mple.org>" matches .error _)
  s.check "imap: a list with garbage is refused"
    (Connector.ImapSource.checkDraft { to := #["a@b.org, garbage"] } matches .error _)
  s.check "content type" (validContentType "application/pdf" && validContentType "image/svg+xml")
  s.check "content type with parameters is refused" (!validContentType "text/plain; charset=utf-8")
  s.check "content type with a line break is refused" (!validContentType "text/plain\r\nBcc: x@y.org")
  s.check "base64" (Server.isBase64 "aGVs\r\nbG8gd29y\r\nbGQ=" && Server.isBase64 "")
  s.check "not base64" (!Server.isBase64 "hello world" && !Server.isBase64 "aGk" && !Server.isBase64 "a===")
  s.check "padding only at the end" (!Server.isBase64 "aG==aGk=" && !Server.isBase64 "a=b=")
  s.eq "base64 sizes" (#["", "aGk=", "aGVsbG8=", "aGVs\r\nbG8gd29y\r\nbGQ=", "aGVsbG8hIQ=="].map
    Server.base64Size?) #[some 0, some 2, some 5, some 11, some 7]
  s.eq "file name, ASCII" (fileParam "filename" "a \"b\".txt") "filename=\"a \\\"b\\\".txt\""
  s.eq "file name, UTF-8 (RFC 2231)" (fileParam "filename" "Prüfung 1.pdf")
    "filename*=UTF-8''Pr%C3%BCfung%201.pdf"
  s.eq "file name, line breaks dropped" (fileParam "name" "a\r\nb") "name=\"ab\""
  let big := ByteArray.mk ((List.range 200).toArray.map (·.toUInt8))
  s.check "base64 lines of at most 76" ((base64Lines big).splitOn "\r\n" |>.all (·.length ≤ 76))
  s.eq "base64 lines decode back" (base64Decode (base64Lines big)).toList big.toList
  for n in [0, 1, 2, 3, 56, 57, 58, 114, 1000] do
    let b := ByteArray.mk ((List.range n).toArray.map (fun i => (i * 7 + 3).toUInt8))
    let enc := base64Lines b
    s.eq s!"base64 lines, {n} bytes: as one line" (enc.replace "\r\n" "") (Imap.base64Encode b)
    s.check s!"base64 lines, {n} bytes: 76 a line" ((enc.splitOn "\r\n").dropLast.all (·.length == 76))
  -- A draft with Bcc and attachments, written and read back.
  let (inReplyTo, references) := replyThreading toAnswer
  let envelope : Envelope := {
    «from» := { name := "Jürgen", addr := "me@example.org" }, date := 1792497787
    messageId := "d1@example.org", inReplyTo, references, keepBcc := true }
  let d : Draft := { to := #["Ann <ann@example.org>"], bcc := #["hidden@example.org"]
                     subject := "Grüße – Entwurf", body := "Hallo\nWelt" }
  let raw := compose envelope d #[
    { filename := "Prüfung.pdf", contentType := "application/pdf", data := "hello world".toUTF8 },
    { filename := "data.bin", data := ByteArray.mk #[0, 0xff, 0x0d, 0x0a] }]
  s.check "the draft is ASCII" (raw.all fun (c : Char) => c.toNat < 128)
  let hs := parseHeaders (splitHeaderBody raw).1
  s.eq "draft keeps Bcc" (hs.get? "bcc") (some "hidden@example.org")
  s.eq "draft from, encoded" ((parseMessage raw).from) "Jürgen <me@example.org>"
  s.eq "draft in reply to" (hs.get? "in-reply-to") (some "<q@example.org>")
  s.eq "draft references" (hs.get? "references") (some "<root@example.org> <q@example.org>")
  let m := parseMessage raw
  s.eq "draft subject decodes" m.subject "Grüße – Entwurf"
  s.eq "draft text" m.text "Hallo\nWelt"
  s.eq "draft attachments" (m.attachments.map fun a => (a.name, a.mime, a.size))
    #[("Prüfung.pdf", "application/pdf", 11), ("data.bin", "application/octet-stream", 4)]
  s.eq "draft attachment content" ((attachmentAt raw 1).map (·.2.toList)) (some [0, 0xff, 0x0d, 0x0a])
  s.eq "sent mail still has no Bcc" ((parseHeaders (splitHeaderBody
    (compose { envelope with keepBcc := false } d)).1).get? "bcc") none
  s.eq "a draft without recipients has no To" ((parseHeaders (splitHeaderBody
    (compose envelope { subject := "x" })).1).get? "to") none
  let listed := #[
    Response.list? #[.text "* LIST (\\HasNoChildren \\Sent) \"/\" Sent"],
    Response.list? #[.text "* LIST (\\HasNoChildren \\Drafts) \"/\" \"Entw&APw-rfe\""]].filterMap id
  s.eq "the drafts folder" (draftsMailbox? listed) (some "Entwürfe")
  s.eq "search response" (Response.search? #[.text "* SEARCH 3 17 42"]) (some #[3, 17, 42])
  s.eq "empty search response" (Response.search? #[.text "* SEARCH"]) (some #[])
  let scope (j : Json) := (fromJson? j : Except String Scope).toOption.map (·.drafts)
  s.eq "scope: drafts off by default" (scope (Json.mkObj [])) (some false)
  s.eq "scope: send does not give drafts" (scope (Json.mkObj [("send", true)])) (some false)
  s.eq "scope: drafts" (scope (Json.mkObj [("drafts", true)])) (some true)

/-- Run a fake IMAP server (`test/fake_imap.py`) serving `dir` on `port`, with `args`, for `act`,
    which gets the connector's `transport` to it. -/
def withFakeImapOn (dir : System.FilePath) (port : Nat) (args : Array String)
    (act : Array String → IO α) : IO α := do
  let child ← IO.Process.spawn {
    cmd := "python3",
    args := #["test/fake_imap.py", dir.toString, toString port] ++ args,
    stdin := .null, stdout := .null, stderr := .null }
  let transport := #["nc", "127.0.0.1", toString port]
  try
    -- Up, and has read the directory.
    for _ in [0:50] do
      IO.sleep 100
      let ok ← (do
        let c ← Conn.open (.command transport)
        c.logout : IO Unit).toBaseIO
      if ok matches .ok _ then break
    IO.sleep 500
    act transport
  finally
    child.kill
    discard child.wait

/-- Run a fake IMAP server on `port`, serving an empty directory, for `act`. -/
def withFakeImap (port : Nat) (args : Array String) (act : IO α) : IO α := do
  let dir ← IO.FS.createTempDir
  try withFakeImapOn dir port args fun _ => act
  finally IO.FS.removeDirAll dir

def imapSource (port : Nat) (extra : List (String × Json) := []) : SourceConfig :=
  { name := "mail", kind := "imap", settings := Json.mkObj ([("kind", Json.str "imap"),
      ("username", Json.str "me@example.org"), ("password", Json.str "x"),
      ("displayName", Json.str "Me"),
      ("transport", toJson #["nc", "127.0.0.1", toString port])] ++ extra) }

/-- The messages of a folder on the fake server, with their flags. -/
def folderContents (port : Nat) (folder : String) : IO (Array Fetched) := do
  let c ← Conn.open (.command #["nc", "127.0.0.1", toString port])
  c.login (.password "me@example.org" "x")
  let mb ← c.select folder
  let fs ← if mb.exists_ == 0 then pure #[] else c.fetch "1:*" false 1000000
  c.logout
  return fs

def apiRequest (ctx : Server.AppContext) (token : String) (method : Std.Http.Method)
    (path : List String) (body : String := "") : IO Server.ApiResponse :=
  Server.runApi ctx { method, segments := path, query := fun _ => none, body
                      header := fun h => if h == "authorization" then some s!"Bearer {token}" else none }

def draftImapTests (s : Suite) : IO Unit := do
  IO.println "drafts over IMAP"
  let port := 11931
  withFakeImap port #[] do
    let src := imapSource port
    let saved ← Connector.ImapSource.saveDraft src "unused.sqlite"
      { to := #["Ann <ann@example.org>"], subject := "Re: x", body := "Ja" }
      #[{ filename := "a.txt", contentType := "text/plain", data := "hi".toUTF8 }]
      (some (Json.mkObj [("raw", toAnswer)]))
    s.eq "stored in the \\Drafts folder" saved.folder "Entwürfe"
    let fs ← folderContents port "Entwürfe"
    s.eq "one draft" fs.size 1
    s.check "flagged \\Draft" (fs.all (·.flags.contains "\\Draft")) s!"{fs.map (·.flags)}"
    let raw := (fs[0]?.bind (·.body)).getD ""
    s.eq "its Message-ID" (messageIdOf raw) (some saved.messageId)
    s.eq "in reply to the original" ((parseHeaders (splitHeaderBody raw).1).get? "in-reply-to")
      (some "<q@example.org>")
    s.eq "nothing in Sent" (← folderContents port "Sent").size 0
    -- A message that is not a draft, with the same Message-ID: never deleted.
    let c ← Conn.open (.command #["nc", "127.0.0.1", toString port])
    c.login (.password "me@example.org" "x")
    c.append "Entwürfe" raw "\\Seen"
    -- One the user's mail program marked deleted and has not expunged: never expunged by us.
    c.append "Entwürfe" "Subject: mine\r\n\r\nx\r\n" "\\Seen \\Deleted"
    c.logout
    s.eq "deleted" (← Connector.ImapSource.deleteDraft src "unused.sqlite" saved.messageId saved.folder)
      .removed
    let left ← folderContents port "Entwürfe"
    s.eq "only the draft is gone" (left.map (·.flags.qsort (· < ·))) #[#["\\Seen"], #["\\Deleted", "\\Seen"]]
    s.eq "deleted again: gone already"
      (← Connector.ImapSource.deleteDraft src "unused.sqlite" saved.messageId saved.folder) .gone
  withFakeImap (port + 1) #["unflagged-drafts"] do
    let saved ← Connector.ImapSource.saveDraft (imapSource (port + 1)
      [("draftsFolder", "Brouillons")]) "unused.sqlite" { subject := "x" } #[] none
    s.eq "no \\Drafts: the configured folder" saved.folder "Brouillons"
    s.eq "stored there" (← folderContents (port + 1) "Brouillons").size 1
    let r ← (Connector.ImapSource.saveDraft (imapSource (port + 1)) "unused.sqlite" {} #[] none).toBaseIO
    s.check "no drafts folder at all: an error" (r matches .error _)
  -- A server without UIDPLUS: its only EXPUNGE would take everything marked deleted with it.
  withFakeImap (port + 3) #["no-uidplus"] do
    let src := imapSource (port + 3)
    let saved ← Connector.ImapSource.saveDraft src "unused.sqlite" { subject := "x" } #[] none
    let c ← Conn.open (.command #["nc", "127.0.0.1", toString (port + 3)])
    c.login (.password "me@example.org" "x")
    c.append "Entwürfe" "Subject: mine\r\n\r\nx\r\n" "\\Seen \\Deleted"
    c.logout
    s.eq "no UIDPLUS: only marked deleted"
      (← Connector.ImapSource.deleteDraft src "unused.sqlite" saved.messageId saved.folder) .marked
    let left ← folderContents (port + 3) "Entwürfe"
    s.eq "no UIDPLUS: nothing expunged" left.size 2
    s.check "no UIDPLUS: the draft flagged \\Deleted"
      (left.any fun f => f.flags.contains "\\Draft" && f.flags.contains "\\Deleted") s!"{left.map (·.flags)}"
    s.check "no UIDPLUS: the user's own deleted message is still there"
      (left.any fun f => !f.flags.contains "\\Draft" && f.flags.contains "\\Deleted") s!"{left.map (·.flags)}"
  -- Through the API, with tokens.
  IO.println "drafts API"
  withFakeImap (port + 2) #[] do
    let dir ← IO.FS.createTempDir
    let dbPath := dir / "test.sqlite"
    Vault.install (← IO.getRandomBytes 32)
    let db ← Db.connect dbPath
    Db.migrate db
    let src := imapSource (port + 2)
    let other : SourceConfig := { name := "gh", kind := "github", settings := Json.mkObj [] }
    let ctx : Server.AppContext := {
      config := { dbPath, sources := #[src, other], maxAttachmentBytes := 8
                  maxTotalAttachmentBytes := 12 }, db := ← Std.Mutex.new db
      onUnlock := pure (), loginLock := ← Std.Mutex.new (), pending := ← IO.mkRef #[] }
    let cctx : ConnectorCtx := { source := src, dbPath, db, normalize := Connector.ImapSource.normalize
                                 stop := ← IO.mkRef false }
    discard <| cctx.ingest #[{ externalId := "mid:q@example.org"
                               payload := Json.mkObj [("raw", toAnswer), ("folder", "INBOX")] }]
    let some nid ← Db.notificationIdOf db "mail" "mid:q@example.org"
      | s.check "notification stored" false
    let token (scope : Scope) : IO String := do
      let t := "agl_" ++ (← randomToken 16)
      discard <| Db.createToken db "t" (Crypto.sha256Hex t) scope
      return t
    let drafter ← token { drafts := true }
    let drafter2 ← token { drafts := true }
    let sender ← token { send := true }
    let elsewhere ← token { drafts := true, sources := some #["gh"] }
    let body := (Json.mkObj [("in_reply_to", nid), ("body", "Gerne.\n"),
      ("attachments", toJson #[Json.mkObj [("filename", "plan.txt"), ("contentType", "text/plain"),
        ("content", "aGVsbG8=")]])]).compress
    let path := ["sources", "mail", "drafts"]
    s.eq "send-only token may not create drafts"
      (← apiRequest ctx sender .post path body).status .forbidden
    s.eq "drafts token may not send"
      (← apiRequest ctx drafter .post ["sources", "mail", "messages"] "{\"to\":[\"a@b.org\"]}").status
      .forbidden
    s.eq "drafts token may not reply"
      (← apiRequest ctx drafter .post ["notifications", toString nid, "reply"] "{}").status .forbidden
    s.eq "a source out of scope is unknown"
      (← apiRequest ctx elsewhere .post path body).status .notFound
    s.eq "a source that cannot keep drafts"
      (← apiRequest ctx elsewhere .post ["sources", "gh", "drafts"] "{}").status .badRequest
    s.eq "a bad address is refused"
      (← apiRequest ctx drafter .post path "{\"to\":[\"ann@example.org, nope\"]}").status .badRequest
    s.eq "bad base64 is refused" (← apiRequest ctx drafter .post path
      "{\"attachments\":[{\"filename\":\"a\",\"content\":\"not base64!\"}]}").status .badRequest
    s.eq "a header in a content type is refused" (← apiRequest ctx drafter .post path
      "{\"attachments\":[{\"filename\":\"a\",\"contentType\":\"text/plain\\r\\nBcc: x@y.org\",\"content\":\"\"}]}").status
      .badRequest
    let file (content : String) := Json.mkObj [("filename", "f"), ("content", content)]
    let withFiles (fs : Array Json) := (Json.mkObj [("to", toJson #["a@b.org"]),
      ("attachments", toJson fs)]).compress
    let big ← apiRequest ctx drafter .post path (withFiles #[file "aGVsbG8gd29ybGQ="])
    s.eq "a file over the limit: 413" big.status .payloadTooLarge
    s.check "a file over the limit: says so"
      ((((big.body.getObjValAs? String "error").toOption.getD "").splitOn "at most 8 bytes").length == 2)
      big.body.compress
    s.eq "files over the limit together: 413" (← apiRequest ctx drafter .post path
      (withFiles #[file "aGVsbG8=", file "aGVsbG8=", file "aGVsbG8="])).status .payloadTooLarge
    s.eq "the limits leave nothing stored" (← folderContents (port + 2) "Entwürfe").size 0
    let r ← apiRequest ctx drafter .post path body
    s.eq "created" r.status .created
    s.eq "subject from the original" (r.body.getObjValAs? String "subject").toOption
      (some "Re: Treffen am Freitag")
    s.eq "to the original's Reply-To" (r.body.getObjValAs? (Array String) "to").toOption
      (some #["list@example.org"])
    s.eq "in reply to" (r.body.getObjValAs? Int "inReplyTo").toOption (some nid)
    let id := (r.body.getObjValAs? Int "id").toOption.getD 0
    let fs ← folderContents (port + 2) "Entwürfe"
    let raw := (fs[0]?.bind (·.body)).getD ""
    let m := parseMessage raw
    s.check "body, then the original quoted"
      (m.text.startsWith "Gerne.\n" && (m.text.splitOn "> Passt 15 Uhr?").length == 2) m.text
    s.eq "threaded" m.threadKey (some "root@example.org")
    s.eq "the attachment" ((attachmentAt raw 0).map fun (a, b) => (a.name, String.fromUTF8? b))
      (some ("plan.txt", some "hello"))
    s.eq "nothing sent" (← folderContents (port + 2) "Sent").size 0
    let r2 ← apiRequest ctx drafter .post path
      (Json.mkObj [("in_reply_to", nid), ("quote", false), ("body", "Kurz."), ("subject", "Eigener")]).compress
    s.eq "unquoted: created" r2.status .created
    let m2 := parseMessage (((← folderContents (port + 2) "Entwürfe")[1]?.bind (·.body)).getD "")
    s.eq "unquoted: just the body" m2.text "Kurz."
    s.eq "unquoted: own subject" m2.subject "Eigener"
    let l ← apiRequest ctx drafter .get path
    s.eq "listed, newest first" ((l.body.getArr?.toOption.getD #[]).map (·.getObjValAs? Int "id" |>.toOption))
      #[(r2.body.getObjValAs? Int "id").toOption, some id]
    s.eq "another token sees none of them"
      ((← apiRequest ctx drafter2 .get path).body.getArr?.toOption.map (·.size)) (some 0)
    s.eq "another token cannot delete them"
      (← apiRequest ctx drafter2 .delete (path ++ [toString id])).status .notFound
    s.eq "send-only token may not list drafts" (← apiRequest ctx sender .get path).status .forbidden
    s.eq "send-only token may not delete drafts"
      (← apiRequest ctx sender .delete (path ++ [toString id])).status .forbidden
    s.eq "unknown draft" (← apiRequest ctx drafter .delete (path ++ ["999"])).status .notFound
    let d ← apiRequest ctx drafter .delete (path ++ [toString id])
    s.eq "deleted" (d.status, (d.body.getObjValAs? Bool "found").toOption,
      (d.body.getObjValAs? Bool "removed").toOption) (.ok, some true, some true)
    s.eq "one left on the server" (← folderContents (port + 2) "Entwürfe").size 1
    s.eq "one left listed" ((← apiRequest ctx drafter .get path).body.getArr?.toOption.map (·.size)) (some 1)
    s.eq "deleted once only" (← apiRequest ctx drafter .delete (path ++ [toString id])).status .notFound
    IO.FS.removeDirAll dir

/-! ## Messages being written (`/api/drafts`) -/

/-- Keep a new message being written for `owner`, as `POST /api/drafts` does. -/
def addCompose (db : Db.Conn) (owner : Db.DraftOwner) (d : ComposeDraft) (key : Option String := none)
    (rev := 0) : IO Db.StoredCompose := do
  let .saved stored _ ← Db.saveCompose db owner none key rev d
    | throw (IO.userError "draft not kept")
  return stored

def composeDraftTests (s : Suite) : IO Unit := do
  IO.println "drafts being written"
  let d : ComposeDraft := { source := "mail", to := #["ann@"], subject := "Re: x\r\nBcc: y",
                            body := "Hälfte", inReplyTo := some 7, all := true, mailDraft := some 3
                            staleMailDrafts := #[{ source := "mail", id := 2 }] }
  s.eq "round trip" (fromJson? (toJson d) |>.toOption) (some d)
  s.eq "only the source is needed" (fromJson? (Json.mkObj [("source", "mail")]) |>.toOption)
    (some ({ source := "mail" } : ComposeDraft))
  s.check "no source: an error" ((fromJson? (Json.mkObj [("body", "x")]) : Except String ComposeDraft)
    matches .error _)
  s.eq "in_reply_to as well" ((fromJson? (Json.mkObj [("source", "m"), ("in_reply_to", 5)]) :
    Except String ComposeDraft).toOption.bind (·.inReplyTo)) (some 5)
  s.eq "size counts bytes" ({ source := "m", to := #["äb"], body := "ü" } : ComposeDraft).size 5
  s.eq "the message as written" d.message
    { to := #["ann@"], subject := "Re: x\r\nBcc: y", body := "Hälfte" }
  -- Sealed in the database, and bound to its row.
  let dir ← IO.FS.createTempDir
  try
    Vault.install (← IO.getRandomBytes 32)
    let db ← Db.connect (dir / "c.sqlite")
    Db.migrate db
    let a ← addCompose db .anyone d
    let b ← addCompose db (.token 9) { source := "other", body := "geheim" }
    let raw ← (← db query!"SELECT content FROM compose_draft WHERE id = {Int64.ofInt b.id}" as ByteArray).toArray
    s.check "sealed: the text is not in the database"
      (raw.all fun bs => (String.fromUTF8? bs |>.map (·.splitOn "geheim" |>.length)) != some 2)
    s.eq "read back" ((← Db.getCompose db a.id).map (·.draft)) (some d)
    s.eq "a token sees its own only" ((← Db.listCompose db (.token 9)).map (·.id)) #[b.id]
    s.eq "a session all" ((← Db.listCompose db).size) 2
    s.check "another token cannot change it"
      ((← Db.saveCompose db (.token 8) (some b.id) none 0 { source := "other" }) matches .missing)
    let u ← Db.saveCompose db (.token 9) (some b.id) none 0 { source := "mail", body := "neu" }
    s.check "changed, source too" (match u with
      | .saved st false => st.draft == { source := "mail", body := "neu" } | _ => false)
    s.eq "and read back" ((← Db.getCompose db b.id).map (·.draft.body)) (some "neu")
    -- Saved twice under one key: one draft; an older save arriving late changes nothing.
    let k1 ← addCompose db (.token 9) { source := "mail", body := "eins" } (some "k-1") 2
    let k2 ← addCompose db (.token 9) { source := "mail", body := "zwei" } (some "k-1") 3
    s.eq "the same key: the same draft" k2.id k1.id
    s.check "an older save is not kept"
      ((← Db.saveCompose db (.token 9) none (some "k-1") 1 { source := "mail", body := "alt" })
        matches .stale _)
    s.eq "the newer text stays" ((← Db.getCompose db k1.id).map (·.draft.body)) (some "zwei")
    s.check "another token's key is not found"
      ((← addCompose db (.token 8) { source := "mail" } (some "k-1")).id != k1.id)
    -- Which copy in the drafts folder it has is kept apart from the text, whichever is first.
    let c ← addCompose db (.token 9) { source := "mail", body := "Anfang" }
    -- A save while the copy was made: the copy's id is set, and the text saved stays.
    discard <| Db.saveCompose db (.token 9) (some c.id) none 0 { source := "mail", body := "neuer" }
    let r ← Db.setComposeMail db c.id (.token 9) { source := "mail", id := 41 }
    s.eq "copy set, no copy before" (r.map (·.2)) (some none)
    s.eq "the text saved meanwhile is kept" ((← Db.getCompose db c.id).map (·.draft.body)) (some "neuer")
    -- A save after the copy: the save has no copy (`mailDraft` is angelia's), and keeps it.
    discard <| Db.saveCompose db (.token 9) (some c.id) none 0 { source := "mail", body := "neuest" }
    s.eq "the copy stays the draft's" ((← Db.getCompose db c.id).bind (·.draft.mailDraft)) (some 41)
    let r ← Db.setComposeMail db c.id (.token 9) { source := "mail", id := 42 }
    s.eq "the copy before, to delete" (r.bind (·.2)) (some { source := "mail", id := 41 })
    s.eq "kept to delete" ((← Db.getCompose db c.id).map (·.draft.staleMailDrafts))
      (some #[{ source := "mail", id := 41 }])
    Db.dropStaleCopies db c.id (.token 9) #[{ source := "mail", id := 41 }]
    s.eq "forgotten once deleted" ((← Db.getCompose db c.id).map (·.draft.staleMailDrafts)) (some #[])
    discard <| Db.saveCompose db (.token 9) (some c.id) none 0 { source := "other" }
    let moved ← Db.getCompose db c.id
    s.eq "another source: the copy is to delete" (moved.map fun m => (m.draft.mailDraft,
      m.draft.staleMailDrafts)) (some (none, #[{ source := "mail", id := 42 }]))
    s.check "a copy made through the old source is not taken"
      (← Db.setComposeMail db c.id (.token 9) { source := "mail", id := 43 }).isNone
    -- At most so many for a token.
    let few ← Db.saveCompose db (.token 7) none none 0 { source := "mail" } (limit := 1)
    s.check "under the limit: kept" (few matches .saved _ true)
    s.check "over it: refused"
      ((← Db.saveCompose db (.token 7) none none 0 { source := "mail" } (limit := 1)) matches .full)
    s.check "changing one is not over it"
      ((← Db.saveCompose db (.token 7) (match few with | .saved st _ => some st.id | _ => none) none 0
        { source := "mail", body := "x" } (limit := 1)) matches .saved _ false)
    -- A sealed draft moved to another row does not open: left out, and still deleted.
    db exec!"UPDATE compose_draft SET content = (SELECT content FROM compose_draft WHERE id = {Int64.ofInt b.id})
      WHERE id = {Int64.ofInt a.id}"
    s.check "moved to another row: left out" (!(← Db.listCompose db).any (·.id == a.id))
    s.check "the others are still listed" ((← Db.listCompose db).any (·.id == b.id))
    s.eq "not read" ((← Db.getComposeRow db a.id).map fun (src, st) => (src, st.isSome))
      (some ("mail", false))
    s.eq "but deleted" ((← Db.deleteCompose db a.id).map (·.isSome)) (some false)
    s.eq "another token cannot delete it" (← Db.deleteCompose db b.id (.token 8)) none
    s.eq "deleted" ((← Db.deleteCompose db b.id (.token 9)).map (·.map (·.body))) (some (some "neu"))
    s.eq "deleted once" ((← Db.deleteCompose db b.id).isSome) false
  finally
    IO.FS.removeDirAll dir

/-- A TCP port free now, as the system gives one. -/
def freePort : IO Nat := do
  let out ← IO.Process.output { cmd := "python3", args := #["-c",
    "import socket; s = socket.socket(); s.bind(('127.0.0.1', 0)); print(s.getsockname()[1])"] }
  match out.stdout.trimAscii.toString.toNat? with
  | some p => pure p
  | none => throw (IO.userError s!"no free port: {out.stderr}")

/-- Run `test/fake_smtp.py`, writing what it receives to `dir/smtp`, on a free port, for `act`
    with the port, once it answers. Its stderr goes to `dir/smtp.log`, shown if it does not. -/
def withFakeSmtp (dir : System.FilePath) (act : Nat → IO α) : IO α := do
  let port ← freePort
  let out := dir / "smtp"
  let log := dir / "smtp.log"
  IO.FS.createDirAll out
  let child ← IO.Process.spawn {
    cmd := "sh", args := #["-c", "exec python3 test/fake_smtp.py \"$1\" \"$2\" 2> \"$3\"", "sh",
      out.toString, toString port, log.toString]
    stdin := .null, stdout := .null, stderr := .null }
  try
    let mut up := false
    for _ in [0:100] do
      if (← child.tryWait).isSome then break
      let probe ← IO.Process.output { cmd := "nc", args := #["-z", "127.0.0.1", toString port] }
      if probe.exitCode == 0 then
        up := true
        break
      IO.sleep 50
    if !up then
      let err ← try IO.FS.readFile log catch _ => pure ""
      throw (IO.userError s!"test/fake_smtp.py did not come up on port {port}:\n{err}")
    act port
  finally
    child.kill
    discard child.wait

/-- Through the API: kept, listed, changed, copied to the drafts folder, and gone once sent. -/
def composeDraftApiTests (s : Suite) : IO Unit := do
  IO.println "drafts being written, API"
  let port ← freePort
  withFakeImap port #[] do
  let dir ← IO.FS.createTempDir
  try
    withFakeSmtp dir fun smtpPort => do
      let dbPath := dir / "test.sqlite"
      Vault.install (← IO.getRandomBytes 32)
      let db ← Db.connect dbPath
      Db.migrate db
      let src := imapSource port [("smtp", Json.mkObj [
        ("transport", toJson #["nc", "127.0.0.1", toString smtpPort])])]
      let src2 := { src with name := "mail2" }
      let other : SourceConfig := { name := "gh", kind := "github", settings := Json.mkObj [] }
      let ctx : Server.AppContext := {
        config := { dbPath, sources := #[src, src2, other] }, db := ← Std.Mutex.new db
        onUnlock := pure (), loginLock := ← Std.Mutex.new (), pending := ← IO.mkRef #[] }
      for source in [src, src2] do
        let cctx : ConnectorCtx := { source, dbPath, db, normalize := Connector.ImapSource.normalize
                                     stop := ← IO.mkRef false }
        discard <| cctx.ingest #[{ externalId := "mid:q@example.org"
                                   payload := Json.mkObj [("raw", toAnswer), ("folder", "INBOX")] }]
      let some nid ← Db.notificationIdOf db "mail" "mid:q@example.org"
        | s.check "notification stored" false
      let some nid2 ← Db.notificationIdOf db "mail2" "mid:q@example.org"
        | s.check "notification stored in mail2" false
      let token (scope : Scope) : IO String := do
        let t := "agl_" ++ (← randomToken 16)
        discard <| Db.createToken db "t" (Crypto.sha256Hex t) scope
        return t
      let writer ← token { drafts := true, send := true }
      let writer2 ← token { drafts := true }
      let sender ← token { send := true }
      let elsewhere ← token { drafts := true, sources := some #["gh"] }
      let idOf (r : Server.ApiResponse) := (r.body.getObjValAs? Int "id").toOption.getD 0
      let count (t : String) : IO (Option Nat) :=
        return (← apiRequest ctx t .get ["drafts"]).body.getArr?.toOption.map (·.size)
      let unflagged : IO Nat :=
        return ((← folderContents port "Entwürfe").filter (!·.flags.contains "\\Deleted")).size
      let body := (Json.mkObj [("source", "mail"), ("inReplyTo", nid), ("to", toJson #["ann@"]),
        ("body", "Halb geschrieben")]).compress
      s.eq "send-only token may not keep one" (← apiRequest ctx sender .post ["drafts"] body).status
        .forbidden
      s.eq "a source out of scope is unknown" (← apiRequest ctx elsewhere .post ["drafts"] body).status
        .notFound
      s.eq "a source that cannot send" (← apiRequest ctx elsewhere .post ["drafts"]
        "{\"source\":\"gh\"}").status .badRequest
      s.eq "no source" (← apiRequest ctx writer .post ["drafts"] "{\"body\":\"x\"}").status .badRequest
      s.eq "too much text" (← apiRequest ctx writer .post ["drafts"] (Json.mkObj [("source", "mail"),
        ("body", String.ofList (List.replicate (ComposeDraft.maxBytes + 1) 'x'))]).compress).status
        .payloadTooLarge
      s.eq "answering a notification of another source" (← apiRequest ctx writer .post ["drafts"]
        (Json.mkObj [("source", "mail"), ("inReplyTo", nid2)]).compress).status .badRequest
      let r ← apiRequest ctx writer .post ["drafts"] body
      s.eq "kept" r.status .created
      s.eq "a half-typed address kept as typed" (r.body.getObjValAs? (Array String) "to").toOption
        (some #["ann@"])
      let id := idOf r
      s.eq "listed" (← count writer) (some 1)
      s.eq "not to another token" (← count writer2) (some 0)
      s.eq "nor fetched by it" (← apiRequest ctx writer2 .get ["drafts", toString id]).status .notFound
      s.eq "nor changed by it" (← apiRequest ctx writer2 .put ["drafts", toString id] body).status
        .notFound
      s.eq "nor copied by it" (← apiRequest ctx writer2 .post ["drafts", toString id, "mail"]).status
        .notFound
      s.eq "nor discarded by it" (← apiRequest ctx writer2 .delete ["drafts", toString id]).status
        .notFound
      s.eq "still there" (← count writer) (some 1)
      let anonymous : Server.Req :=
        { method := .get, segments := ["drafts"], query := fun _ => none, body := "", header := fun _ => none }
      s.eq "no credentials: 401" (← Server.runApi ctx anonymous).status .unauthorized
      -- A logged-in session sees every draft, and keeps its own.
      let session := "s" ++ (← randomToken 16)
      Db.createSession db (Crypto.sha256Hex session)
      let cookie := s!"{Server.sessionCookie}={session}"
      let asSession (method : Std.Http.Method) (path : List String) (body := "") :=
        let header := fun h => if h == "cookie" then some cookie else none
        Server.runApi ctx { method, segments := path, query := fun _ => none, body, header }
      s.eq "a session sees a token's draft" ((← asSession .get ["drafts", toString id]).body.getObjValAs?
        String "body").toOption (some "Halb geschrieben")
      let sd ← asSession .post ["drafts"] "{\"source\":\"mail\",\"subject\":\"Von der Sitzung\"}"
      s.eq "a session keeps one" sd.status .created
      s.eq "not a token's" (← apiRequest ctx writer .get ["drafts", toString (idOf sd)]).status .notFound
      s.eq "a session discards it" (← asSession .delete ["drafts", toString (idOf sd)]).status .ok
      -- Out of scope once its notification is.
      let late := "agl_" ++ (← randomToken 16)
      let lateId ← Db.createToken db "late" (Crypto.sha256Hex late)
        { drafts := true, since := some 4000000000 }
      let .saved hidden _ ← Db.saveCompose db (.token lateId) none none 0
          { source := "mail", inReplyTo := some nid }
        | s.check "kept for the token" false
      s.eq "its notification out of scope: 404"
        (← apiRequest ctx late .get ["drafts", toString hidden.id]).status .notFound
      s.eq "and not listed" (← count late) (some 0)
      let u ← apiRequest ctx writer .put ["drafts", toString id] (Json.mkObj [("source", "mail"),
        ("inReplyTo", nid), ("to", toJson #["ann@example.org"]), ("subject", "Re: Treffen"),
        ("body", "Gerne.")]).compress
      s.eq "changed" ((u.body.getObjValAs? String "body").toOption) (some "Gerne.")
      s.eq "read back" (((← apiRequest ctx writer .get ["drafts", toString id]).body.getObjValAs?
        String "subject").toOption) (some "Re: Treffen")
      -- Saved twice with one key, as the web interface does when a page comes back: one draft.
      let keyed := (Json.mkObj [("source", "mail"), ("key", "abc"), ("rev", 1), ("body", "x")]).compress
      let k1 ← apiRequest ctx writer2 .post ["drafts"] keyed
      let k2 ← apiRequest ctx writer2 .post ["drafts"] keyed
      s.eq "a key: kept once" (k1.status, k2.status, idOf k2) (.created, .ok, idOf k1)
      s.eq "discarded" (← apiRequest ctx writer2 .delete ["drafts", toString (idOf k1)]).status .ok
      -- A copy in the drafts folder, replaced by the next one.
      let m ← apiRequest ctx writer .post ["drafts", toString id, "mail"]
      s.eq "copied to the drafts folder" m.status .ok
      let m2 ← apiRequest ctx writer .post ["drafts", toString id, "mail"]
      s.eq "copied again" m2.status .ok
      s.eq "the copy before deleted" ((m2.body.getObjVal? "previous").toOption.bind
        (·.getObjValAs? Bool "deleted" |>.toOption)) (some true)
      let fs ← folderContents port "Entwürfe"
      s.eq "only the last copy is there" (fs.filter (!·.flags.contains "\\Deleted")).size 1
      s.eq "its text, as written" ((fs.back?.bind (·.body)).map (parseMessage · |>.text)) (some "Gerne.")
      s.check "the draft knows its copy"
        ((((m2.body.getObjVal? "draft").toOption.bind (·.getObjValAs? Int "mailDraft" |>.toOption))
          == (m2.body.getObjVal? "mailDraft").toOption.bind (·.getObjValAs? Int "id" |>.toOption)))
        m2.body.compress
      -- Saved again: the copy stays the draft's.
      discard <| apiRequest ctx writer .put ["drafts", toString id] (Json.mkObj [("source", "mail"),
        ("inReplyTo", nid), ("to", toJson #["ann@example.org"]), ("body", "Gerne."),
        ("mailDraft", Json.null)]).compress
      s.check "a save keeps the copy" ((((← apiRequest ctx writer .get ["drafts", toString id]).body
        |>.getObjValAs? Int "mailDraft").toOption).isSome)
      -- Another message's draft is not discarded by a send, which is refused.
      let n ← apiRequest ctx writer .post ["drafts"] "{\"source\":\"mail\",\"subject\":\"Neu\"}"
      s.eq "a new message kept" n.status .created
      s.eq "a reply with a new message's draft: 400" (← apiRequest ctx writer .post
        ["notifications", toString nid, "reply"] (Json.mkObj [("to", toJson #["ann@example.org"]),
        ("body", "x"), ("draft", idOf n)]).compress).status .badRequest
      s.eq "a new message with a reply's draft: 400" (← apiRequest ctx writer .post
        ["sources", "mail", "messages"] (Json.mkObj [("to", toJson #["ann@example.org"]),
        ("body", "x"), ("draft", id)]).compress).status .badRequest
      s.eq "both kept" (← count writer) (some 2)
      -- Sent: the draft and its copy go.
      let sent ← apiRequest ctx writer .post ["notifications", toString nid, "reply"]
        (Json.mkObj [("to", toJson #["ann@example.org"]), ("body", "Gerne."), ("draft", id)]).compress
      s.eq "sent" sent.status .ok
      s.eq "the draft is gone" (← count writer) (some 1)
      s.eq "and its copy" (← unflagged) 0
      -- A new message, sent with its draft.
      let sentNew ← apiRequest ctx writer .post ["sources", "mail", "messages"]
        (Json.mkObj [("to", toJson #["bob@example.org"]), ("subject", "Neu"), ("body", "Hallo"),
          ("draft", idOf n)]).compress
      s.eq "a new message sent" sentNew.status .ok
      s.eq "its draft is gone" (← count writer) (some 0)
      -- Through another source: its copy in the first one's folder goes.
      let c ← apiRequest ctx writer .post ["drafts"] "{\"source\":\"mail\",\"subject\":\"Wohin\"}"
      discard <| apiRequest ctx writer .post ["drafts", toString (idOf c), "mail"]
      s.eq "a copy" (← unflagged) 1
      let moved ← apiRequest ctx writer .put ["drafts", toString (idOf c)]
        "{\"source\":\"mail2\",\"subject\":\"Wohin\"}"
      s.eq "moved to another source" moved.status .ok
      s.eq "its copy deleted" (← unflagged) 0
      s.check "and not the draft's" ((moved.body.getObjVal? "mailDraft").toOption == some Json.null)
      s.eq "none left to delete" ((moved.body.getObjValAs? (Array Json) "staleMailDrafts").toOption.map
        (·.size)) (some 0)
      -- Discarded: gone, with its copy.
      discard <| apiRequest ctx writer .post ["drafts", toString (idOf c), "mail"]
      s.eq "a copy again" (← unflagged) 1
      let del ← apiRequest ctx writer .delete ["drafts", toString (idOf c)]
      s.eq "discarded" del.status .ok
      s.eq "its copy too" ((del.body.getObjVal? "mailDraft").toOption.bind
        (·.getObjValAs? Bool "deleted" |>.toOption)) (some true)
      s.eq "not in the folder" (← unflagged) 0
      s.eq "discarded once" (← apiRequest ctx writer .delete ["drafts", toString (idOf c)]).status
        .notFound
      s.eq "nothing left" (← count writer) (some 0)
      -- A copy the session stored on a token's draft is the session's: the token's next copy
      -- cannot delete it, and keeps it to try again; the session's next copy deletes it.
      let staleOf (r : Server.ApiResponse) : Option Nat := (r.body.getObjVal? "draft").toOption.bind
        fun d => (d.getObjValAs? (Array Json) "staleMailDrafts").toOption.map (·.size)
      let t ← apiRequest ctx writer .post ["drafts"] "{\"source\":\"mail\",\"subject\":\"Zu zweit\"}"
      let tid := toString (idOf t)
      s.eq "copied by the session" (← asSession .post ["drafts", tid, "mail"]).status .ok
      let tm ← apiRequest ctx writer .post ["drafts", tid, "mail"]
      s.eq "copied by the token" tm.status .ok
      s.check "the session's copy is not the token's to delete"
        ((tm.body.getObjVal? "previous").toOption.bind (·.getObjVal? "error" |>.toOption)).isSome
        tm.body.compress
      s.eq "so it is kept to try again" (staleOf tm) (some 1)
      s.eq "both copies in the folder" (← unflagged) 2
      let sm ← asSession .post ["drafts", tid, "mail"]
      s.eq "tried again, and deleted" (staleOf sm) (some 0)
      s.eq "only the last copy left" (← unflagged) 1
      s.eq "discarded by the session" (← asSession .delete ["drafts", tid]).status .ok
      s.eq "with its copy" (← unflagged) 0
      -- One that cannot be read: gone by its id, and still discarded.
      let ua ← apiRequest ctx writer .post ["drafts"] "{\"source\":\"mail\",\"body\":\"eins\"}"
      let ub ← apiRequest ctx writer .post ["drafts"] "{\"source\":\"mail\",\"body\":\"zwei\"}"
      db exec!"UPDATE compose_draft SET content = (SELECT content FROM compose_draft
        WHERE id = {Int64.ofInt (idOf ub)}) WHERE id = {Int64.ofInt (idOf ua)}"
      s.eq "unreadable: 410" (← apiRequest ctx writer .get ["drafts", toString (idOf ua)]).status .gone
      s.eq "unreadable: no copy of it either"
        (← apiRequest ctx writer .post ["drafts", toString (idOf ua), "mail"]).status .gone
      s.eq "unreadable: not listed" (← count writer) (some 1)
      s.eq "unreadable: still discarded"
        (← apiRequest ctx writer .delete ["drafts", toString (idOf ua)]).status .ok
      let rb ← apiRequest ctx writer .get ["drafts", toString (idOf ub)]
      s.eq "the other one read as before" (rb.body.getObjValAs? String "body").toOption (some "zwei")
      discard <| apiRequest ctx writer .delete ["drafts", toString (idOf ub)]
      -- At most so many for a token: one more is 409, changing one is not.
      let full := "agl_" ++ (← randomToken 16)
      let fullId ← Db.createToken db "full" (Crypto.sha256Hex full) { drafts := true }
      for _ in [0:Db.maxComposePerOwner] do
        discard <| Db.saveCompose db (.token fullId) none none 0 { source := "mail" }
      s.eq "one draft too many: 409" (← apiRequest ctx full .post ["drafts"]
        "{\"source\":\"mail\"}").status .conflict
      let some first := (← Db.listCompose db (.token fullId)).back? | s.check "kept for it" false
      s.eq "changing one is not too many" (← apiRequest ctx full .put ["drafts", toString first.id]
        "{\"source\":\"mail\",\"body\":\"x\"}").status .ok
      s.eq "another token is not limited by it" (← apiRequest ctx writer2 .post ["drafts"]
        "{\"source\":\"mail\"}").status .created
  finally
    IO.FS.removeDirAll dir

/-! ## Sent mail and answered threads, against `test/fake_imap.py` -/

def mailFile (name : String) (lines : List String) (dir : System.FilePath) : IO Unit :=
  IO.FS.writeFile (dir / name) ("\n".intercalate lines ++ "\n")

/-- A mailbox: a thread answered and written to again, and a thread answered only by an older
    message in the sent folder (`s1`), which a sync with `sentHistory := 1` leaves out. -/
def writeMailbox (dir : System.FilePath) : IO Unit := do
  mailFile "in1.eml" ["From: Ann <ann@example.org>", "To: me@example.org", "Subject: Plans",
    "Message-ID: <root@example.org>", "Date: Mon, 19 Oct 2026 10:00:00 +0000", "", "Friday?"] dir
  mailFile "in2.eml" ["From: Ann <ann@example.org>", "To: me@example.org", "Subject: Re: Plans",
    "Message-ID: <again@example.org>", "In-Reply-To: <r1@example.org>",
    "References: <root@example.org> <r1@example.org>", "Date: Mon, 19 Oct 2026 12:00:00 +0000",
    "", "And Saturday?"] dir
  mailFile "in3.eml" ["From: Bob <bob@example.org>", "To: me@example.org", "Subject: Other",
    "Message-ID: <other@example.org>", "Date: Mon, 19 Oct 2026 10:30:00 +0000", "", "Hi"] dir
  mailFile "s1.sent.eml" ["From: Me <me@example.org>", "To: bob@example.org", "Subject: Re: Other",
    "Message-ID: <r0@example.org>", "In-Reply-To: <other@example.org>",
    "References: <other@example.org>", "Date: Mon, 19 Oct 2026 10:45:00 +0000", "", "Hello"] dir
  mailFile "s2.sent.eml" ["From: Me <me@example.org>", "To: ann@example.org", "Subject: Re: Plans",
    "Message-ID: <r1@example.org>", "In-Reply-To: <root@example.org>",
    "References: <root@example.org>", "Date: Mon, 19 Oct 2026 11:00:00 +0000", "", "Yes"] dir

/-- Run `act` against a fake IMAP server serving `dir` on a random port, with its sent folder as
    `sent` says (and `more` of its options). -/
def withFakeImapDir (dir : System.FilePath) (sent : String) (act : Array String → IO α)
    (more : Array String := #[]) : IO α := do
  withFakeImapOn dir (20000 + (← IO.rand 0 20000)) (#[sent] ++ more) act

def imapCtx (dbPath : System.FilePath) (transport : Array String) (extra : List (String × Json))
    (stop := false) : IO (ConnectorCtx × Connector.ImapSource.Settings) := do
  let base : List (String × Json) := [("kind", "imap"), ("transport", toJson transport),
    ("username", "me@example.org"), ("password", "x"), ("readSync", false)]
  let settings := Json.mkObj (base ++ extra)
  let source : SourceConfig := { name := "mail", kind := "imap", settings }
  let ctx : ConnectorCtx := {
    source, dbPath, db := ← Db.connect dbPath,
    normalize := Connector.ImapSource.normalize, stop := ← IO.mkRef stop }
  return (ctx, ← Connector.ImapSource.Settings.load "mail" dbPath settings)

/-- The sent folder's state as recorded by a session that stops as soon as it has looked. -/
def sentStateWith (dbPath : System.FilePath) (dir : System.FilePath) (sent : String)
    (extra : List (String × Json) := []) : IO Json :=
  withFakeImapDir dir sent fun transport => do
    let (ctx, s) ← imapCtx dbPath transport extra (stop := true)
    Connector.ImapSource.session ctx s .sent
    Connector.ImapSource.outgoingStatus ctx.source ctx.db

def answeredTests (s : Suite) : IO Unit := do
  IO.println "answered threads"
  s.eq "answered: a reply after it" (Db.answeredAt (some 100) 200 (some 150)) true
  s.eq "answered: at the same time" (Db.answeredAt (some 100) 200 (some 100)) true
  s.eq "answered: only before it" (Db.answeredAt (some 100) 200 (some 90)) false
  s.eq "answered: nothing sent" (Db.answeredAt (some 100) 200 none) false
  s.eq "answered: a date in the future counts as its arrival"
    (Db.answeredAt (some 500) 200 (some 300)) true
  s.eq "notification json: direction and answers"
    (((toJson ({ (default : Notification) with answered := some true, lastOutgoingAt := some 5 })
      |>.getObjValAs? String "direction").toOption))
    (some "in")
  let tmp ← IO.FS.createTempDir
  let dir := tmp / "mail"
  IO.FS.createDirAll dir
  writeMailbox dir
  Vault.install (← IO.getRandomBytes 32)
  let dbPath := tmp / "test.sqlite"
  let db ← Db.connect dbPath
  Db.migrate db
  let titles (f : Db.Filter) : IO (List String) := do
    let ns ← Db.listNotifications db Scope.full { f with sort := "oldest" }
    return ns.toList.map (·.data.title)
  let answered (title : String) : IO (Option Bool × Option Int) := do
    let ns ← Db.listNotifications db Scope.full { state := "all" }
    let some n := ns.find? (·.data.title == title) | return (none, none)
    return (n.answered, n.lastOutgoingAt)
  withFakeImapDir dir "flagged" fun transport => do
    let (ctx, st) ← imapCtx dbPath transport [("sentHistory", toJson 1)]
    let c ← Conn.open (.command transport)
    c.login (← st.credentials)
    discard <| Connector.ImapSource.syncFolder ctx st c "INBOX"
    let sent ← Connector.ImapSource.sentFolderOf st c
    s.eq "sent folder: by \\Sent" sent (some "Sent")
    discard <| Connector.ImapSource.syncFolder ctx st c "Sent" (outgoing := true)
    s.eq "default list: incoming only" (← titles {}) ["Plans", "Other", "Re: Plans"]
    s.eq "direction in" (← titles { state := "all", direction := some "in" })
      ["Plans", "Other", "Re: Plans"]
    s.eq "direction out: the newest sent only, with sentHistory 1"
      (← titles { state := "all", direction := some "out" }) ["Re: Plans"]
    s.eq "direction all: the thread together"
      ((← Db.listNotifications db Scope.full { state := "all", direction := some "all", sort := "oldest" }).toList.map fun n => (n.data.title, n.data.outgoing))
      [("Plans", false), ("Other", false), ("Re: Plans", true), ("Re: Plans", false)]
    let at11 : Int := 1792407600 -- Mon, 19 Oct 2026 11:00:00 +0000
    s.eq "the root: answered" (← answered "Plans") (some true, some at11)
    s.eq "not answered yet" (← answered "Other") (some false, none)
    s.eq "unanswered" (← titles { state := "all", unanswered := true }) ["Other", "Re: Plans"]
    s.eq "unanswered leaves out sources that cannot tell"
      (← titles { state := "all", unanswered := true, unknownAnswers := #["mail"] }) []
    -- What was sent is not itself waiting for an answer.
    let all ← Db.listNotifications db Scope.full { state := "all", direction := some "all" }
    s.eq "outgoing: answered is null" ((all.filter (·.data.outgoing)).toList.map (·.answered))
      [none]
    -- A text search finds what was sent only when the direction asks for it.
    let q (text : String) : Option Search.Query := (Search.parse text).toOption
    s.eq "search: incoming only" (← titles { state := "all", direction := some "in", q := q "plans" })
      ["Plans", "Re: Plans"]
    let both : Db.Filter := { state := "all", direction := some "all", q := q "plans" }
    s.eq "search: with direction all, the sent one too"
      ((← Db.listNotifications db Scope.full { both with sort := "oldest" }).toList.map
        (·.data.outgoing)) [false, true, false]
    s.eq "search: a word only sent, direction in"
      (← titles { state := "all", direction := some "in", q := q "yes" }) []
    s.eq "search: a word only sent, direction out"
      (← titles { state := "all", direction := some "out", q := q "yes" }) ["Re: Plans"]
    s.eq "search: a word only sent, in the sent folder" (← titles { state := "sent", q := q "yes" })
      ["Re: Plans"]
    s.eq "search: and unanswered"
      (← titles { state := "all", direction := some "in", unanswered := true, q := q "plans" })
      ["Re: Plans"]
    -- Answers count only if the token may see them: its labels and its time window.
    let some plans := all.find? (·.data.title == "Plans") | s.check "the root is listed" false
    let some reply := all.find? (·.data.outgoing) | s.check "the reply is listed" false
    let lbl ← Db.createLabel db "scoped" "#000000"
    Db.setLabel db plans.id lbl.id true
    let byLabel : Scope := { labels := some #[lbl.id] }
    let seen (scope : Scope) (title : String) : IO (Option Bool × Option Int) := do
      let ns ← Db.listNotifications db scope { state := "all" }
      let some n := ns.find? (·.data.title == title) | return (none, none)
      return (n.answered, n.lastOutgoingAt)
    s.eq "label scope: a reply outside it does not count" (← seen byLabel "Plans") (some false, none)
    s.eq "label scope: one notification"
      ((← Db.getNotification db byLabel plans.id).map (·.lastOutgoingAt)) (some none)
    s.eq "label scope: unanswered"
      ((← Db.listNotifications db byLabel { state := "all", unanswered := true }).toList.map
        (·.data.title)) ["Plans"]
    Db.setLabel db reply.id lbl.id true
    s.eq "label scope: a reply inside it counts" (← seen byLabel "Plans") (some true, some at11)
    s.eq "label scope: one notification, answered"
      ((← Db.getNotification db byLabel plans.id).map (·.lastOutgoingAt)) (some (some at11))
    s.eq "label scope: answered is not unanswered"
      ((← Db.listNotifications db byLabel { state := "all", unanswered := true }).size) 0
    Db.setLabel db reply.id lbl.id false
    Db.setLabel db plans.id lbl.id false
    s.eq "no time scope: the last reply" (← seen Scope.full "Re: Plans") (some false, some at11)
    s.eq "time scope: a reply before it does not count"
      (← seen { since := some (at11 + 60) } "Re: Plans") (some false, none)
    -- A larger history: the older sent message is backfilled, once.
    let (ctx2, st2) ← imapCtx dbPath transport [("sentHistory", toJson 5)]
    let n ← Connector.ImapSource.syncFolder ctx2 st2 c "Sent" (outgoing := true)
    s.eq "backfill: the older sent message" n 1
    s.eq "backfilled: answered" (← answered "Other") (some true, some 1792406700)
    s.eq "unanswered after the backfill" (← titles { state := "all", unanswered := true })
      ["Re: Plans"]
    s.eq "backfill runs once" (← Connector.ImapSource.syncFolder ctx2 st2 c "Sent" (outgoing := true)) 0
    -- In a thread: the incoming and outgoing messages.
    let some root := (← Db.listNotifications db Scope.full { state := "all" }).find?
      (·.data.title == "Plans") | s.check "the root is listed" false
    s.eq "thread view"
      (← titles { state := "all", direction := some "all", thread := root.data.threadKey }).length 3
    c.logout
  -- What /api/sources reports.
  s.eq "sent folder: indexed"
    ((← sentStateWith dbPath dir "flagged").getObjValAs? String "folder" |>.toOption) (some "Sent")
  let unflagged ← sentStateWith dbPath dir "unflagged"
  s.eq "sent folder: found by name" (unflagged.getObjValAs? String "folder" |>.toOption)
    (some "Sent Items")
  s.check "found by name: answers known" (Connector.answersKnown unflagged)
  let none_ ← sentStateWith dbPath dir "none"
  s.eq "no sent folder: missing" (none_.getObjValAs? String "state" |>.toOption) (some "missing")
  s.check "missing: answers unknown" (!Connector.answersKnown none_)
  let refused ← sentStateWith dbPath dir "refused"
  s.eq "a sent folder that will not open: missing"
    (refused.getObjValAs? String "state" |>.toOption) (some "missing")
  s.check "with the server's answer"
    (((refused.getObjValAs? String "detail").toOption.getD "").startsWith "IMAP EXAMINE failed")
    refused.compress
  let configured ← sentStateWith dbPath dir "unflagged" [("sentFolder", "Archive/Sent")]
  s.eq "sentFolder is a fallback after \\Sent, before the default names"
    (configured.getObjValAs? String "detail" |>.toOption |>.map (·.startsWith "IMAP EXAMINE failed"))
    (some true)
  let off := ({ name := "m", kind := "imap", settings := Json.mkObj [("syncSent", false)] } : SourceConfig)
  s.eq "syncSent off" ((← Connector.ImapSource.outgoingStatus off db).getObjValAs? String "state"
    |>.toOption) (some "off")
  -- Per kind, and how the API shows it.
  let status (kind : String) (settings : Json) : IO Json := do
    let some k := Connector.kind? kind | return Json.null
    k.outgoing { name := "x", kind, settings } db
  s.check "zulip: answers known" (Connector.answersKnown (← status "zulip" (Json.mkObj [])))
  s.check "github: answers unknown" (!Connector.answersKnown (← status "github" (Json.mkObj [])))
  s.check "ingest: unknown by default" (!Connector.answersKnown (← status "ingest" (Json.mkObj [])))
  s.check "ingest: known with pushesOutgoing"
    (Connector.answersKnown (← status "ingest" (Json.mkObj [("pushesOutgoing", true)])))
  s.eq "unknown answers" (Server.unknownAnswers #[("a", Json.mkObj [("state", "indexed")]),
    ("b", Json.mkObj [("state", "missing")])]) #["b"]
  let n : Notification := { (default : Notification) with source := "b", answered := some false }
  s.eq "not answered, where it cannot be known: null" (Server.withAnswers #["b"] n).answered none
  s.eq "answered stays answered" (Server.withAnswers #["b"] { n with answered := some true }).answered
    (some true)
  s.eq "not answered, where it can be known" (Server.withAnswers #["a"] n).answered (some false)
  IO.FS.removeDirAll tmp

/-! ## Drafts are not mail, against `test/fake_imap.py` -/

/-- Neither the drafts folder nor anything flagged `\Draft` is indexed: as received mail, nor as
    sent mail that would make a thread answered. -/
def draftsSyncTests (s : Suite) : IO Unit := do
  IO.println "drafts are not indexed"
  let tmp ← IO.FS.createTempDir
  let dir := tmp / "mail"
  IO.FS.createDirAll dir
  mailFile "in1.eml" ["From: Ann <ann@example.org>", "To: me@example.org", "Subject: Plans",
    "Message-ID: <root@example.org>", "Date: Mon, 19 Oct 2026 10:00:00 +0000", "", "Friday?"] dir
  mailFile "s1.sent.eml" ["From: Me <me@example.org>", "To: bob@example.org",
    "Subject: Hello Bob", "Message-ID: <s1@example.org>", "Date: Mon, 19 Oct 2026 10:30:00 +0000",
    "", "Hi"] dir
  -- A draft in the drafts folder, not flagged `\Draft`, and one flagged so in the sent folder:
  -- both replies to the root, which neither may make answered.
  mailFile "d1.draft.eml" ["From: Me <me@example.org>", "To: ann@example.org",
    "Subject: Re: Plans", "Message-ID: <d1@example.org>", "In-Reply-To: <root@example.org>",
    "References: <root@example.org>", "Date: Mon, 19 Oct 2026 11:00:00 +0000", "", "Maybe"] dir
  mailFile "d2.draft.sent.eml" ["From: Me <me@example.org>", "To: ann@example.org",
    "Subject: Re: Plans (unfinished)", "Message-ID: <d2@example.org>",
    "In-Reply-To: <root@example.org>", "References: <root@example.org>",
    "Date: Mon, 19 Oct 2026 11:30:00 +0000", "", "Perh"] dir
  Vault.install (← IO.getRandomBytes 32)
  let dbPath := tmp / "test.sqlite"
  let db ← Db.connect dbPath
  Db.migrate db
  let everything : IO (List (String × Bool)) := do
    let ns ← Db.listNotifications db Scope.full
      { state := "all", direction := some "all", sort := "oldest" }
    return ns.toList.map fun n => (n.data.title, n.data.outgoing)
  withFakeImapDir dir "flagged" fun transport => do
    -- The drafts folder is even among `folders`.
    let (ctx, st) ← imapCtx dbPath transport [("folders", toJson #["INBOX", "Entwürfe"])]
    let c ← Conn.open (.command transport)
    c.login (← st.credentials)
    let listed ← c.list
    c.logout
    s.check "the drafts folder, by \\Drafts" (Connector.ImapSource.isDraftsFolder st listed "Entwürfe")
    s.check "INBOX is not the drafts folder" (!Connector.ImapSource.isDraftsFolder st listed "INBOX")
    s.eq "drafts folder and sent folder: one way of finding them"
      ((st.draftsSpec.find? listed), (st.sentSpec.find? listed)) (some "Entwürfe", some "Sent")
    let worker ← IO.asTask (Connector.ImapSource.run ctx)
    for _ in [0:100] do
      if (← everything).length ≥ 2 then break
      IO.sleep 100
    -- The other workers have had their time too.
    IO.sleep 2000
    ctx.stop.set true
    discard <| IO.wait worker
  s.eq "drafts: only what was received and sent" (← everything)
    [("Plans", false), ("Hello Bob", true)]
  let some root := (← Db.listNotifications db Scope.full { state := "all" }).find?
    (·.data.title == "Plans") | s.check "the root is listed" false
  s.eq "drafts: a reply drafted is not an answer" (root.answered, root.lastOutgoingAt) (some false, none)
  -- A `sentFolder` naming the drafts folder: not synced as the sent folder either.
  let wrong ← sentStateWith dbPath dir "none" [("sentFolder", "Entwürfe")]
  s.eq "sentFolder naming the drafts folder: missing" (wrong.getObjValAs? String "state" |>.toOption)
    (some "missing")
  s.check "and why" (((wrong.getObjValAs? String "detail").toOption.getD "").endsWith
    "is the drafts folder; set 'sentFolder'") wrong.compress
  IO.FS.removeDirAll tmp

def main : IO UInt32 := do
  let s : Suite := { failures := ← IO.mkRef #[] }
  mimeTests s
  attachmentTests s
  sendingTests s
  draftTests s
  draftImapTests s
  composeDraftTests s
  composeDraftApiTests s
  readSyncTests s
  imapTests s
  githubTests s
  ruleTests s
  scopeTests s
  searchTests s
  searchDbTests s
  cryptoTests s
  vaultTests s
  changeTests s
  oauthTests s
  secondFactorCryptoTests s
  answeredTests s
  draftsSyncTests s
  let failures ← s.failures.get
  if failures.isEmpty then
    IO.println "all tests passed"
    return 0
  else
    IO.println s!"{failures.size} failure(s): {failures}"
    return 1