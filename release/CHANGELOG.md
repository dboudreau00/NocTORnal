# Changelog

## Beta 1.8: 2026-12-23

The console redesigned after a review of every screen, on version 0.9.8. Only the console
changed: there is no migration, so the Alembic head stays 0203, no new dependency, and no
API route behaves differently. It has not been audited, and it is still not lawful to
operate against real material until docs/16 L1 to L5 are settled outside this codebase.

### The frame

- **The sidebar names every pane.** Each has its icon and its name, in five groups in the
  order the work goes: the case, what is waiting, what it means, material, governance.
  **Add entity** and **Add link** are docked at the foot, always in reach. The order
  changed, so <kbd>Alt</kbd> <kbd>1</kbd> to <kbd>9</kbd> open Graph, Entities, Evidence,
  Search, Triage, Inbox, Feeds, Analysis and ACH.
- **A case's actions are in one menu.** **Case** in the top bar holds the case record,
  Share, Status, Hold and All cases, and your name opens Account and Log out. The
  marking, the state, a legal hold and a break-glass grant stay on the bar. The bar wraps
  in a narrow window and never scrolls sideways.
- **A pane has the whole width.** The inspector stands open on Graph and Entities.
  Elsewhere the pane names what is selected, and pressing the name opens the inspector
  there. The selection is kept through every pane.
- **One title a pane, and quieter lists.** Headings are in sentence case, lists are ruled
  rows, the primary action is one solid button, and a control that is off has a dashed
  edge and readable words. Red text is a lighter red that holds its contrast on every
  ground.

### The panes

- **A citation can be followed and come back from.** **Show in evidence** opens the
  exhibit with the keyboard on it, and **Back to** returns to the entity, the tie or the
  search it was followed from, with its scroll position, its filter and its focus.
- **A tie's sign shows at every zoom.** The `+` or `-` moves along the tie to where it can
  be read, and the count of signs held back for room is under the canvas.
- **Triage takes the keyboard when you open it.** The tab puts the focus on the card the
  letter keys act on, the keys are named only while they act, and the requests waiting for
  a second signature stand beside the queue.
- **Readiness says each thing once.** The checks that block are rows in the red block, each
  with how it is settled. The rest are two columns, what needs attention and what passed
  with a caveat. Each check has a readable name, with the name the documents use under it.
- **The Inbox, Analysis, Report, Records, Evidence and Lab** each put the list and what you
  do about it side by side: actions beside a notice, the trend beside the ranking, the
  release check beside the document, the rule to confirm beside the retention table, an
  open sample beside the queue.
- **The creation forms say what they will write.** What is recorded is on the left, the
  claim that justifies it is on the right, and the line under both names the entity or the
  tie and counts the grades still to choose.
- **Long panes have section links**: Report, Comms, Two-person controls and Integrations.
- **Dialogs keep their title and Close in view** while their content scrolls.

### Fixed

- A lab submission the deployment refuses closes the whole form and links to the rules it
  waits on, instead of refusing after the form was filled in.
- The new case form asks for the review date before the retention date it must fall on or
  before.
- An entity label is monospace where it is an identifier and in the interface face where
  it is a name.
- The entity list says so when a filter hides everything, with a button that clears it.

## Beta 1.7: 2026-12-12

A reorganisation for consistency and speed, on version 0.9.7. What the product does is
unchanged apart from one fix, listed last. There is no migration, so the Alembic head
stays 0203, and no new dependency. It has not been audited, and it is still not lawful
to operate against real material until docs/16 L1 to L5 are settled outside this
codebase.

### The console

- **The console script is a set of modules.** `app.js` was one file of about 41,500
  lines. It is now an entry of about 130 lines and 68 modules under `static/js/`, loaded
  by the browser as ES modules with no build step, under the same Content Security
  Policy. Start-up runs once, from the entry, after every module has loaded.
- **Two panes asking for the same thing at once ask the server once.** Identical reads
  that overlap share one request, and any write clears them before it is sent and again
  when it is answered, and a live change from another analyst ends them before its
  refetch, so nothing read before a change is shown after it. A long list is
  built off the page and swapped in once, and the entity filter waits until typing
  pauses.
- **The console lays out at every width.** The stylesheet has one breakpoint scale
  (phone 700, tablet 900, compact 1180, laptop 1320, wide 1500, and short heights of 820
  and 620 pixels), where it had fifteen size queries on ten values. Measured in a browser
  across every pane and sheet from 320 to 1920 pixels: no pane scrolls sideways, no
  element is wider than its pane, rows wrap instead of squeezing a field, and on a touch
  screen every control is at least 44 pixels. At 1440 and 1920 pixels the layout is as
  it was.

### The API

- **Four large services are packages.** `collection`, `samples`, `readiness` and
  `retention` were single files of 2,900 to 5,200 lines; each is now a package of
  submodules, and every name the old modules defined is still imported from the same
  path.
- **List parameters are spelled one way.** Paged lists take `limit` and `offset` through
  one helper with the same defaults and caps they had. The three deception lists, which
  had no bound, now refuse a `limit` outside 1 to 1000, and still return at most 500 rows.
  A lookup refusal is a problem document like every other error.
- **Every paged list ends its order in a unique column.** Tags, a node's tags and sets
  joined selectors, assertions and set members, so ties across a page boundary are
  neither skipped nor repeated.
- **Two loops of queries are one query each.** Saving a sociogram layout writes every
  position in one batch, and the governance due list reads every case's facts at once.

- **Loading the console spends a budget of its own.** A page load now reads about 75
  files, so a read of the console's own files under `/ui` is metered by a separate pair
  of blanket limits sized for that (decision 243), and never spends the budget the API's
  calls need. It is still bounded, per session and per address.

### Fixed

- **The Lookups sign-off list shows its own rows.** The console declared one function
  name twice, so the list of lookups awaiting sign-off was drawn with the sample
  sign-off row. It has its own row again.

## Beta 1.6e: 2026-12-06

Fixes for the eight findings of a review of Beta 1.6d (four High, four Medium), on
version 0.9.6. Each was proved with a test that failed before its fix. There is no
migration, so the Alembic head stays 0203, and no new dependency. It has not been
audited, and it is still not lawful to operate against real material until docs/16 L1
to L5 are settled outside this codebase.

### Backup and restore

- **The production backup stops on a failed dump.** The example in
  `infra/production/README.md` ran with `pipefail` alone and carried on, so a mirror that
  succeeded after a failed `pg_dump` made the whole command report success and left a
  partial dump under its final name. It now stops on the first failure, writes the dump
  to a `.partial` file and renames it only after `pg_dump` and `age` both succeed.
  **Upgrading:** replace any copy of the old command in your own backup job.
- **A purge and a restore of one exhibit take turns.** Restore wrote the locked object
  before it locked the exhibit and read `purged_at`, so a purge could finish in between
  and leave a copy nobody can delete until its lock ends. Both now take one per-exhibit
  lock before they touch the store; a restore that finds the exhibit purged writes
  nothing.
- **An exhibit recorded with no storage version is checked, not assumed.** Restore now
  reads the latest object and verifies it; a missing one is restored from the verified
  mirror, and one the mirror lacks is refused and makes the run exit nonzero.
- **An exhibit already in place is checked for its retention lock.** Matching bytes
  were reported `ALREADY_PRESENT` even with no COMPLIANCE lock or a shorter one than the
  custody record owes. Restore now reads the exact version's lock and refuses
  `lock_missing` or `lock_short`, in a dry run as well.
- **A restore whose audit summary cannot be written exits nonzero.** The report keeps
  every object's outcome and says `audit_failed`.

### Reading a case

- **Retracting a claim counts the element's live claims on the server.** The inspector
  read one page of 1,000 assertions and could predict wrongly that the element would
  leave the graph. Assertion rows carry `live_total` and `live_corrections`; the
  inspector offers older assertions page by page, and the hypothesis scorer reads every
  page.
- **Paged lists are stable.** Selectors, an element's assertions and a set's members
  end their ordering in the row id, so ties across a page boundary are neither skipped
  nor repeated.
- **A page of an element's exhibits fetches only that page.** The page of exhibits is
  cut in SQL, and only that page's backing rows are fetched and built.

## Beta 1.6d: 2026-12-04

Fixes for the 26 findings of an independent review of Beta 1.6c (2026-12-03), and for
one more defect found while reproducing them, on version 0.9.6. Each finding was traced,
proved with a test that failed before its fix, and the fix checked by a second reader;
docs/17 lists every finding and what became of it: 25 are fixed, and one is narrowed
and stated. Three migrations take the Alembic head from 0200
to 0203. There is no new dependency. It has not been audited, and it is still not
lawful to operate against real material until docs/16 L1 to L5 are settled outside this
codebase.

### Upgrading

- **The production stack reaches its object store again.** In Beta 1.6c `minio-filter`
  could not start: the caddy binary carries `NET_BIND_SERVICE` as a file capability and
  the kernel refuses to run it when `cap_drop: [ALL]` leaves nothing to grant. And MinIO,
  which mounted its own certificate, answered the filter's plain upstream with "Client
  sent an HTTP request to an HTTPS server". The filter now keeps that one capability and
  MinIO mounts no certificate: TLS in front of MinIO is the filter's alone. Take the new
  compose file and restart the stack; nothing moves.
- **A route entry without its declared network is refused.** Where
  `NOCTORNAL_JIRA_NETWORK` or `NOCTORNAL_SANDBOX_NETWORK` is set, a Jira or sandbox
  egress route entry with no network, or another one, is refused, and so is a NONE
  lookup provider's or an embeddings endpoint's entry without the network it declares.
  Readiness names the route and the network: give the entry that network or a narrower
  one (`host@network:port`) in Administration, Egress. A development entry
  `localhost:443` against a declared `localhost@127.0.0.0/8` becomes
  `localhost@127.0.0.0/8:443`.
- **Pages per poll is at least 2** for a forum source. A stored 1 runs as 2 and the run
  says so; save the setting again to keep it.
- **The external-store override mounts `tls/public` alone.** The store's CA goes into
  `tls/public/ca.crt` with `scripts/internal_tls.py add-ca FILE` (docs/22).
- **The backup mirrors collected markup.** Add the third `mc mirror` line to your backup
  script (infra/production/README.md, Backups), and prune the raw and collected-markup
  mirrors when a retention sweep or a deletion order runs: a sweep does not reach them.

### Data paths

- **An approval is decided only by the signer's own connection** (Alembic 0201). The
  approval guard fixed when a decision is made and not who made it, so SQL as the
  request role could record a colleague's signature and spend a hold lift on it.
- **A selector keeps its labels, and case material its case** (0202). Reparenting a
  selector to a lower entity re-filed it at the owner's labels past the label guards,
  and moving a row's `case_id` shed the case's compartments on 21 tables whose policies
  accept any case the caller is on. Both are refused for the request role; a retired
  entity's selector passes only to a twin that holds its labels.
- **A listed archive member binds its whole tree at once** on every byte path, not when
  the screening pass reaches it. A matched submission whose store write got no answer
  keeps its sealed key for the sweep. A queue folds a copy only into a primary it lists
  and the reader can read.
- **A send is judged at the labels it has when it leaves.** A lookup (and its signer),
  an embedding batch and a free-text query are judged again just before the request;
  the last interval before the request is built is stated in docs/17.
- **A post that returns to an earlier text is a new version**, a forum poll leaves room
  for the next page, and re-adding a set member with no note keeps the note another
  analyst saved.

### Security core

- **A case edit is judged under the case row's lock**, so a concurrent raise of its
  label or extension of its retention is not undone. A watch hit is acknowledged only
  through its own case.
- **A scheduled purge reads the retention date again under its locks** for every kind
  it destroys, and a preserving disposal holds the case row. An early-purge request is
  raised only over exhibits the requester may destroy, is hidden from and not counted
  for readers below them, and is spent only while its approver still signs for every
  exhibit. A duplicate upload never reacquires an exhibit a purge destroyed.
- **A sign-in overtaken by a password reset, re-enrolment or deactivation opens no
  session**, and a session minted at the shell is not a fresh second factor. PGP
  checks compare a Matrix localpart case-sensitively (0203).
- **A declared network is held against the route entry**, and an act to a profile's
  networks is held to the profile's ceiling by the persona's bound sources.

### The console, the installers and the deployment

- **A console tab sends nothing as another account.** Once another tab signs the
  browser in as someone else, a tab showing the first analyst ends its workspace
  instead of saving or exporting in the second one's name. The API holds this
  too: every request names the analyst it is for in `x-expected-user`, one whose
  session is another account's is refused with 409, and an unsafe request on a
  cookie session that names nobody is refused with 403. Reload any console tab
  left open across the upgrade: until it is reloaded, its saves are refused.
- **On Windows the secrets helper makes each file it writes this account's alone**
  before a byte goes in, run by hand or by `install.ps1 -ProductionSecrets`, which
  also locks `egress-proxy.env` now. A file it cannot restrict is not written.
- **The external-store check no longer mounts every key** under `tls/`, and
  `rewrap_secrets.py --apply` exits 1 when rows under the active key open under
  nothing in the ring.

## Beta 1.6c: 2026-11-16

Seven fixes from a review of 2026-11-16, on Beta 1.6a, version 0.9.6. There is no
migration, so the Alembic head stays 0200. It has not been audited, and it is still not
lawful to operate against real material until docs/16 L1 to L5 are settled outside this
codebase.

- **The compromised emSign root is out of the trust stores.** `certifi` moves to
  2026.10.19, which removed emSign ECC Root CA - G3 (its intermediates were
  compromised), and the application image installs `ca-certificates` 20250419+deb13u1
  in the same layer as gnupg, because the production image builds `SSL_CERT_FILE` from
  its own bundle.
- **The bundled MinIO refuses unsigned-trailer uploads.** The pinned community MinIO
  lets a caller who knows only an access key write an object through
  `STREAMING-UNSIGNED-PAYLOAD-TRAILER`. A Caddy sidecar in MinIO's network namespace now
  rejects that header in production and in the development stack, and the external-store
  override leaves it off. A published access key (`minioadmin`, a replace-me placeholder)
  is refused at boot like a published password.
- **`pyasn1` moves to 0.6.5**, which closes four decoder denial-of-service advisories.
- **A password or recovery code hashed under older Argon2 parameters is rehashed** after
  a successful sign-in (compare-and-set; a failed second factor never upgrades the
  password hash; a lost race does not fail the sign-in).
- **Feeds are parsed with `defusedxml`** after the prolog scanner has refused any
  declaration (a new hard dependency, pinned at 0.7.1).
- **The image installs its Python dependencies from hashed pins** (`requirements-lock.txt`,
  `requirements-telegram.txt`).
- **CI audits the pinned constraints** with `pip-audit` on every push.

## Beta 1.6a: 2026-11-16

An optional integration on Beta 1.6, version 0.9.6, and one fix. There is no
migration, so the Alembic head stays 0200, and no new dependency. It has not been
audited, and it is still not lawful to operate against real material until docs/16
L1 to L5 are settled outside this codebase.

### MaaSSpec

- **A host switch, `NOCTORNAL_MAASSPEC`, off by default.** Only `on` (case and
  surrounding spaces do not matter) enables it; unset, empty and `off` mean off,
  and a production start refuses any other value. It is a host setting in `secrets.env`, passed through
  compose and checked at start, like `NOCTORNAL_OUTBOUND_LOOKUPS`. It is read
  each time a record is parsed.
- **Off, nothing changes.** A MaaSSpec spectrum is categorised as any other JSON
  body is.
- **On, a spectrum is recognised at parse time.** A body that is a JSON object
  with a top-level `maasspec_version` is checked strictly against the spectrum
  contract: exact JSON types, no unknown key in any of its twelve models, every
  required field, the enums, the hash, UUID and timestamp shapes, and bounds on
  size, depth and counts. A valid one is filed as category IOC_FEED, confidence
  1.0, category source STRUCTURE. The payload is stored whole and the record's
  labels come from the key, never from the document. It waits in the ingest
  queue like any record, and a person triages and attaches it as today.
- **Invalid goes to the dead letters.** A refusal is a dead letter with the error
  class `SpectrumRefused` and a text of the form `maasspec: <path> <rule>` that
  names the place and the rule and never a value from the document. The rest of
  the batch is stored as usual.
- **Nothing becomes a graph element, a claim or a proposal.** The mapper writes no
  entity, tie, assertion or proposal, and scoring is unchanged.
- **A status route.** `GET /api/v1/ingest/maasspec`, for `ingest.read`, exists whether the switch is on or off and answers
  whether the switch is on, its name, the contract versions accepted (`0.1.0`),
  the 16 MiB spectrum cap, the category and a notice.
- **A metadata block on the record.** `GET /api/v1/ingest/records/{id}` carries a
  `maasspec` block only when the switch is on and the record is a valid
  spectrum. It holds counts and names (findings by type, selectors by kind and
  how many have no NocTORnal type, claimed and graded findings, grade counts,
  artifacts, errors by severity) and never a finding, selector or file value;
  the analysis id and the tool's name and version are the sender's own text.
- **Versions.** `maasspec_version` is the contract version and does not move when
  the MaaSSpec package does. `tool.version` is the package version and is
  informational.
- **No outbound traffic.** NocTORnal never calls MaaSSpec; a spectrum arrives as
  an ordinary POST to `/api/v1/ingest`, with the body cap the key sets (32 MiB by default); a spectrum over 16 MiB is a dead letter at parse.

### Ingest

- **A repeated `Idempotency-Key` after 24 hours answers as a duplicate.** It
  answered with a database error once the first batch was a day old. A repeat of
  the same key on the same API key now always answers as the first batch, and
  the new body is not stored. Two requests with one key at the same moment answer
  as one batch and its duplicate. The same key on another API key stays independent.

### What this release did not do

- **No runtime toggle through the API.** The switch is a host setting, like the
  outbound lookups switch.
- **No proposals from a spectrum.** An ingest record has no collected document to
  hang a proposal on.
- **No scoring by typed selectors.** Scoring reads the payload text as it does for
  any record.
- **No values in the queue.** The detail block is counts only; a value is
  readable only through the stored body.

## Beta 1.6: 2026-11-15

A remediation round on Beta 1.5c, version 0.9.6. The Alembic head is 0200, sixteen
revisions on 0184 (0185 to 0200). It adds decisions 229 to 241 and builds what the review of
2026-11-14 and the owner's rulings of that day asked for. It has not been audited,
and it is still not lawful to operate against real material until docs/16 L1 to L5
are settled outside this codebase. Legal review is required before any active case
load.

### Access and disclosure

- **Case membership is filtered for the request role** (0191, 0192, decision 241).
  Who holds which role on which case (`iam.case_assignment`) is under a row policy.
  A request reads its own assignments whatever the case's labels, and the team of
  every case it may open, which is what the case's roster already shows. A
  connection bound to nobody reads none. Row-level security now stands on 83
  tables. A member whose clearance falls below a case's labels keeps their own
  assignment and no longer sees that case's team through the database. The Lab's
  detonation sign-off reads a case's leads through a new definer, `iam.case_leads`,
  which names user ids only and never answers a case above the caller's reach. The
  live socket's per-delivery checks now run on a connection bound to the
  subscriber's session, and a session that ends between deliveries closes the
  socket as ended. A production ticket redeemed at the sample origin binds its
  holder before the export gate decides.
- **A missing id costs what a hidden one costs** (decision 230). Every route that
  names an element gates an id that names nothing, or names another case's element,
  at labels nobody can hold. It sends the same database statements, writes the same
  AUTHZ_DENIED row and gets the same answer as an element hidden from the caller.
  Before, a missing id was answered after one read with no row, and paired medians
  on the development machine put it 12.9 to 15.3 ms ahead of a hidden one. The
  equality is held by the statements and rows each request sends and adds, not by a
  clock. A proposal accept that names an entity above the reviewer now answers the
  409 a missing entity gets (it was a 403), and a legal hold on an exhibit in a
  case the officer is not on answers "no such exhibit". A quarantined queue record
  the operator may not see is answered as a missing one. Every id that names nothing
  now appends a denial row; the meter for that is not built (below).
- **The request role writes no column of a case, and no queue or heartbeat**
  (0186 to 0190). A case edit, a status move and the policy switches are written on
  a system connection after the route's gate, step-up and refusals, and their audit
  rows still name the caller. The collector's heartbeat, the embedding queue and the
  YARA compile queue are read-only to the request role, which reaches them through
  definer triggers and `lab.yara_compile_enqueue`. An ingest batch is created only
  through `ingest.batch_accept`, by a caller holding the HMAC of the key's secret,
  on a live key; a batch refused that way answers "the batch was refused: this key
  is no longer live". The three similarity vector tables, `lab.yara_compiled_rejected`
  and `collect.collection_run` stay request-writable and are listed under Known
  residuals.
- **The connection log says that rows are withheld, not how many** (decision 238).
  `GET /admin/egress/connections` answers `some_withheld`, a boolean, in place of
  `withheld`, a number that could be polled and subtracted. A reader who has rows
  withheld gets `seq: null` on every row shown, because hidden rows draw from the
  same sequence, and `GET /admin/egress/connections/verify` answers `rows: null` to
  that reader. A broken chain is still reported to every reader with its first
  broken number. A script that reads `withheld` gets nothing now.
- **A conversation above everyone assigned is traceable by role** (0196, decision
  231). Minimising still acts only on a conversation the minimiser can read, so
  where nobody assigned to a case is cleared for one of its conversations, nobody
  on the team can minimise it. That is counted live and never stored. Closing the
  case is never refused; the closure, or archiving straight from a draft, writes
  `CASE_CLOSED_WITH_UNMINIMISABLE_CONVERSATIONS` with a count and a TLP tier, after
  the reply, so the reply does the same work with a gap or without. Every Security
  officer gets a notice (`COMMS_MINIMISATION_GAP`) that names no case, and the
  case's Lead investigators are told as its withheld-disclosure setting allows:
  nothing under NONE. A new permission, `comms.minimise.oversee`, held by the
  Security officer alone and not step-up, reads
  `GET /api/v1/admin/minimisation-gaps` and the console's Oversight, Minimisation
  gaps. The remedy is a Lead investigator cleared for the conversation, added
  through Share. Flagging a participant is not counted.
- **A co-participation weight is one figure for every reader** (decision 232). It
  still divides by the room's roster. The register row that called that a
  differencing channel is closed: a participant row carries no labels, and the
  contact graph already lists every handle of a readable conversation to the same
  reader, so dividing by the visible size would have created the channel, and a test
  pins the premise. What did leak is fixed: a handle resolved to an identity above
  the reader was dropped while an unresolved handle was drawn. It is now drawn as an
  unresolved handle, with the same note, and counted with them under NONE and
  PRESENCE.

### Hold lifts and retention

- **Lifting a legal hold takes two people** (0193, 0194, 0195, decision 229, which
  supersedes 193). This covers an exhibit's hold, a case's hold and a collected
  document's hold. The one who lifts asks for a second signature from the hold with
  a written reason. A different account that could lift it too and is cleared for
  everything the lift releases approves it with a sign-in from the last 15 minutes,
  and the one who asked spends it once, within 72 hours, on the hold as it stood
  when they asked. Both people are judged again at the spend. The approver is not
  seasoned and whoever placed the hold may be either of the two. A request is shown,
  counted and notified only to readers cleared for what it releases. A document's
  lift is a deployment-wide request, approved or refused on the document's card
  under Feeds, Collected, not in a case's approvals pane. The database refuses a
  lift that no consumed approval accounts for, whoever writes the row. Placing a
  hold is still one person's act.

### Secrets and transport

- **The audit log keeps a keyed hash, never the value, of what a failed sign-in
  typed** (decision 237, which supersedes 194). Every failed sign-in records
  `email_length` and `email_hmac`, whatever was typed and whether or not the account
  exists, an account's own address included. `ip_hash` on `audit.event` and
  `lab.download_ticket` is a 16-byte HMAC-SHA256 where it was a plain sha256. One
  module, `security/audit_hash.py`, computes both. Rows from before stay as they
  were, since the log is append-only; `detail ? 'email'`, `detail ? 'email_sha256'`
  and `octet_length(ip_hash) = 32` find them, and they are as guessable as before.
- **New secret `NOCTORNAL_AUDIT_PEPPER`.** A production API, sample origin,
  collector or Lab worker refuses to start when it is unset, the placeholder,
  shorter than 16 characters, or the same value as `NOCTORNAL_INGEST_PEPPER` or
  `NOCTORNAL_TOTP_KEK`; the egress proxy refuses to start holding it. Outside
  production an unset pepper gets a random key for that process.
- **Uploaded mail is believed only under the mail stamp** (0197, decision 234).
  Until your own mail server adds `X-NocTORnal-Stamp`, an HMAC-SHA256 header under
  `NOCTORNAL_MAIL_STAMP_KEY`, every Authentication-Results header is kept as the
  sender's claim: no SPF, DKIM or DMARC verdict is recorded and no DKIM domain is
  proposed. The old rule believed a forged Received line beside a forged
  `dkim=pass`. The stamp covers the header it attests, the server's own Received
  line, the identity and MIME headers and the body; the authserv-id must still be
  one of `NOCTORNAL_TRUSTED_MTA_HOSTS`. `scripts/mail_stamp_sign.py` signs and
  verifies, and `infra/production/mail-stamp` has a Postfix content filter example
  that was checked against Postfix's documentation and not run on a Postfix. A
  verdict recorded before 0197 has no basis and the email detail marks it "recorded
  before the mail stamp". The Received boundary of an unstamped message is still
  open.
- **TLS on every internal hop** (decision 236). `scripts/internal_tls.py` issues a
  deployment CA, name-constrained to `minio`, `postgres` and `redis`, and a
  1095-day certificate for each. Postgres serves TLS 1.3 behind a hostssl-only
  `pg_hba.conf`, Redis serves TLS 1.3 alone (`--port 0`), and every DSN asks for
  `sslmode=verify-full`. Production refuses a DSN that does not, and a `redis://`
  `REDIS_URL` or one that switches off the check of the server. Each key is mounted
  into its own server alone and the CA's key into nothing: keep `tls/ca/ca.key` off
  the host. Caddy runs as uid 10002 on `frontend` and `ingress`, sharing no network
  with the database, Redis, MinIO or the egress proxy, and a one-shot `caddy-init`
  holding `CHOWN` and `DAC_READ_SEARCH` hands it its volumes at every start. ACME is
  `infra/production/compose.acme.yml`, which gives Caddy a route out by choice. The
  `DOCKER-USER` host rule that stops a private source address leaving is described
  in `infra/production/README.md` and installed by nothing. Nothing renews a
  certificate by itself.
- **Every input the build pulls is pinned.** CI's service and `docker run`
  containers carry the digests the compose files pin, and the Pinned images job
  fails on a tag-only pull or a tag with two digests. pip 26.2.2 is installed by
  both installers and CI from `requirements-pip.txt` with `--require-hashes`. The
  Dockerfile installs `gnupg=2.4.7-21+deb13u1` and refuses a build whose gnupg or
  gpg comes from another source upload, so a Debian update to gnupg2 fails the build
  until the pin moves with the base digest. A new CI job builds the production
  image on every push.
- **The production image carries yara-x by default.** `NOCTORNAL_EXTRAS` defaults
  to `yara`, installed from `requirements-yara.txt` by the sha256 of its two Linux
  wheels, about 35 MiB larger; only an explicitly empty value builds without it,
  and telegram stays opt-in. The worker's selftest now compiles and scans with
  yara-x under the child's own limits, and `sample_static_analysis` fails when the
  engine is installed and that scan fails. No limit was raised: the scan passed at
  2 GiB, 512 MiB and 256 MiB of address space.

### The connection pool

- **A request's connection comes from a pool** (decision 233). A psycopg-pool pool
  (new pinned dependency, 3.3.3) is on by default in production only
  (`NOCTORNAL_DB_POOL=on` or `off`), holds at most `NOCTORNAL_DB_POOL_MAX`
  connections a process (default 10, 1 to 50) and answers a request that waits
  `NOCTORNAL_DB_POOL_TIMEOUT` (default 10 seconds, 1 to 60) with a 503 and
  `Retry-After: 1`. The number allowed to wait is capped below the threadpool so
  waiters cannot starve the requests that hold a connection. Every connection that
  comes back is rolled back, reset, and read back against what it reported when new
  (bound to nobody, same user, role and settings, no lock, LISTEN, prepared
  statement, cursor or temporary table); one that differs is closed and replaced.
  A pooled connection never prepares a statement. The live channel's LISTEN
  connection, the websocket helpers and every system connection are still opened
  per use. PgBouncer in transaction mode is not supported, because the row-security
  binding is a session setting. CI runs the row-security, binding, authorisation,
  sample-origin, download-ticket and break-glass suites a second time with the pool
  on. Nothing was measured under load.

### Storage without MinIO

- **Another S3 store can hold evidence** (decision 235). `NOCTORNAL_OBJECT_STORE`
  is `minio` (the default, nothing changes on the shipped stack) or `s3`, which
  reads a refused write to a locked version by state, the bucket's lock
  configuration and the version's retention or hold, with a delete-marker
  permission control so a plain AccessDenied never counts as proof. `OBJECT_STORE_*`
  names are accepted beside `MINIO_*`, and a boot with the two disagreeing is
  refused. All storage goes through one adapter, the only module that imports the
  minio SDK. A conformance suite (`apps/api/store_conformance`) runs against any
  endpoint by environment variable and passed 23 of 23 on the pinned MinIO and on
  Zenko CloudServer 8.8.32, whose in-memory backend is not a recommendation for
  production. `scripts/object_store_provision.py` makes and checks the five buckets,
  `scripts/object_store_check.py` is a read-only preflight, and
  `infra/production/compose.external-store.yml` runs the production stack without
  the bundled MinIO. The operator page is docs/22.
- **A store somebody else operates holds no AMBER_STRICT or RED until counsel
  declares it.** Each new exhibit's lodging custody row names the store's profile
  and host (rows already written are not rewritten), and a new readiness row,
  `object_store_custody_declared`, fails while an outside store has no declared
  operator, jurisdiction and legal-process contact. Fixes found on the way: a
  delete in a versioned working bucket removes every version instead of leaving
  bytes behind a marker, and a denied or unreachable raw read is no longer reported
  as a missing object.
- **A restore puts exhibits and preserved samples back where reads look, and records
  where they went** (decision 240, 0198 and 0199). A backup mirror keeps the bytes of
  an object and not the version the store gave it, and an upload cannot choose its
  version id, so an exhibit restored into a new store read as missing and raised an
  integrity alarm, and a preserved sample's retrieval read a version its store never
  had. The one recovery was an owner step that set every `storage_version_id` to NULL,
  which made reads take whatever was newest under a key and undid the 0139 pin for
  good; nothing restored a preserved sample. `scripts/restore_object_versions.py` puts
  each mirrored object into the new store after proving it: an exhibit's SHA-256 and
  BLAKE3 must match its row and its hash-chained ACQUIRED row, and a sample's
  ciphertext must open under its own data key to the size, SHA-256 and recorded SHA-1
  and MD5 of the sample, with the plaintext only in memory. An exhibit goes in under a
  COMPLIANCE lock never shorter than the one it had, a sample under a legal hold set
  in the put and read back, and each is read back by its own version id and proved
  again before anything is recorded. The version an object was lodged as stays on its
  row; one `RESTORED` row (custody for an exhibit, access for a sample) says where the
  bytes live now, which `core.evidence_current_version` and
  `lab.sample_current_preserved_version` resolve, so the log reads lodged as X,
  restored as Y, by whom, when and from where. The one column a restore moves on
  `core.evidence` is `retention_until`, and only forward. Only the system role may
  write such a row, and a forged one buys nothing because every read still checks the
  digests. The tool is a dry run unless `--apply`, which needs an active holder of
  `retention.manage` (`--actor`) and an authority reference (`--authority`). It adopts
  a verified version an interrupted run left instead of putting a second locked one;
  `--limit` counts only the objects it restores, so repeated batches reach the rest;
  it never restores a purged exhibit; it refuses a sample's bucket other than the
  row's; it refuses AMBER_STRICT and RED on an undeclared outside store; and it can
  delete nothing, lift no hold and shorten no lock, with a restore account whose
  policy (`infra/production/README.md`) grants none of them, proved on the dev MinIO.
  The sample access ledger shows a restored sample's line and not the host, account or
  authority behind it. The register's lock column and the exhibit custody card know
  the new object's lock. The README's owner step is withdrawn. 0198 and 0199 are
  reversible on an empty database and refuse, naming a count and no value, over a
  database that has restored. The tool has run against the bundled MinIO only.

### Running on a cluster

The application is laid out for a cluster, and no cluster is shipped (decision 239).
The owner asked for the piping for an agency that wishes to use Kubernetes. Nothing
here is a manifest, every setting below does nothing until it is set, and the compose
stack's file, behaviour and tests are unchanged. Nothing here has run on a cluster.

- **`GET /readyz` answers whether a pod can serve.** It is 200 only when a connection
  with the process's own `DATABASE_URL` answers within 2 seconds and
  `public.alembic_version` holds exactly the heads of `db/migrations`, otherwise 503.
  It names no version, revision or reason, asks nothing of Redis, the store, the proxy
  or the worker, and holds its verdict 5 seconds per process. One caller asks the
  database at a time; a caller that finds the question in flight is answered with the
  last verdict, or not ready when there is none, and never waits, so an
  unauthenticated flood costs one database connection a window and cannot park the
  shared threadpool. It is never rate limited as `/healthz` is, and the sample origin
  serves it too. `scripts/wait_for_schema.py` asks the same question of a pod that
  serves no HTTP (an init container): exit 0 at head, 1 when `--wait` ran out, 2 when
  the environment is refused.
- **The analysis worker has a second transport beside its Unix socket: TCP with mutual
  TLS 1.3.** `NOCTORNAL_ANALYSIS_LISTEN` on the worker, `NOCTORNAL_ANALYSIS_ADDR` on
  the api, the collector and lab triage, with `NOCTORNAL_ANALYSIS_TLS_CERT`, `_KEY`
  and `_CA` on both. There is no plaintext form. The channel carries decrypted sample
  bytes and is fenced three ways: a caller resolves the host once and dials only an
  answer that is loopback or inside the declared networks, and dials the address it
  checked; it trusts the channel's own CA and never the system roots; and it requires
  TLS 1.3 with a client certificate. The worker refuses a wildcard listen address, a
  key a group or another user can read, and a certificate file it cannot read. At most
  8 connections may be in their handshake at once, a newer one ends the oldest, and
  one past its handshake is never touched, so a peer with no certificate cannot hold
  the worker's 32 connections; handshake failures are logged once per 10 seconds with
  a count. Any certificate the CA issued may call the worker, so that CA is the
  channel's alone, and the pod needs an ingress NetworkPolicy that admits only the
  api's pods, which nothing in the register proves. The worker's environment
  allow-list gains the kubelet's nine names by exact name; any other name, a service
  account token variable included, is still refused, so the worker's pod sets
  `enableServiceLinks: false`.
- **`sample_static_analysis` judges a TCP worker by its self-test, not its interface
  list.** At most one interface beside loopback, and the child inside the worker tries
  the database host and the egress canary, either of which being answered fails the
  row as not isolated, with the action to apply a NetworkPolicy that allows the pod no
  egress. The readiness process resolves those names itself and hands the child
  addresses; a name that does not resolve counts as not tried, and in TCP mode the row
  fails, naming what was not tried, unless the database host (and the canary, when
  declared) was really tried and not answered. A pids limit a pod's container cannot
  read may be declared in `NOCTORNAL_ANALYSIS_PIDS_LIMIT`, only where the cgroup gives
  no number and only where `KUBERNETES_SERVICE_HOST` is set (anywhere else the worker
  refuses to start with it set); the row passes it with a caveat that it was declared
  and not read, to be matched by the nodes' `podPidsLimit`.
- **`egress_boundary` can rest on a NetworkPolicy.** A pod has a default route
  whatever its policy says, so the route-table rule would be red in every pod and
  could not tell a plugin that ignores NetworkPolicy from one that enforces it. With
  `NOCTORNAL_EGRESS_BOUNDARY=network_policy` and `NOCTORNAL_EGRESS_CANARY=HOST:PORT`,
  after the proxy half passes, the row makes one bare connection to the canary:
  unanswered for 3 seconds passes; answered fails as 'NetworkPolicy is not enforced
  for this pod'; a refusal, an unreachable address, a name that does not resolve and
  an address outside the declared networks fail as 'cannot tell'. An unanswered
  connection is also what a canary that is not running looks like, so the operator
  confirms once, from a pod the policy allows, that it answers. The mode is honoured
  only where `KUBERNETES_SERVICE_HOST` is set and is refused at start in production
  without it or without a canary; unset, the route-table rule is exactly what it was.
  The caveat names the cluster's DNS resolver, which forwards names outside the
  cluster to its upstream.
- **A pod must declare the cluster's own networks.** In production
  `NOCTORNAL_EGRESS_INTERNAL_CIDRS` defaults to the compose subnets, which are no
  network in a cluster, so a hostile forum name resolving into the service network
  would have passed the internal-address check. In a pod a blank list, or one that
  holds no network the service address falls in, is refused at start by the api, the
  egress proxy and every job that routes a connection. The migration job, the sample
  origin, a job that sends nothing out and the schema waiter are not asked; outside a
  pod nothing changes. `.svc` is a special name, and `analysis-worker`, `collector`
  and `egress-canary` are reserved service names that no integration rule may name.
- The readiness register is still 51 checks; no row is new, and there is no migration,
  no schema change and no new dependency. `infra/production/README.md` gains 'Health
  and readiness endpoints', 'The worker over TCP, for a pod of its own', 'Under
  Kubernetes: a NetworkPolicy is the boundary' and 'On a cluster: the piping, and
  nothing else', which maps each compose guarantee to the setting that holds it for
  the later manifests step. docs/17 gains the rows 'no Kubernetes path' and 'the
  worker's TCP channel'.

### The collection watches

- **A watch can be stopped, resumed and edited.** `POST .../watches/{watch_id}/stop`
  and `/resume` and `PATCH .../watches/{watch_id}` sit behind `watch.manage` and the
  case's collection read gate; any collection manager on the case may change any
  watch of it. Stop is a flag and works on a closed case, because the collector
  keeps matching one; resume and edit are content writes a closed case refuses. An
  edit changes name, keywords, patterns, selectors, priority and repeat window,
  never the source, kind or target, obeys the rules a new watch does and writes by
  compare-and-set. Each change is audited (`WATCH_STOPPED`, `WATCH_RESUMED`,
  `WATCH_EDITED`); a stop or resume records where the watch is aimed, an edit the
  fields it changed and counts, and none a term or the name. An edit made while
  someone else changed the watch is refused with a 409 and writes nothing.
- **A poll stamps `last_hit_at` only on the watches that hit.** It stamped every
  watch of the source when any one hit.
- **A watch pattern says what bounds it.** A pattern is stopped by a 5 second CPU
  limit (Linux and macOS), an 8 second wall clock per batch of texts and a 30 second
  budget per run, and one that does not finish is tried again, at the same cost, on
  every run until its watch is edited or stopped. docs/04, the module docstring and
  the run warning say so, and a test holds the figures to the constants. The CPU
  test runs on Linux only and has not been run.

### The migrations

Sixteen revisions, all on the way to head 0200, each with a downgrade:

- `0185` rewrites the comment on `core.node_merge_edge.deleted_by_merge` to name both
  reasons a merge sets a tie aside. No data changes.
- `0186` takes every UPDATE on a column of `core."case"` from the request role.
- `0187` makes `collect.collector_heartbeat` read-only to the request role.
- `0188` makes `core.embedding_pending` read-only to the request role and its
  triggers definers.
- `0189` queues a YARA compile only through `lab.yara_compile_enqueue`.
- `0190` creates an ingest batch only through `ingest.batch_accept`, which holds the
  key's proof.
- `0191` adds `iam.case_leads(uuid)`, the Lab's read of a case's leads.
- `0192` puts `iam.case_assignment` under a read row policy.
- `0193`, `0194` and `0195` add each hold's lift epoch and a guard that refuses a
  lift no consumed approval accounts for: exhibit, case and collected document.
- `0196` adds the permission `comms.minimise.oversee` and grants it to
  `SECURITY_OFFICER`.
- `0197` adds `deception.email_message.auth_basis` and the check that a new verdict
  carries one, `NOT VALID` so earlier rows stand.
- `0198` adds `core.evidence_current_version` and a guard that lets only the system
  role write a `RESTORED` custody row, which a restore uses to say where an
  exhibit's bytes now live. It refuses a downgrade over a restored exhibit.
- `0199` adds `RESTORED` to the sample access actions, `lab.sample_current_preserved_version`
  and the same guard for a preserved sample. It refuses a downgrade over a restored
  sample.
- `0200` empties the description, source address, extracted text and full-text vector
  of every exhibit an earlier purge marked destroyed and left readable. It changes no
  other row, counts any purged row that still holds content afterwards and rolls back
  if there is one, and writes one audit event that holds a count and no value. Its
  downgrade does nothing, because the content is meant to be gone.

- **A migration's search path ends with its revision.** 77 statements in 53 released
  revisions said `SET search_path`, which outlives the transaction that ends a
  revision. They say `SET LOCAL search_path` now, and a test fails on a session-wide
  one. Nothing used the carried path, and `db/schema.sql` did not change.
- **A downgrade that cannot rebuild its key names a count, never the key.** The
  downgrades of 0133, 0134, 0141 and 0147 rebuild an older key that cannot hold two
  rows that differ only by labels (0141's also two exhibits of the same bytes in one
  case). Postgres's unique violation printed the key into the job log, which could be
  a selector value or a room's external id. Each now counts the collisions, stops
  before it changes anything and says `refusing to downgrade NNNN:` with the number.
  `db/README.md` gives the queries that find the rows by id. Each revision commits
  on its own, so a downgrade across several has already undone the ones above the
  one that refuses: the database sits at that revision, `migrations_at_head` fails,
  and `alembic upgrade head` returns it.

### The console

- **Lifting a hold is four steps in the place the hold is.** The exhibit card, the
  case header's Hold dialog and a collected document's card offer **Ask for a second
  signature to lift**, then **Waiting for a second person until** a UTC time with
  **Withdraw the request**, **Review the request to lift this hold** for the
  colleague who may sign, and **Lift the legal hold (approved by** a name**)** for
  the person who asked. A document's notice asks for a recent sign-in first.
- **Minimisation is said where the case is.** Closing or archiving a case with
  conversations above everyone assigned raises a warning that stays until dismissed,
  and the case record has a Minimisation row, both in the words the case's
  withheld-disclosure setting allows. The Security officer's Oversight gains
  **Minimisation gaps**, which names a case code, its status, when it closed, how
  many conversations, the highest TLP they need, how many Lead investigators are
  assigned and how many cleared ones sit elsewhere, and never a conversation, a
  platform, a compartment or a name. The officer's notice has an **Open Oversight** button
  that goes there.
- **Watch rows carry Stop or Resume and Edit** on the Collected tab.
- **The Connection log's footer and Verify the chain** say that some rows are not
  shown or counted, and a chain check for such a reader says every row was checked.

### Readiness

- **The register has 51 checks, five more.** `conversations_minimisable`,
  `audit_pepper_set`, `internal_hops_encrypted`, `object_store_custody_declared` and
  `mail_stamp_key`, none blocking. `sample_static_analysis` also fails now when
  yara-x is installed and the worker's scan fails, and both YARA caveats say a
  production image built before this release has none and needs `up -d --build`.

### Small fixes

- **A call record gates both its exhibits.** `POST /cases/{id}/deception/calls`
  checked neither `evidence_id` nor `recording_evidence_id` against the case or the
  caller's labels, so a caller holding `evidence.upload` could link any exhibit in
  the system to a call, and an unknown id was a 500. Both are gated as a capture's
  exhibits are: another case's exhibit, one above the caller and one that does not
  exist answer the same 404 and write the same denial row. A call that names an
  exhibit now needs `evidence.read` as well. An exhibit id that is not a UUID is a
  422, and a capture's `egress_profile_id` that names no profile is a 422 sentence.
- **Propose from a call reads that call by id.** It fetched the newest 500 calls and
  searched them, so an older call answered "no such call".
- **An ingest key's allowlist reads the client address the rest of the product
  does.** At one declared proxy it is the socket peer uvicorn resolved, and the
  header is never read; at two or more, the entry counted from the right of
  `X-Forwarded-For`, only when the chain ends at the peer. A key with an allowlist
  is still refused when no address can be determined. Two hops needs the API
  reachable only through the proxies, which the production compose file enforces.
- **The egress authorisation no longer queries `information_schema` on every call**
  to learn whether `collect.source` has a `compartments` column. It has had one since
  0163, and a test fails if it is renamed.
- **The documents say what the product is.** The Dockerfile says ten services from
  one image, not five commands. `ROADMAP-REMAINING.md` lists Beta 1.4 to 1.5c and
  names 1.5c the latest release. docs/17's "Known residuals at Beta 1.1" is "Known
  residuals". The README names the four blocking readiness checks in its first-run
  notes.
- **A filed lookup answer keeps the compartments it took to read.** An answer is read
  under the labels of its case, its node and its sample as they stand now, and a
  lookup on a subject that is already held in a compartment is refused at the request.
  When a node was held in a compartment after its answer came back, filing the answer
  made an exhibit that carried the case's compartments only, so a reader who could not
  see the answer could open the raw bytes. The exhibit now carries every compartment
  the answer took to read, and the file route asks the caller for them as it asks for
  the classification.
- **A tie to an entity above the reader is the missing tie on every route that names
  it.** A tie labelled as its case is, joining an AMBER entity to a RED one, is drawn
  for no AMBER reader, but six routes gated it at its own label only: its claims, its
  exhibits, its review, retracting a claim on it, dating a claim on it, and accepting
  a proposed tie that named such an entity. A tie, and a claim on one, is now gated at
  the tie's labels joined with its two entities', read in one statement whatever the
  id names, and an accept gates both entities before anything is written. Scoring a
  claim on such a tie in ACH and linking an exhibit to it are refused the same way.
  The routes that already checked a tie's entities now send the same statements for a
  hidden end as for a missing id (decision 230).
- **A claim a dated copy replaced is history in every read.** Nine reads asked only
  whether a claim was retracted, so when the copy was withdrawn the replaced claim
  counted as live again: its exhibit backed the element, it could be retracted
  although dating refuses it as history, it pinned its collected document, and a
  stance on it scored in ACH. Each read asks both questions, retracting a replaced
  claim answers 409, and a test keeps the class closed. In the ACH matrix and the
  report a stance on a replaced claim is kept and shown as a stale row that scores
  nothing. That rule, and that a replaced claim no longer pins its document, are
  judgements recorded in docs/17 for the owner to confirm.
- **A conversation's collection account is checked.** An id that named nothing was the
  foreign key's violation and a 500, and any real persona was taken whatever the
  caller could see of it. A persona that does not exist and one the caller may not see
  answer the same 404; a persona on another platform than the conversation's, or on
  none, is a 400. A persona can be named only on its own platform, which docs/17
  records for the owner.
- **A layout position and a decay half-life must be finite numbers.** A saved canvas
  stored a NaN or infinite position and the read then drew it at the origin; the
  half-life's check (at most zero) let a NaN through. Both are refused, a stored
  non-finite row is left out of the read, and the other float inputs were checked and
  already refuse them.

### The independent review

An independent review read the build after the rest of the round was done (27 findings
across sign-in, access, evidence, outbound requests, transport, the console and the
analysis paths; it read the code and ran nothing). Each finding was treated as a claim:
a test had to fail for the stated reason before anything was changed, and a claim that
did not hold, or was already stated in docs/17, was set aside. Every finding that held
is closed in code except two, which are recorded as not fixed (below). The only
migration is 0200; there is no new setting and no new dependency.

- **Sign-in with a recovery code no longer shows whether the password was right**
  (SIGNIN-01). A second factor shaped like a recovery code cost one Argon2id verify for
  each recovery hash the account held on top of the password's, while a wrong password
  or an address with no account cost one, so a caller who timed the answer learned that
  the password was right although the status, the body and the audit row were the same.
  A recovery-shaped code now costs one password verify and exactly ten recovery verifies
  (the most an account holds) on every path: an unknown address, a wrong password, a
  locked, inactive or unenrolled account, a wrong code and a right one, the dummy hash
  padding what an account does not hold. A path that fails before the second factor
  counts never reads the stored hashes. A six-digit authenticator code still costs one
  verify, and Account, Change password, which checks the same two things, behaves the
  same. The cost is that a recovery-shaped attempt takes about half a second longer than
  before; a source's failed attempts are still capped by the failed-sign-in meter, so
  one source can draw up to 495 verifies in the first five minutes where it drew 45,
  which docs/17 lists.
- **A refused password change at sign-in is recorded** (SIGNIN-02). A sign-in that
  proved the password and the second factor and sent a new password for an account with
  none pending was refused with a 409 and wrote no audit row, though the check had spent
  an authenticator step. It now writes AUTH_PASSWORD_CHANGE_NOT_PENDING with outcome
  DENIED, which names the factor that was checked and whether it was spent and nothing
  that was typed. The status, the body and the failure count are as they were; the
  review proposed clearing the count only where a session opens, which was not done and
  is left to the owner in docs/17.
- **A record names nothing above its reader** (ACCESS-02, ACCESS-05). A capture, a call
  and a contact block are labelled at their own classification and may cite an exhibit,
  and a block its publisher's entity, labelled above them. A reader cleared for the
  record and not for what it cites now gets that field as null, and the same goes for
  the entity an ATTRIBUTE or EDGE proposal names, in the Triage queue and in the answers
  to accept, reject and defer, where the card says "an entity not visible to you". One
  helper, `element_gate.visible_element_ids`, answers it for all of them. The screenshot
  route gates its exhibit as the exhibit routes do: an exhibit above the caller (it
  answered 403), another case's exhibit and a capture with no screenshot are one 404
  with one AUTHZ_DENIED row. No record's labels are raised, so nothing an existing case
  shows to a reader cleared for it changes.
- **A grant by id is refused as a grant by address is** (ACCESS-01). A Lead who named a
  colleague by user id was told the colleague's clearance level, the compartment keys
  they lack, or that they hold a liaison assignment on another case, and nothing was
  recorded. It now gets the address's two sentences and a CASE_SHARE_REFUSED row that
  holds no level and no key.
- **A case id that names nothing is recorded as a case the caller is not on**
  (ACCESS-03). Both still answer 404 "case does not exist". The missing id now meets the
  gate at the phantom's labels (decision 230), so it sends the same statements and
  writes the same AUTHZ_DENIED row.
- **A contact block parsed above the caller is answered as a duplicate** (ACCESS-06).
  Submitting text the case had already parsed at labels the caller does not hold
  answered 400 "at a label you do not hold". It now answers 201 with `already_parsed`,
  no id, no reading and one sentence that names no label. On a development connection
  that path returned the hidden block whole; it is now decided by the caller's own
  ceiling on every connection.
- **A purged exhibit keeps its name and nothing it said** (evidence). A purge deleted an
  exhibit's bytes and marked the row, and left its description, source address,
  extracted text and the full-text vector built from them, so a later reader of the
  register read them and the search found the exhibit by words only its body held. The
  update that marks the row destroyed now empties those four, in the scheduled sweep and
  in the out-of-schedule purge alike, and keeps the title, the hashes, the size, the
  media type and the storage key as the tombstone's name for it. An exhibit whose delete
  the object store refused is neither marked nor emptied. Exhibits purged earlier are
  emptied by 0200. docs/17 asks the owner whether the title should stay and whether the
  records made from a purged exhibit (a parsed e-mail, a contact block) should be
  emptied with it.
- **A purge's preview says nothing a caller could not already count** (evidence). The
  preview a dry run hands back, which a real run must present, was the sha256 of every
  due item on the case, those above the caller included, so a caller could rebuild it
  from the items they were shown and learn that something was left out. It is now an
  HMAC-SHA256 of the same material under a key derived from the audit pepper, compared
  in constant time. **Upgrading:** with no pepper a production server issues no preview
  and refuses a real run (production already refuses to start without one), and rotating
  the pepper voids a preview not yet confirmed, which is made again by running the dry
  run again.
- **The preservation check no longer credits a retention as a legal hold** (evidence).
  It read a refused DELETE of its hold canary as the hold's, although an unexpired
  retention of any mode refuses a plain DELETE with the same words, and it wrote "no
  retention" in its evidence without reading one. It now reads the canary's retention
  back before the DELETE and passes only on an answer of none; a canary that carries one
  is passed over for a fresh one, and a bucket default retention or a credential that
  cannot read one fails the check and says so.
- **A purge no longer deletes collected markup a collector is attaching** (evidence).
  Two documents of one source and one fragment share an object, and the purge deleted it
  when no other live document named its key, a check that cannot see a document a
  collector has inserted and not yet committed. The collector now takes an advisory lock
  on the key before it puts the object, and the purge tries the same lock around its
  check and its delete and keeps the object, with a warning, when it cannot have it.
- **A key lookup is re-checked against what it cites** (OUT-01). A Web Key Directory
  lookup is stored at the labels of the contact block and channel binding it cites, but
  the second person's approval re-read only the case, so a cited row raised afterwards
  by the schema owner or the worker left the case unchanged and the hash of the
  address's local part was still sent. The approval now reads both cited rows again, as
  the approver, and refuses with one sentence before anything is committed or sent; a
  row the approver can no longer read is refused in the same words and the lookup keeps
  waiting. The database guard on the update to SENDING still repeats only the case's
  half of the check; closing that needs a migration and is in docs/17.
- **An exhibit is marked attacker markup from what it is, not from what the upload
  called it** (CONSOLE-01). `is_hostile_markup`, which keeps an exhibit's bytes off the
  application origin, was set from the part's declared type, which the uploader writes,
  so an HTML page, an SVG or an XML file sent as `application/octet-stream` was exported
  from the application origin. The flag is now derived once, when the exhibit is lodged,
  from the declared type, the first 2 KiB (text that opens with a tag, doctype, comment,
  `<?xml` or SVG, a mail header block or an mbox line, in UTF-8 or UTF-16) or a markup
  extension on the title or file name. A text file that starts with a tag is produced
  through the sample origin, one extra click. An exhibit lodged before this change keeps
  the flag it was given; docs/17 has the query that finds them.
- **The saved report is the text the console previews** (CONSOLE-02). The preview
  replaces bidirectional overrides and isolates, zero-width characters and
  control characters with their code points, but the markdown file written from the same string
  still held them, so a right-to-left override in an entity label could reorder the TLP
  cell of its table row. The same replacement is now made where every label, title,
  statement and case field enters the document, and a test holds the two equal.
- **A sample origin that is not an origin is no longer quoted back** (CONSOLE-03). When
  `NOCTORNAL_SAMPLE_ORIGIN` held userinfo, a path or a query, the refusal on the
  download routes, which is asked before a session is read, and `sample_origin_problem`
  of `GET /samples/policy` quoted it. Both now give one fixed sentence; the value is in
  the server log, once, with its userinfo masked, and the readiness register masks it
  too.
- **Postgres, Redis and MinIO hold no key of the application's** (TRANSPORT-01). The
  four services that run another project's image (`postgres`, `redis`, `minio`,
  `minio-init`) were given the whole of `secrets.env`, so each held the TOTP key ring,
  the ingest and audit peppers, the mail stamp key and the system role's DSN while
  running as root and checking nothing. None reads `secrets.env` now: Postgres reads
  `postgres-init.env` (which also holds `NOCTORNAL_APP_DB_PASSWORD`), Redis reads
  `redis.env`, and MinIO and `minio-init` read `minio.env`. The installer step writes
  the two new files from `secrets.env` with mode 600 and keeps them in step on every
  run, and `compose.yml` holds every application secret blank on all four. Without its
  file Redis refuses an empty password, and MinIO and `minio-init` refuse an empty root
  pair, each naming the installer step. **Upgrading:** run `sudo bash release/install.sh
  --production-secrets` (`install.ps1 -ProductionSecrets` on Windows) before `up -d`,
  and again after any later change to a Redis or MinIO line of `secrets.env`, or the
  service keeps the old value.
- **A connection service counts as the network** (TRANSPORT-02). A DSN naming no host
  was read as a unix socket, so `service=` in it, or `PGSERVICE`, could send a
  production connection to a host named in `pg_service.conf` without TLS, and
  `PGHOSTADDR` could do the same to a DSN naming a socket. A target libpq may take from
  a service file or from `PGHOSTADDR` now counts as the network and is verified only by
  the DSN's own `sslmode=verify-full`, at boot, in every job, in the egress proxy and in
  `internal_hops_encrypted`.
- **`add-ca` keeps the internal names to the deployment's CA** (TRANSPORT-03).
  `tls/public/ca.crt` is the only trust anchor every DSN and `REDIS_URL` names, and a
  second CA in it is not bound by the deployment CA's name constraints. `internal_tls.py
  add-ca` now refuses a certificate that could vouch for `minio`, `postgres` or `redis`
  and says how to get a constrained one, and `check` fails a bundle that already holds
  one. A CA nobody will constrain cannot be added yet (docs/17).
- **The DSN cannot switch the statement bound off** (TRANSPORT-04). The default bound
  was placed before `DATABASE_URL`'s `options`, so `-c statement_timeout=0` there freed
  every request. A `statement_timeout` in the DSN is now held to 5 to 3600 seconds and
  the bound is always the last setting; production refuses a DSN whose options switch it
  off or set a value that cannot be read, a number too large to hold included.
- **Scripts hash only under a pepper the API accepts** (TRANSPORT-05). In production the
  audit hashes are made only under a pepper the boot refusal accepts, and
  `scripts/telegram_persona.py` and `scripts/egress_setup.py` run the boot refusal
  before they ask anybody to sign in.
- **Two merges at once, or a merge and a reversal at once, take turns** (INTEGRITY-01,
  INTEGRITY-02). A merge read its two entities' redirects, and a reversal asked whether
  a later merge held its ties, before their transactions and under no lock. Run at once,
  A into B and B into C left the ties A brought on B, which was merged away and drawn
  nowhere; A into B and B into A made a cycle with both entities off the canvas; a
  second merge of one entity was a 500; and a reversal could write its old endpoints
  over a tie a later merge had just recorded. A merge now locks its two entities in id
  order and decides in the transaction that writes, then locks the ties it moves; a
  reversal locks the merge's two entities and every tie it recorded before it asks its
  later-merge question. The second of two operations that share an entity or a tie waits
  and is then made on what the first left, or refused with the 409 it would get on its
  own. The locks are FOR NO KEY UPDATE, the lock the update takes anyway: FOR UPDATE
  deadlocked two merges that shared a tie.
- **A tie that has decayed to nothing is no longer the cheapest path in the case**
  (INTEGRITY-03). With trust decay on, a tie whose valid interval is about a thousand
  half-lives old underflowed to a strength of zero and was given the path cost of a tie
  of weight one, so the oldest tie became the cheapest link and the entities it appeared
  to bypass lost their brokerage. Betweenness, closeness and the broker ranking now
  leave such a pair out, the answer counts them (`decay.faded_dyads`) and says so, and
  the components, bridges, communities and removal set still count the pair as a tie. An
  analysis run stored with decay on reads as not current once.
- **A binding and its audit row, and a message with its participant and counts, are
  written in one transaction** (INTEGRITY-04). The request connection commits every
  statement as it runs, so a failure between the two writes left a binding the audit
  chain never recorded, or a message whose sender the contact graph never saw, and the
  retry took the message as already held. Each is one transaction now, and storing a
  held message again settles the participant row and the counts from the stored
  messages, raising a count and never lowering one.
- **A cut ego network keeps the oldest entities and says which bound cut it**
  (INTEGRITY-06). One step read at most 20 ties for each of the 5,000 entities of the
  bound with no order, so a hub past it kept whichever rows the database met first while
  the banner said the nearest were shown. The step now orders by the far entity's
  creation time and then its id before the limit, and the answer carries `cut_by`
  (`node_cap`, `row_cap`, both, or empty) beside `truncated`.
- **A statement timeout too large to hold is refused, not a crash.** `-c
  statement_timeout=1e400` in the DSN raised OverflowError in the boot check and on
  every connection. It now counts as a value that cannot be read.

### What the round did not do

- It did not close lab-6, the 409 that tells a caller whether a sample is held, which
  stays in docs/17 as stated and not fixed.
- It did not ship Kubernetes manifests, and nothing has run on a cluster: the
  application's side is built (decision 239) and the manifests are a spec only, as
  are the later steps of storage without MinIO (retiring the mc-based
  provisioning, a CI leg for the conformance suite, the boundary and exit
  questions). The restore tool has run on the bundled MinIO only.
- It did not build the `authz.denied` meter, and it left the one-visible-one-hidden
  merge residual, the console re-requesting an id that has gone, and the other
  `information_schema` probes (`egress_admin.py`, `egress_ledger.py`,
  `egress_routes.py`) as residuals.
- It did not make the Linux CPU-limit test for a watch pattern run, run the Postfix
  mail stamp filter on a Postfix, bring up the production stack with the new TLS and
  application image end to end, or run a pooled load test. Its limits are in docs/17.
- It leaves the owner's judgements in docs/17's Open section, and the Known
  residuals marked as decisions, as they were.
- It did not guard the database against a retraction stamp on a replaced claim (a migration), and the console
  cannot read or clear the note of a stale ACH row (docs/17).
- It did not change the row policy on `core.edge`, `core.assertion` and
  `core.evidence_link` to look at a tie's two ends (ACCESS-04). The routes gate the
  ends, and a policy that joins the node table on every read of a tie needs a migration
  and a measured cost on large cases; docs/17 holds the residual.
- It did not change the outbox from at-least-once (INTEGRITY-05): a notification the
  relay accepted stays pending if recording it fails, so the next drain sends it again.
  That is intended, and the receiver may see a duplicate; docs/17 lists it as an
  accepted cost.
- It did not weight the sign-in meters by the verifies an attempt costs, which needs the
  route to read the body before the meters do (docs/17), and it did not start the
  application services of the production stack after TRANSPORT-01: the four services it
  changed were brought up under Docker on Linux and their environments checked, and the
  application image was not built for that run.
- It did not build the shared `api_client` test fixture, which touches about a hundred
  test files and waits for a round of its own (docs/17, the shared `client` fixture).
  Nothing a user sees depends on it.

9534 tests (`def test_` functions). The whole suite runs in CI on every push, on a database built from nothing with every migration and with both runtime database roles present; its totals for this release are in the release notes.

### Upgrading from Beta 1.5c

Read this before `up`. An upgrade that skips a step either stops by name or, for the
mail stamp, records less.

```sh
git pull
sudo python3 scripts/internal_tls.py migrate
sudo python3 scripts/internal_tls.py check
sudo bash release/install.sh --production-secrets
sudo docker compose -p noctornal-prod -f infra/production/compose.yml down
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

- `internal_tls.py migrate` makes the CA and the three server certificates, and
  `--production-secrets` writes `NOCTORNAL_AUDIT_PEPPER`, adds `sslmode=verify-full`
  to every DSN naming `postgres` and rewrites a bundled `REDIS_URL` as `rediss://`.
  It keeps a backup of each file. Without the pepper the API refuses to start and
  names the variable. Add `-f infra/production/compose.acme.yml` to both compose
  commands under ACME. The `down` is needed because two networks are added and
  Caddy's address moves. Move `tls/ca/ca.key` off the host afterwards.
- `--build` is needed once even if nothing else changed: an image built before this
  round has no yara-x and keeps its tag.
- Run `alembic upgrade head` (the migration job does). A downgrade of 0133, 0134, 0141
  or 0147 may now refuse with a count.
- After restoring a backup, do not set `storage_version_id` to NULL as the schema
  owner any more. Run `scripts/restore_object_versions.py`, a dry run first
  (decision 240).
- Uploaded mail records no verdict until the stamp is deployed
  (`infra/production/mail-stamp`).
- The request pool is on in production by default. `NOCTORNAL_DB_POOL=off` restores a
  connection per request.
- `withheld` is gone from the connection log's answer; `seq` and the verify answer's
  `rows` can be null.
- Run the installer step before `up -d` this time too: it writes `redis.env` and `minio.env` and
  moves `NOCTORNAL_APP_DB_PASSWORD` into `postgres-init.env`, and Redis, MinIO and `minio-init`
  refuse to start without their file. A purge's dry run returns a keyed preview, which needs the
  pepper. Migration 0200 is data only and runs with the rest.
- On a development machine the installers write the pepper into `.env.local` and
  install pip from the hashed file; `psycopg-pool` joins the pinned set.

## Beta 1.5c: 2026-11-13

A console release on Beta 1.5b, still version 0.9.5. It changes how the console
looks and how much it says at first glance, and nothing else: no migration, no
setting and no change to the API. It has not been audited, and it is still not
lawful to operate against real material until docs/16 L1 to L5 are settled outside
this codebase. Legal review is required before any active case load.

- **The sociogram has a stage.** The flat black ground is a deep navy lit from the
  middle and drawn back to the darkest tone at its edges, with a lattice of faint
  dots that moves with pan and zoom. Each entity has a soft halo in its own hue
  behind a body lit from its upper left, labels sit on small rounded plates, and
  the selection glows. A view of up to 1,200 entities gets all of it and a larger
  one is drawn flat; on the development machine a frame paints in about 8 ms at
  1,200 entities, and at 3,000 drawn flat. What the marks mean has not moved: opacity is
  confidence, dashed is inferred, hollow is no exhibit, and the contrast floors are
  measured against the brightest point of the ground.
- **One row under the canvas.** The rows of legend, hints and keys are one row: the
  entity types, a **Key** button that opens every other mark and the size key, the
  count of what is drawn, and a **Shortcuts** button. How the view is cut is behind
  an **i** beside the count.
- **What a pane says once is behind an "i".** About sixty-five help lines sit behind
  a small **i** on the heading they explain, or a quiet **About this** where there
  is no heading. The **i** opens on hover or keyboard focus and stays open on a
  press; Esc, a scroll or a press elsewhere closes it, and a screen reader reads the
  words as the button's description. A warning, a refusal or a consequence is never
  folded, and a test fails if one is.
- **Smaller trims.** The Evidence upload is a disclosure, open by itself while the
  case has no exhibit. A retention rule's rationale and a failing blocker's pointer
  to the red box sit behind the row's **i**, and the Add link form no longer repeats
  its placeholders under the pickers.
- **The README screenshots and the manual's figures were re-shot**, the manual says
  where the key, the shortcuts and the **i** are, and the keyboard map figure shows
  the keyboard map; it showed the canvas before.

8446 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12895 and skipped 0.

### Upgrading from Beta 1.5b

Nothing to migrate and no setting to add. `git pull`, then restart the API through
`scripts/launch.*`, or on the production stack run
`sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build`.
The console's files are served with `Cache-Control: no-cache`, so the next page load
in the browser fetches the new ones.

## Beta 1.5b: 2026-10-30

A fix round on Beta 1.5, still version 0.9.5. It fixes the findings Beta 1.5 listed
as known and not fixed, and each has a test that fails without its fix. There is
one migration, 0184, and no setting changes. It has not been audited, and it is
still not lawful to operate against real material until docs/16 L1 to L5 are
settled outside this codebase. Legal review is required before any active case
load.

- **Case material keeps its compartments and its label** (0184). The request role
  could write an empty compartment list over an entity or a tie it was read into,
  and lower the label of a document, a selector, a sample, a message, a
  conversation, a contact block, a channel binding, a key acquisition, a capture,
  an e-mail, a call record or a dead letter, which then read at the case's level.
  A trigger on each refuses a compartment list that no longer holds the old one and
  a lower classification. Adding a compartment and raising a label stay open, and
  the schema owner and the system role are exempt, as for 0183. A test lists every
  table the request role can write a label on and fails for one that is neither
  guarded nor named as governed by another rule.
- **An out-of-schedule purge names only exhibits the caller may read.** A second
  person's approval no longer stands in for the caller's own clearance. An exhibit
  above the caller is refused with the answer an id outside the case gets, nothing
  is destroyed, and the approval is not spent.
- **The notice sent when a merge is reversed counts only the ties its owner may
  read**, as the merge notice does.
- **A third party's identifier is not the publisher's, however its label is
  spelled.** A guarantor or escrow word before the identifier needs no colon, an
  accented label is read as its plain letters, and a label ended by a fullwidth,
  small, vertical, ratio or modifier colon is a label.
- **The extension blocks of a GNU sparse header count against the archive's ratio
  and total**, as a long-name or pax body does, so a chain of them cannot inflate
  past the caps.
- **The egress preview** shows a bidirectional override as an escape in the line
  saying what the numbers were computed over and in the hypothesis warnings.
- **A test holds the role repair to the revisions.** `scripts/runtime_roles.py
  ensure` must name every revision after 0108 that exports grant SQL.

8434 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12883 and skipped 0.

### Upgrading from Beta 1.5

One revision, 0184, which adds a function and 26 triggers and writes no row. Stop the
API and, on a production stack, the jobs that run the application image, take the
usual backup, then:

```
git pull
```

A development install applies the revision the next time it starts through
`scripts/launch.*` or the installer, or by hand with `alembic upgrade head`. On the
production stack `sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build`
rebuilds the image and runs the migration job. The downgrade drops the triggers and the
function. Where the roles were created later than the migrations, `python
scripts/runtime_roles.py ensure` replays the grants. The release was installed on a
clean Ubuntu 24.04 machine from its zip, and a database holding the demo case at 0183
was taken to 0184 and back with its rows unchanged.

## Beta 1.5: 2026-10-29

The fifth revision of the beta, version 0.9.5. It closes the 18 findings of a code
review of the whole tree, each with a test that fails without the fix, and it
cleans the codebase: dated markers and session narration are gone from the source,
the console and the tests, the test files are named for what they prove, and seven
functions nothing called are removed. There is one migration, 0183, and no setting
changes. It has not been audited, and it is still not lawful to operate against
real material until docs/16 L1 to L5 are settled outside this codebase. Legal
review is required before any active case load.

- **A TOTP secret the key ring cannot open is a failed sign-in.** It used to answer
  503, which a person could not tell from an outage and which the lockout never
  counted. It now writes the audit reason `totp_secret_unopenable`, counts toward
  the lockout, and answers 401 at sign-in and 403 at a password change.
- **The request role cannot lower the label of an entity or a tie** (0183). A
  trigger on `core.node` and `core.edge` refuses a lower classification for any
  caller row security does not exempt; raising a label stays open, and the owner
  and the system role can still correct one filed too high. Before this, one
  statement as a teammate cleared to RED could rewrite a RED entity on an AMBER
  case down to AMBER, and every teammate cleared only to AMBER would then read it.
- **Records.** A report names the case's classification only when its header is
  included. A document purge writes one tombstone per outcome, and the answer to an
  out-of-schedule purge no longer names an exhibit above the person asking.
- **Collection.** A third party's label with lookalike letters or invisible marks
  in it is no longer taken for the publisher's own, and a long identifier that is
  only the start of a longer token no longer confirms a key.
- **The Lab.** The Received chain records the peer that connected and not the
  address a sender claimed in HELO. A zip entry that is a symbolic link but
  carries bytes is expanded for screening, and the header bodies of a tar entry
  (long names, extended attributes) count against the archive's expansion ratio.
- **Merges and corrections.** A merge notice counts only the ties its owner may
  read, and retracting a correction does not put a real name back.
- **The console.** The bearer token is dropped from the page once the session
  cookie pair has landed, a malformed sign-in fragment is erased before it is
  decoded and refused, the sign-in question is kept to one line, and the egress
  preview shows a bidirectional override as an escape and not as reordered text.
- **A role repair keeps the vocabulary read-only.** `scripts/runtime_roles.py
  ensure` replays 0172's grants after its blanket grant, so a repair no longer
  hands the request role write access to the vocabulary tables.

Known and not fixed: the notice sent when a merge is reversed counts ties the same
way the merge notice used to; compartments may be stripped by the request role the
way a classification could; a member holding `retention.purge` can still destroy an
exhibit above their own clearance with an approver who is cleared for it; a
contact block's guarantor word without a colon, an accented label and a fullwidth
colon are not read; the sparse-header loop of a tar entry is not counted; and two
lines of the egress preview (the computed-over line and a hypothesis's warnings)
do not yet go through the visible-text escape.

8420 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12854 and skipped 0.

### Upgrading from Beta 1.4

One revision, 0183, which adds two triggers and a function and writes no row. Stop
the API and, on a production stack, the jobs that run the application image, take
the usual backup, then:

```
git pull
```

A development install applies the revision the next time it starts through
`scripts/launch.*` or the installer, or by hand with `alembic upgrade head`. On the
production stack `sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build`
rebuilds the image (tag `noctornal-api:0.9.5`) and runs the migration job. The
downgrade drops the triggers and the function. Where the roles were created later
than the migrations, `python scripts/runtime_roles.py ensure` replays the grants.

## Beta 1.4: 2026-10-21

The fourth revision of the beta, version 0.9.4. It makes the console quiet and the
manual a book. Every pane used to open on a paragraph about itself, and the
console as a whole read like a product explaining itself to a stranger. The
explanations are off the screen now, and what they said is written up in a
manual that has grown into five parts and thirteen appendices, with a PDF beside
it. There is no migration (Alembic stays at 0182) and no setting changes. It has
not been audited, and it is still not lawful to operate against real material
until docs/16 L1 to L5 are settled outside this codebase. Legal review is
required before any active case load.

- **The console opens on its work.** A pane has its title, its controls and, where
  a format or a consequence is not obvious, one short hint; an empty state is one
  line that says what to do. About 60 percent of the prose a person reads in the
  panes is gone from the screen (measured on the showcase case, every pane and
  sub-tab, before and after, counting what is visible when a pane opens). Analysis no longer carries the paragraphs on
  rank and percentile, on reading a trend, on what Fragmentation (F) is, or on how
  a venue is projected; Feeds no longer explains the dedup, the redaction, the
  watch semantics or the persona lifecycle above the lists they describe; the
  Lab's Handling tab is a list of nine rules; the Records pane no longer argues for
  break-glass above the form that invokes it; and the sign-in, the case dialogs and
  the Add forms lost the sentences that explained the form to somebody who was
  looking at it.
- **Text a service wrote is cut to its first sentence where it is shown.** The
  API still sends all of it. Role descriptions, a triage rationale, a retention
  rule's why, the readiness checks' evidence and actions and the Lab's origin line
  now show the first sentence, or one line, and the rest opens on request.
- **What a person needs once, and not every visit, opens on request.** A new
  disclosure, **More**, carries it: *How the ranking works* (ACH), *How these are
  chosen* (the broker leads), *How the positions were found* and *What these roles
  can and cannot say* (Roles, Regular roles), *Why this was proposed* (Triage),
  *What this delivers* (the inbox's channel preferences), and **Details** on every
  readiness check, which opens what it found and what to do about it.
- **What protects somebody stays on screen, in a sentence.** The legal notice and
  the reasons a download or an upload is refused, the destruction and legal-hold
  warnings, the break-glass consequence line, the notices that keep a number from
  being misread (a run the graph has changed since, an approximate run, a role
  that is a hypothesis and not an attribution), the blocking banner with
  everything it refuses, and the canvas key legend, which is a control legend
  and not a description. A test that guarded a sentence for a reason, and found
  it gone, put the sentence back (the trend's "does not appear here at all", the
  Received chain's trust boundary, a duplicate being a resend and not a second
  source, that rows you may not see in the egress log are counted and not shown,
  and where a recovery code comes from). The rule is written down in
  `docs/06-interface.md`, next to the rule for words.
- **The manual is a book, and it is a PDF.** `release/MANUAL.md` is now Parts I to
  V: getting started, the ideas you need (claims and grades, handles and people,
  handling, views and time, retention, who may do what), one chapter per pane with
  its controls and its refusals, the operator's chapters, and thirteen appendices.
  The roles and permissions, the entity, relationship and selector types, the
  notification kinds and the 46 readiness checks are generated from the
  deployment's own tables and code, so they match the software. It has 40
  screenshots (the README's sixteen and twenty-four taken for the manual) and a
  worked first case. `release/NocTORnal-Manual.pdf` is the same book, 108
  pages, with a contents page, bookmarks and captioned figures.
  Every explanation the console lost is in it, where it belongs.
- **The README's sixteen screenshots are re-shot** on the quiet console.
- **A few server messages are shorter.** The ACH warnings, the retention page's two
  notices and the analysis caveat for non-actor vertices with no ties say the
  fact and the action. They are the API's own text, so anything that matches on
  them must follow; the tests that did are updated.

8377 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12792 and skipped 0.

### Upgrading from Beta 1.3

Nothing is migrated, backed up or reconfigured, and no setting is new:

```
git pull
```

then restart the API (and, on the production stack, `sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build`). The PDF is in `release/`.

## Beta 1.3: 2026-10-12

The third revision of the beta, version 0.9.3. It comes from installing the
production stack on a clean Ubuntu 24.04 machine as an ordinary user, following
`infra/production/README.md` step by step, and then rebooting that machine. Two
things were defects in the software and are fixed; the rest were the
instructions, which can now be followed as written. The console also has a new
default theme, Charcoal, which changes how it looks and nothing it does. There
is no migration (Alembic stays at 0182) and no setting changes. It has not been
audited, and it is still not lawful to operate against real material until
docs/16 L1 to L5 are settled outside this codebase. Legal review is required
before any active case load.

- **The production stack comes back by itself after a host reboot.** Caddy and
  the egress proxy hold fixed addresses on the internal network (`.10` and
  `.11`), inside the range Docker deals the other containers' addresses from. A
  reboot starts every service at once and in no order, so two containers without
  a fixed address could be dealt those two first. Caddy and the proxy then
  failed with `Address already in use` and stayed down: the console did not
  answer, and `up -d` alone could not bring it back, because the two containers
  that had taken the addresses were still running. The network now deals only
  from its upper half (`ip_range 172.31.243.128/25`, the gateway kept at `.1`),
  and a test holds the fixed addresses outside that range. This was so in Beta
  1.1 and Beta 1.2 on the production stack; the development stack is not
  affected.
- **A declared policy is no longer listed as a blocking failure on the
  production stack.** The four blocking readiness checks also run on the
  caller's own database connection: the console's access badge (`GET
  /admin/access`) asks them, and so do the routes that refuse a manual
  collection poll or an attended persona act while one fails. On the production
  stack that connection is the request role. `prohibited_content_policy` reads
  the screening state, and the screening state counted samples from a column
  sealed against that role since 0180 (Beta 1.1). The role was refused, the
  check was counted as failed, the badge listed the policy as blocking with the
  declaration set, and a poll was refused with a 409 naming it. The register
  itself (Administration, Readiness) was right throughout, because it runs that
  check on a system connection. The screening state now reads the generated
  column the other readers use, a pure test keeps the sealed column out of its
  SQL, and two tests read it as the request role, which development and the test
  suite did not do: there the request connection is the owner.
- **The production README can be followed as written, by an ordinary user with
  `sudo`.** It said `sudo ./release/install.sh --production-secrets`, which
  answers `command not found` to anyone who unzipped the release, because a zip
  carries no execute bit; every instruction, refusal message and template now
  says `sudo bash release/install.sh`. The env files are root's and mode 600,
  which `docker compose` cannot read as another user, so every compose command
  carries `sudo`. The first `docker compose run` made `infra/production/tls` as
  root, which left step 3 unable to write the certificate into it; step 1 now
  makes the directory first. A production API, the sample origin and the
  collector refuse to start while the two legal declarations are the template's
  placeholders, which the README and the template now say (they said only that
  sample ingest was refused). The secrets step's closing lines name the egress
  files, the collector key and the certificate it does not write, its exit
  status is described as it is, and `create-user` on the production stack prints
  the console's address and no `.venv` command.
- **The console's default theme is Charcoal.** It replaces the wine-toned
  "Mulberry Nocturne" with five neutral grounds, off-white text in three tiers
  and a teal accent, taken from a supplied palette. Every colour still lives in
  `theme.css`, and the theme contract's rules hold for the new values: the text
  tiers, the three tie signs, the node hues under colour-blindness simulation,
  and every mark on the canvas's worst ground. The supplied palette was adjusted
  in three places to meet them: its lowest text tier is lifted to clear 4.5:1 on
  the ground, and the person violet and the finance gold stay the console's own,
  because the supplied ones fall inside the colour-blindness floor against the
  persona and group hues. Nothing the console shows or does changes, and the
  README's sixteen screenshots are re-shot in the new theme.

8377 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12791 and skipped 0.

On a clean Ubuntu 24.04 machine the one-command install had the console
answering 78 seconds after the install command, with a sign-in accepted at 81
seconds. The production stack, set up from the production README as an ordinary
user, was healthy 57 seconds after `up -d --build` began (the image takes 51
seconds to build first), and after a reboot of the machine the console answered
28 seconds after boot, twice in a row, with nobody typing.

### Upgrading from Beta 1.2

Nothing is migrated, backed up or reconfigured that Beta 1.2 did not already
need, and no setting is new. The production network gains an address range, and
Docker cannot change a network while containers are using it, so take the stack
down and up once; `down` keeps the data volumes:

```
git pull
sudo docker compose -p noctornal-prod -f infra/production/compose.yml down
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

The console is down for about twenty seconds. Do not skip the `down`: a plain
`up -d --build` recreates the network under the containers that stay running,
the new containers cannot resolve the database's name, `migrate` exits 1 and the
stack is left half started; `down`, then `up -d --build`, puts it right. A
deployment on Beta 1.1 takes the same steps, and one still on Beta 1 takes
"Upgrading from Beta 1" under Beta 1.1 first. A development install needs
nothing beyond the new files and a restart.

## Beta 1.2: 2026-10-11

The second revision of the beta, version 0.9.2. It applies the findings of an
outside code review of the Beta 1.1 source that had a fix in the software. It
changes nothing an analyst or an operator sees: there is no migration (Alembic
stays at 0182), no setting, no route and no new service. It has not been
audited, and it is still not lawful to operate against real material until
docs/16 L1 to L5 are settled outside this codebase. Legal review is required
before any active case load.

- **`urllib3` 2.7.0 to 2.8.0.** 2.7.0 carries PYSEC-2026-4175, 4176 and 4177: a
  TLS setting for an HTTPS proxy that may be ignored or overridden, an endless
  loop on chunked deflate streaming, and a chunk-size line read into memory
  without a bound. The object store client and the readiness probe use it.
  `constraints.txt` pins 2.8.0, and `test_the_installed_stack_is_the_pinned_stack`
  holds an environment to it.
- **Ten guards on SQL text are explicit refusals.** The checks that decide which
  table, column, alias or lock mode reaches an f-string query (the claim and
  evidence backing queries, the element lookups in the graph routes, the
  compartment lifecycle's lock) were `assert` statements, which Python removes
  under `-O`. Each is now an `if` that raises `ValueError`. Every caller passes
  a literal, so no request behaves differently.
- **Five identification digests declare it.** The MD5 and SHA-1 that look up a
  sample in the malware feeds, name a PE rich header and build a WKD address
  pass `usedforsecurity=False`, so an OpenSSL build in FIPS mode does not refuse
  them.
- **CI's token is read-only** (`permissions: contents: read`), and a test's
  parametrize ids no longer differ per worker, so the suite runs under
  `pytest -n`.

8365 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12778 and skipped 0.

### Upgrading from Beta 1.1

Nothing is migrated, backed up or reconfigured that Beta 1.1 did not already
need. On a production stack `docker compose ... up -d --build` rebuilds the
application image (tag `noctornal-api:0.9.2`) on the new pin and restarts the
services. A development install runs
`python -m pip install -c constraints.txt -e packages/ontology -e apps/api`
again, so its environment is the pinned one. A deployment still on Beta 1 takes
"Upgrading from Beta 1" under Beta 1.1 first.

## Beta 1.1: 2026-10-08

The first revision of the beta, version 0.9.1. It closes the known residuals of
Beta 1 that had a fix in the software, apart from filtering who holds which role
on which case and the last unpinned inputs, which stay in docs/17, and it puts
two things in the console that an analyst could not do from it: place and lift
a legal hold on an exhibit or a case, and add a watch to a case. It has not been
audited, and it is still not lawful to operate against real material until
docs/16 L1 to L5 are settled outside this codebase. Legal review is required
before any active case load.

The request role is narrower again. It reads no session's token hash or binding,
no break-glass justification and no sealed column outside the accounts table, it
writes none of the configuration tables, and it updates only the exhibit and
case columns its routes write (Alembic 0174 to 0182). A request connection
carries a statement timeout, and the ego network and the path search are built
outward from the entity, so an entity anywhere in a case has an answer. The
sweep that destroys what no case governs now covers dead letters and the ingest
records attached to no case, a report's release is judged against the
destination's configured ceiling, a hold's answer says what a purge destroyed
while it waited, and an upload is bounded at the proxy and in memory. The owner
answered four questions the register had open: compartmented sources keep being
polled, a sample download is not an egress, dead letters join the sweep, and a
retirement over a tie the caller cannot see reads like any other refusal under
NONE. The decisions this release took are docs/00 202 to 228.

Beta 1 stands at Alembic 0173, so an upgrade applies nine revisions, 0174 to
0182. None refuses to run and none changes a value anyone entered; one (0180)
rewrites two tables once to add a generated column to each. The readiness
register grows from 45 checks to 46, the new one not blocking. The steps an
existing deployment takes are the next subsection.

8365 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12778 and skipped 0.

On a clean Ubuntu 24.04 machine the install took 6 minutes 45 seconds from the
install command to the first sign-in, the console answered at 6 minutes 1
second, and the readiness register showed 46 checks.

### Upgrading from Beta 1

The nine revisions below are the whole upgrade. Each commits on its own and has
a downgrade, which puts the privileges, the policy and the functions back as
Beta 1 had them and drops what 0175 and 0180 added. To go from Alpha 7a straight
to Beta 1.1, take the steps under "Upgrading from Alpha 7a" first: the revisions
run in one chain, 0125 to 0182.

**1. Stop what writes, and start the new code after the migrations.** Stop the
API, the sample origin and, on a production stack, every job that runs the
application image (`cron`, `lab-triage`, `lab-cron`, `embed-pass` and
`collector`); in development stop `scripts/launch.*`. Beta 1's routes write the
configuration tables and the exhibit and case columns that 0178, 0179 and 0182
take from the request role, and Beta 1.1's code calls functions that 0177, 0180
and 0181 create, so neither version runs against the other's schema. Three
revisions take an exclusive lock for as long as they need it: 0175 on
`lab.sample_access` and 0176 on `audit.event`, each for a change that touches
no row, and 0180 on `collect.collection_account` and `lab.sample` while it
rewrites each to add a generated column.

**2. Back up.** The database (`pg_dump -Fc`), the evidence and raw buckets and
every env file beside the compose file, as `infra/production/README.md`,
Day-to-day, says. This release adds nothing to what is backed up.

**3. The runtime roles.** No role is new. Six revisions narrow the two that
exist: 0175 takes the Lab custody ledger's sequence from both, and for
`noctornal_app` alone 0177 takes the session and break-glass columns, 0178 the
exhibit and case columns it may update and the tables it may delete from, 0179
and 0182 the writes on the configuration tables and on a person's delivery
settings, and 0180 the sealed columns outside the accounts table. Each is a
no-op for a role that does not exist, so a cluster whose roles are created later
runs `python scripts/runtime_roles.py ensure` afterwards, which replays every
grant and revoke in chain order, these included. Do not run
`release/alpha6-upgrade/app-role-grants.sql` on an upgraded database: its
blanket grant hands back what 0175 and 0177 to 0182 took away. `noctornal_egress`
is unchanged, and `noctornal_worker` loses only the Lab custody ledger's
sequence.

**4. Apply the migrations.** `alembic upgrade head` from the repository root, as
the schema owner (production: `docker compose ... up -d --build`, whose
`migrate` service runs `scripts/migrate_job.py`). What each revision does to an
existing deployment:

| Revision | What it does | Held until it commits | Notes |
|---|---|---|---|
| 0174 | `iam.rls_actor()` binds a connection to a session only inside the session's 30-minute idle window as well as before its absolute expiry | nothing | the ticket branch is unchanged |
| 0175 | The Lab custody ledger's id is drawn by a trigger of the table's owner, the column default goes, and both runtime roles lose USAGE and SELECT on its sequence | ACCESS EXCLUSIVE on `lab.sample_access`, briefly | a row written with the trigger stood down names its own number |
| 0176 | The request role appends a state-bearing audit row only naming a case it may read, or case-less as an `ingest` row under a global `ingest.manage`; every other row appends as before | ACCESS EXCLUSIVE on `audit.event`, briefly | replaces one policy |
| 0177 | The request role reads no session token hash, binding hash, address or client and no break-glass justification; `iam.session_by_token` and `iam.break_glass_justification` answer for the legitimate readers | none on tables | |
| 0178 | The request role updates only `storage_version_id` on an exhibit and ten columns of a case, and deletes from no policied table but four | none on tables | the system role keeps what it held |
| 0179 | Fifteen configuration tables are read-only to the request role; `ingest.api_key_used` stamps a key's use for a caller that holds the key's secret | none on tables | |
| 0180 | The request role reads no sealed column outside the accounts table; two generated columns say whether a persona's credential and a sample's data key are held; five definer functions read a provider's key and a sample's key and spend the download tickets | **ACCESS EXCLUSIVE on `collect.collection_account` and `lab.sample` while each is rewritten** | the only revision that rewrites a table |
| 0181 | `notify.enqueue` answers a request-role caller only for the seven notices a request raises, as itself, in the product's templates, about a case it may act on | nothing | |
| 0182 | A person's delivery settings (`notify.preference`) are read-only to the request role | none on tables | |

**5. Settings.** One is new, and three act where they did not.

| Setting | Where | What it means |
|---|---|---|
| `NOCTORNAL_REQUEST_STATEMENT_TIMEOUT` | API | New. 120 seconds unless set: the longest one database statement of a web request may run before the database cancels it and the request answers 504 with a reference. A whole number from 5 to 3600; anything else, 0 included, reads as 120. The system connections, the jobs and the migrations are not bounded |
| `NOCTORNAL_TRUSTED_PROXY_HOPS` | `secrets.env` | Unchanged, and now reported: unset or below 1 in production fails the readiness row `proxy_hops_declared`. `secrets.env.example` sets 1 |
| `NOCTORNAL_SMTP_CEILING`, `NOCTORNAL_WEBHOOK_CEILING`, `NOCTORNAL_JIRA_CEILING` | API, cron | Unchanged for deliveries, and now also the ceiling a report's release is judged against, the lower of this and the one typed. A release that was allowed because only the typed ceiling was read can be refused now |
| `NOCTORNAL_MAX_EVIDENCE_BYTES`, `NOCTORNAL_MAX_SAMPLE_BYTES` | `secrets.env` | Unchanged: 256 MiB each unless declared otherwise (a production start needs the evidence cap declared, and `secrets.env.example` sets it to 256 MiB). Each is now also bounded in front by the Caddyfile's `request_body max_size` and behind by the API's `/tmp`: raise all three together (`infra/production/README.md`, Upload sizes) |

The Configuration table in `release/INSTALL.md` lists these and the other
settings the code reads, with their defaults.

**6. The production stack.** No service and no env file is new. `up -d --build`
applies all of this:

- The API's `/tmp` is a 1 GiB tmpfs and the sample origin's a 64 MiB one
  (`noexec`, `nosuid`, `nodev`). It is memory and not disk: a spooled upload
  counts against it while it is held, and a full `/tmp` fails the upload that
  found it full and nobody else's.
- Caddy refuses a body over 256 MiB on the five routes that take a multipart file
  (an exhibit, a sample, an e-mail exhibit, a YARA rule set version and a hash
  list), with a 413 problem that names the Caddyfile setting. If you raised
  either size cap above 256 MiB, raise that limit, which is written in MiB, and
  `/tmp` with it.
- Caddy compresses `/ui` with gzip or zstd and nothing else, and takes the
  `Server` header off every answer on both hostnames.
- `minio-init` defaults the three buckets to `noctornal-evidence`,
  `noctornal-raw` and `noctornal-samples` when `secrets.env` leaves one out, and
  an empty value counts as unset.
- MinIO and `mc` are pinned by digests the registry serves. Beta 1's production
  compose file pinned both by digests that `ghcr.io` does not serve (they were
  quay's manifest digests, copied from a local store where the image had been
  re-tagged for ghcr), so `docker compose up` on a host that had not pulled
  them failed at MinIO. The development compose file's new pins of the same two
  had the same fault, and the installer, which starts that stack, would have
  failed on them. Both files now pin:

  ```
  ghcr.io/dboudreau00/minio:RELEASE.2025-04-22T22-12-26Z@sha256:3f97c5651cb6662b880c787a232b6b34fec8d8922e08d6617b25d241a21164bb
  ghcr.io/dboudreau00/mc:RELEASE.2025-08-13T08-35-41Z@sha256:eb4ea9884b77704230e2423e9004d2fa738dc272876b9cc41a297d29443b8780
  ```

  A production deployment that pinned the old digests pulls the new ones on its
  next `up`. CI has a new job, Pinned images resolve, that asks each registry
  about every image pinned in both compose files and the Dockerfile.
- The development compose file's five images are pinned by digest
  (`tag@sha256:...`), so the first `docker compose up` of the development stack
  recreates its containers.

**7. YARA sources.** `yara/sources.json` ships with no pin on any of its nine
sources, and `scripts/yara_db.py fetch` refuses an unpinned source. Run
`fetch --update` once, read the rules it pulled, and put the commits it printed
on the entries; after that `fetch` pulls exactly those commits
(`yara/README.md`). `import` still never activates a rule set.

**8. The lab-triage loop.** `scripts/lab_triage.py` exits 1, printing
`refused:`, when no prohibited-content policy is declared (docs/16 L1), where it
exited 0. The production `lab-triage` service runs it in a loop and logs
`lab_triage exit=<code>` on every pass, so a deployment that has not declared the
policy logs `exit=1` on every pass until it does. The pass did nothing before
either; it now says so in its exit code.

**9. Read the readiness register.** It has 46 checks. The new one,
`proxy_hops_declared`, is not blocking: in production it fails when
`NOCTORNAL_TRUSTED_PROXY_HOPS` is unset or below 1 and says what that costs
(`infra/production/README.md`, The readiness register).
`retention_sweep_current` now counts dead letters and ingest records attached to
no case as well as collected documents, so a deployment with any of them more
than seven days past their clock fails it until the sweep has run:
`python scripts/retention_sweep.py` shows what a sweep would destroy, and
`--apply` needs the declared authority and a named account, as before.

**10. What a client or a monitor can see change.**

- A refusal is stored with outcome DENIED (AUTHZ_DENIED, AUTH_SESSION_REJECTED,
  RLS_BINDING_FAILED, SESSION_BINDING_REFUSED, CASE_SHARE_REFUSED, and the
  sign-in, PII-reveal and persona-script refusals). Rows written before the
  upgrade keep SUCCESS, because the log is append-only: find refusals by action
  and not by outcome.
- `POST /ingest/batches/{id}/parse` takes no case. A request that sends
  `case_id` gets a 400 that names the attach route, where it always got a 403.
- `GET /admin/embeddings/gaps` also needs the global `collection.read`; without
  it the refusal is the gate's 403 and writes an AUTHZ_DENIED row.
- A request whose statement runs past the timeout answers a 504 problem with a
  reference, and a path search that stops at 5,000 entities answers 422, never
  "not connected".
- The live socket closes 1013 when it cannot register its LISTEN, and answers
  ready only after it has.
- An upload with an unknown classification is a 400 naming the valid ones, and
  a store that does not answer is a 503 with Retry-After.
- Granting LIAISON to an account that already holds a live LIAISON assignment on
  another case is refused (a 400). An account that already held two such
  assignments cannot have either extended until one is revoked.

### What changed, by area

By area, in plain words:

- **Access control and row-level security.** A connection binds to a session only
  inside its 30-minute idle window (0174), where it had checked the absolute
  expiry alone. The request role reads no session's token hash, binding, address
  or client and no break-glass justification (0177): a session is validated
  through `iam.session_by_token`, and a justification is read through
  `iam.break_glass_justification` by the grant's holder and by
  `break_glass.review`. It reads no persona credential or session, ingest key
  HMAC, provider key, ticket hash or sample data key (0180): the API reads
  generated columns for whether one is held and definer functions for a
  provider's key, a sample's key and the two ticket spends. It writes none of
  the configuration tables (egress, sources, personas, collection authorities,
  retention rules, embedding indexes, ingest keys, lookup providers, the Jira
  destination, screening lists) and not a person's delivery settings (0179,
  0182): the routes write them on a system connection after the same gate,
  step-up and audit, and an ingest key's use is stamped by a definer that is
  handed the key's secret. It updates only `storage_version_id` on an exhibit and
  ten columns of a case, and deletes from no policied table but four (0178), so
  holds, purges, exhibit retention dates and WORM locks are the system role's
  alone. Neither runtime role holds the Lab custody ledger's sequence (0175), so
  `last_value` no longer reads the ledger's volume. A state-bearing audit row
  must name a case the writer may read (0176), and a request raises only the
  seven notices it raises, as itself and in the product's own words (0181).
- **Sharing, refusals and identities.** Granting LIAISON to an account that
  already holds a live LIAISON assignment on another case is refused, under a
  lock per account so two simultaneous grants meet; a re-grant on the same case
  still moves the end date, and a share by address is refused without saying
  why. Every refusal the gate and the sign-in routes record is stored with
  outcome DENIED, where it was SUCCESS. The embeddings gaps list asks for
  `collection.read` inside the gate, so its refusal writes an AUTHZ_DENIED row,
  and the graph service refuses a `real_name` on an IDENTITY at creation and at
  correction, whatever its case, separators or width.
- **Graph.** Retiring an entity over a tie the caller cannot see is refused whole
  under every setting, and under NONE the refusal reads like any other, naming
  no tie, clearance or compartment; the live-merge guard answers in the same
  words.
- **Evidence, retention and reports.** An exhibit's card has Place and Lift the
  legal hold, and the case header a Hold button and dialog, each asking for a
  written reason and a sign-in from the last 15 minutes and offered only where
  the register or the case record says `may_hold`; a LEGAL HOLD chip shows to
  every reader. The hold's answer and audit row say what a purge or a sample
  rejection destroyed while the hold waited, and a hold or lift row names the
  exhibit or the case. A real purge answers over what the caller may see, as the
  dry run does, and the tombstone still totals everything destroyed. A report
  states its entities, relationships, exhibits and the hypothesis matrix's
  evidence as the number under COUNT, as some under PRESENCE and not at all under
  NONE. A release is judged against the lower of the typed ceiling and the one
  configured for SMTP, a webhook or Jira, and an unreadable value refuses. A
  lift, a dry run and a real purge each have a meter, spent after the global
  gate, so a stale sign-in spends none. An upload's refusals are exact: a 400 for
  an unknown classification, a store pool that gives up in seconds and a 503 with
  Retry-After for a store that does not answer. The sweep covers dead letters and
  ingest records attached to no case under the same declared authority and named
  account, and nothing schedules it.
- **Sessions, HTTP and the console.** A request carrying a junk credential cannot
  write more than the API's 1 GiB tmpfs holds, and Caddy refuses a body over
  256 MiB on the five multipart routes. The live socket answers ready only after
  its LISTEN is registered. Caddy compresses the console, so its three files go
  out as 0.67 MiB where 2.27 MiB went. The case list no longer scrolls sideways at
  a phone width, a pane chosen while a case opens is kept, and the ingest parse
  route takes no case.
- **Egress, notifications and collection.** The outbox drain judges a notice at
  the labels its element has now (the exhibit of an integrity alarm, the entities
  of a merge, the sample of a detonation, a feed record), and revokes a delivery
  whose recipient no longer dominates them. A MISP answer's TLP floor is read from
  every attribute it carries, and a shape the adapter does not read is unreadable
  and labelled RED, never answered with no floor. The egress proxy's SIGTERM
  closes every tunnel, waits up to 5 seconds for each to write its CLOSE row, and
  then cancels what is left; the pinned client refuses a TLS context that does
  not verify the certificate against the host name. A collection pass marks the
  runs an earlier pass left RUNNING as FAILED with the class Interrupted. Marking
  a chat as a member chat takes the persona's lock first, a stopped persona is
  sealed nothing, and a lookup's answer is stored with every live secret removed.
  The Feeds pane's Collected tab lists a case's watches and adds one, and
  `POST` and `GET /cases/{case_id}/collection/watches` do the same: a collection
  manager who is assigned to the case chooses a source they can see, names the
  watch, and gives keywords, selectors and patterns (a Telegram chat by its typed
  id), and the audit row records the counts of the terms and never the terms.
  The form is shown only to an account that holds the Collection manager role
  and is assigned to the case, so the account the installer creates does not see
  it until an administrator grants the role (Admin, Accounts).
- **The Lab and the isolated worker.** An archive tree's count is read and its
  members stored under an advisory lock, a zip's directory is counted by walking
  it and not by the end record's claim, and a child's answer that is nested too
  deeply or carries NaN is a bad answer. A sample the isolated worker refuses for
  its size ends SKIPPED and is not queued again. The single-exit test scans
  `scripts/`. `yara_db.py fetch` pulls the commit a source pins and refuses an
  unpinned one. The egress proxy refuses to start on a database role that is the
  worker's or the application's, or in production a superuser or one that
  bypasses row security; `lab_triage.py` exits 1 when no policy is declared.
- **Deployment, installers and backups.** The readiness register reports a missing
  proxy hop count in production. `minio-init` defaults the bucket names the code
  defaults. Both installers find the database volume by Compose's label as well
  as its documented name, and an engine that does not answer is "unknown", never
  "new". Caddy takes the `Server` header off every answer. The development compose
  file's images and the CI actions are pinned, MinIO and `mc` by digests the
  registry serves, and CI checks that each pinned image resolves.
- **Load and performance.** A request connection carries a statement timeout.
  On a copy of the 101,000-entity case the slowest request statement took 1.4
  seconds alone and 20.8 with fifty users, so the 120-second default is about 5.8
  times the worst: no request in the load plan answered 504 at the default, and
  with the limit at 5 seconds 82 requests answered a clean 504, and none of them
  a 500. The ego network is built outward from the entity and the path from both
  ends until they meet, so an entity anywhere in the case has an answer (114 of
  120 sampled ego requests on that case had answered 404), and each stops at
  5,000 entities. The evidence register counts what each exhibit backs for its
  page's rows only: a register request on the 15,300-exhibit case went from 5.8
  to 0.8 seconds cold, with identical pages.
- **Tests and code structure.** `config.is_production()` is the one reader of
  `NOCTORNAL_ENV` and `security.access.TLP_NAMES` the one order of the five
  levels. The Telegram readiness, screening readiness and ledger-anchor suites
  run in one rolled-back transaction, so none skips; every logger of ours is
  `noctornal.<name>`.
- **Four questions answered.** The owner decided on 2026-10-08 that a compartmented
  collection source keeps being polled and the collection ceiling stays
  label-only, that a sample download is not an egress and the one-shot ticket
  stands, that dead letters and ingest records attached to no case join the
  sweep, and that a retirement over a tie the caller cannot see reads like any
  other refusal under NONE (docs/00 202 to 205; docs/17, Decisions the owner took).

### Known and not fixed

docs/17, "Known residuals at Beta 1.1", lists each with its area and what would
close it; the material ones, in plain words:

- **The request role still reads who works which case, and still writes a few
  tables.** `iam.case_assignment` stays readable to it: 31 code paths read that
  table, some on connections bound to nobody, and a row policy would silently
  empty them, so each needs a definer function first. It still writes the
  collector's heartbeat, so a forged heartbeat could turn the readiness row
  `collector_split` green, and the queues `core.embedding_pending`,
  `lab.yara_compile_job` and `ingest.batch`, and through SQL it can change a
  case's retention date and governance text without the route's audit row. No
  application route does any of this.
- **A watch cannot be stopped or edited.** A collection manager who is assigned
  to the case makes one, and no route or control stops or edits it afterwards.
- **Two steps follow the upgrade.** YARA sources ship with no pin, so `fetch`
  refuses until an operator pins them, and the lab-triage loop logs `exit=1` on
  every pass until the prohibited-content policy is declared.
- **An account that held two live LIAISON assignments before the upgrade** cannot
  have either extended until one is revoked.
- **Judgements the owner has not taken.** How a co-participation weight divides,
  whether a case's closure should look for a conversation nobody on the team can
  minimise, whether a missing id should cost the same as a hidden one, whether
  the lab keeps a copy per label set (lab-6), and whether lifting a hold takes two
  people.
- **Unpinned inputs.** The CI workflow's own containers, pip and gnupg are pulled
  by tag.
- **Credentials a pattern cannot find.** A secret in a URL path with no
  separator, a `?l=` or `?hash=` value, and a bare `alice:pass@host` are not
  recognised, and claim rationales written before 0137 keep a credential they
  copied.
- **The backup does not carry exhibit version ids**, and a restore needs the
  runtime roles first (above). The audit chain's tail anchor is the operator's
  to record.
- **Not audited.** No third party has audited any of it.
- **Deliberate absences.** WebAuthn (password and TOTP today) and the object
  stores reached outside the egress routes (F41).

Legal review is required before any active case load. docs/16 L1 to L5 are
still open, and nothing in this release settles them.

## Beta 1: 2026-10-07

The first beta. It is a usable product: one command installs it on Linux,
macOS or Windows (a wizard of eight numbered steps, the first of which only
looks at the machine), `release/START-HERE.md` is the one page to follow, and
the console walks a new user through a first sign-in. It is fit for other
people to try on synthetic or published, non-personal data. It has not been
audited, and it is still not lawful to operate against real material until
docs/16 L1 to L5 are settled outside this codebase. Legal review is required
before any active case load.

It carries everything built since Alpha 7a. There was no Alpha 8 release: the
section that stood here for it was a draft of the part of the build that had
merged when work stopped on 2026-10-03, and what that draft listed as not in
it was built afterwards and is in this release. Row-level security now stands
behind the access gate on every case table, 82 in all and none deferred
(F51). The persona vault is split into a collector process that alone holds
the persona key (docs/00 decision 174), hostile bytes are parsed in an
isolated worker with no secrets and no network (F42), the schema owner's
password is out of the runtime services (F52), and the rate limiter's Redis
runs under an ACL. The audit and custody chains append under their lock, the
database refuses a forged or rewritten claim, and REGE, archive expansion,
the authenticated forum path and compartments on collection sources are
built. An adversarial review on 2026-10-03 kept 82 findings, 16 of them high.
Every one is fixed or stated as a residual in docs/17, an independent
re-verification re-ran each against the merged code, and nine release
reviews then exercised install, analyst workflows, load, authorization,
evidence and egress, collection and the Lab, the upgrade from Alpha 7a,
the production deployment and code quality. The decisions this release took
are docs/00 152 to 201.

Alpha 7a stands at Alembic 0124, so an upgrade applies 49 revisions, 0125 to
0173. Several change existing data, one holds an exclusive lock on the
selector table for about 24 seconds per 300,000 rows, and three refuse to run
over data they cannot take. The readiness register grows from 43 checks to
45, none of the new ones blocking. The steps an existing deployment takes are
the next subsection.

7967 tests (`def test_` functions). The whole suite, run on a database built from nothing with every migration and with both runtime database roles present, passed 12073 and skipped 51.

### Upgrading from Alpha 7a

The measurements below were made on a database built by the Alpha 7a code
itself and then upgraded: 10 cases, 275 entities, 737 ties, 1,015 claims,
6,147 audit rows and 1,210 custody rows, with a copy of the same estate
enlarged to 300,275 entities, 600,729 ties, 901,007 claims, 300,108 selector
rows, 906,147 audit rows and 1.4 GB. Every revision commits on its own. On
the first estate the whole upgrade took 0.53 seconds (about 2 seconds with
the process start), and on the large copy 46.6 seconds (about 55 seconds).
Three revisions are 89% of that: 0134, 0137 and 0168. The host was shared
with other work, so read every figure as within a factor of two. 0172 and
0173 were written after these runs and are not in them: 0172 only revokes
privileges, and 0173 builds four indexes inside the migration, which took
about 2 seconds on a case of a million claims.

**1. Read this, plan the downtime, and stop everything that writes.** Allow
about one minute per 300,000 selector rows, plus a few seconds: 0134 holds an
ACCESS EXCLUSIVE lock on `core.selector` for the whole revision (24.1
seconds for 300,000 rows). Stop the API, the sample origin, and on a
production stack `cron`, `lab-triage`, `lab-cron` and `embed-pass`
(development: stop `scripts/launch.*`). 0149 must run with no writer in the
middle of an insert, because one mid-insert under the old function can land
above the fork boundary it records and then read as a fresh break. Leave
Postgres, Redis and MinIO running.

**2. Back up.** The database (`pg_dump -Fc`), the evidence and raw buckets
(`mc mirror`) and every env file beside the compose file, as
`infra/production/README.md`, Day-to-day, says. Read what it now says about
restoring: the mirror keeps the bytes of an exhibit but not the object
version it was stored as, which every exhibit lodged after this upgrade
records (0139), and a restore needs the three runtime roles to exist first.
Both are under "Backups and restore" below.

**3. Find what would stop the upgrade, as the schema owner, and correct it.**

```sql
-- 0130: a hand-written watch that names a Telegram chat by anything but its typed id
SELECT id, name, target_kind, target_ref FROM collect.watch
 WHERE upper(target_kind) = 'TELEGRAM_CHAT'
   AND NOT (target_kind = 'TELEGRAM_CHAT' AND target_ref ~ '^[cg]:[1-9][0-9]{0,19}$');
-- 0152: an index of the new name already there with another definition
SELECT pg_get_indexdef(to_regclass('ingest.record_batch_case_idx'));
```

Correct a watch by giving it the chat's typed id (`UPDATE collect.watch SET
target_kind = 'TELEGRAM_CHAT', target_ref = 'c:<id>' WHERE id = ...`, where
the id is `collect.telegram_chat.durable_id`) or by changing its kind. Nothing
in the product writes a watch, so only a row written by hand can stop 0130.
A VALID index called `record_batch_case_idx` with another definition has to
be dropped or renamed; an INVALID leftover is dropped and rebuilt. An
operator with a very large `ingest.record` may build the index CONCURRENTLY
beforehand, under the same name and definition.

**4. Bring the secrets to this release (production).** `sudo
./release/install.sh --production-secrets` moves `POSTGRES_PASSWORD` and
`NOCTORNAL_MIGRATION_DATABASE_URL` into `postgres-init.env` and `migrate.env`,
and the Redis password into an ACL user (`release/secrets-upgrade/README.md`).
Create `collector.env` with `NOCTORNAL_PERSONA_KEK` from
`collector.env.example` before `up`, even with no persona, or the collector
restarts in a loop and nothing is polled.

**5. The runtime roles must exist before the upgrade.** `noctornal_app` and
`noctornal_worker` (production creates them at initdb). Seven revisions narrow
them (0135, 0143, 0144, 0155, 0156, 0169 and 0172), and each is a no-op for a
role that does not exist. A cluster
whose roles are created later runs `python scripts/runtime_roles.py ensure`
afterwards, which replays every grant and revoke in chain order.

**6. Apply the migrations.** `alembic upgrade head` from the repository root,
as the schema owner (production: `docker compose ... up -d --build`, whose
`migrate` service runs `scripts/migrate_job.py`, which refuses to run on a
published credential or without `migrate.env`). It prints one line from 0137
when it rewrote anything: `[0137] stored URL credentials removed: nodes=...,
proposals=...`. A refusal (0130, 0152 or 0170) leaves the database at the
revision before it, and the Alpha 7a API must not be started against it;
correct what the message names and run the same command again. What each
revision does to an existing deployment:

| Revision | What it does | Held until it commits | Notes |
|---|---|---|---|
| 0125 | Adds `notify.enqueue`, a definer function, the only writer of a notification for someone else | nothing | |
| 0126 | Row-level security on the five notification tables | ACCESS EXCLUSIVE on them | scans nothing |
| 0127 | Adds `iam.lookup_result_facts(uuid)` | nothing | |
| 0128 | Row-level security on the four lookup tables; `ingest.lookup_result_dominates()` becomes a definer | ACCESS EXCLUSIVE on them | |
| 0129 | Row-level security on `collect.telegram_chat` | ACCESS EXCLUSIVE | |
| 0130 | CHECK on `collect.watch` that a Telegram chat is named by a typed id | ACCESS EXCLUSIVE on `collect.watch` | **Refuses** while a watch breaks it (step 3); the refusal names up to five watch ids and says the database is left at 0129 |
| 0131 | `core.assertion.supersedes_id` and its guards; nothing is backfilled | ACCESS EXCLUSIVE on `core.assertion` | validates over every claim; 0.39 s for 901,007 claims |
| 0132 | A merge is visible only where both its entities are | ACCESS EXCLUSIVE on `core.node_merge` | |
| 0133 | Rebuilds the unique index on live ties with the labels in the key | ACCESS EXCLUSIVE and SHARE on `core.edge` | reads and sorts every live tie; 0.78 s for 600,729 |
| 0134 | `core.selector` gains the owner's labels, **every owned selector row is rewritten**, the unique key gains the labels | **ACCESS EXCLUSIVE on `core.selector` for the whole revision** | the longest step: 24.1 s for 300,108 rows (27.7 s seen by a sampler). Dropping and rebuilding the two trigram indexes around it was measured and is not faster |
| 0135 | Both runtime roles lose UPDATE and DELETE on claims, keeping UPDATE on the five mark columns; a claim is marked once and never truncated | SHARE ROW EXCLUSIVE on `core.assertion` | |
| 0136 | `core.assertion.prior_value`, backfilled for corrections whose audit row matches | ACCESS EXCLUSIVE on `core.assertion` | rewrites only the matched corrections; 1.4 s for 901,007 claims and 906,147 audit rows |
| 0137 | Takes credentials out of stored URLs (selectors, entity labels, proposals, extraction rows, `prior_value`) | row locks only | one SYSTEM audit row per entity rewritten, naming fields and no value, and one summary row; 14.2 s for the large copy. It does **not** touch claim rationales, captured document text, audit detail, or an e-mail selector read out of a non-http link's userinfo (docs/17 has the queries) |
| 0138 | Selector rows owned by a retired entity lose their owner | row locks only | 85 ms for the large copy |
| 0139 | `core.evidence.storage_version_id`, NULL on every existing exhibit (it reads the latest version of its key, as before) | ACCESS EXCLUSIVE on `core.evidence` | |
| 0140 | An exhibit's hashes, size, case, key and bucket are fixed; the version id is set once | SHARE ROW EXCLUSIVE | |
| 0141 | Drops UNIQUE (case, sha256); one live exhibit per bytes and labels, and one object per exhibit | ACCESS EXCLUSIVE and SHARE on `core.evidence` | an Alpha 7a database cannot hold two exhibits of the same bytes in one case, so it cannot refuse |
| 0142 | A held exhibit is never marked destroyed and a destroyed one is never held | SHARE ROW EXCLUSIVE | |
| 0143 | `noctornal_app` loses SELECT on the five credential columns of `iam.app_user` | none on tables | |
| 0144 | `noctornal_app` loses UPDATE of `mfa_satisfied_at`; the session guard is restated | none on tables | sessions Alpha 7a minted keep working |
| 0145 | `notify.enqueue` answers only a bound caller, as itself | nothing | |
| 0146 | The change hint carries the labels of what changed | ACCESS EXCLUSIVE on `core.node` and `core.edge`, briefly | |
| 0147 | A conversation's external key is unique per labels | ACCESS EXCLUSIVE and SHARE on `comms.conversation` | reads every conversation |
| 0148 | CHECK that a personal notification address is one address, NOT VALID | ACCESS EXCLUSIVE on `notify.preference`, briefly | a stored list is kept, never delivered to, and its owner must set a new address |
| 0149 | The audit and custody chains take their number inside the chain lock; records the fork boundaries | the two chain advisory locks | **needs the API and every job stopped** (step 1) |
| 0150 | A trigger pins the request role's actor and time on an audit row | SHARE ROW EXCLUSIVE on `audit.event` | |
| 0151 | A custody row's actor is the bound user | ACCESS EXCLUSIVE on `core.evidence_custody`, briefly | |
| 0152 | Index `record_batch_case_idx` on `ingest.record (batch_id, case_id)`, built in the migration | SHARE on `ingest.record`, which blocks writers | **Refuses** over a VALID index of that name with another definition (step 3); 0.31 s for 300,000 records |
| 0153 | Three definer functions for ingest records and dead letters | nothing | |
| 0154 | Row-level security on `ingest.record`, `victim_credential`, `dead_letter` and `pii_authorisation` | ACCESS EXCLUSIVE on the four | |
| 0155 | Column grants and three guard triggers on those tables | SHARE ROW EXCLUSIVE on three | |
| 0156 | New table `collect.persona_act`, the collector's queue, under row security | on the new table only | |
| 0157 | New table `collect.collector_heartbeat` | the new table only | |
| 0158 | `lab.sample.parent_sample_id`, `archive_path`, three CHECKs, an index and a trigger | ACCESS EXCLUSIVE on `lab.sample` | validates every sample |
| 0159, 0160 | A screening result can say its sample was isolated by a member of its archive; a finding can be of kind ARCHIVE | ACCESS EXCLUSIVE on the table, briefly | validates |
| 0161 | `collect.collection_account` gains the sealed forum session | ACCESS EXCLUSIVE, briefly | |
| 0162 | `collect.forum_post` and `forum_member` gain `provenance` (PUBLIC for every existing row), persona and authority | ACCESS EXCLUSIVE on both, briefly | no rewrite |
| 0163, 0164 | `collect.source.compartments` (default none) and its binding; the Telegram chat policy honours them | ACCESS EXCLUSIVE, briefly | |
| 0165 | A persona act kind for signing a forum persona out | ACCESS EXCLUSIVE on the empty queue | |
| 0166, 0167 | The countersigning rule and the last screening pass read the audit log through definer functions | nothing | |
| 0168 | Backfill, then row-level security on `audit.event` | ACCESS EXCLUSIVE on `audit.event` from the ENABLE to the commit | the backfill copies the triage rows of every record attached to a case before this revision onto the case, as SYSTEM rows dated at the migration, with the original seq, time and actor in `detail.carried`; 4.2 s for 300,000 attached records |
| 0169 | The two ledger sequences lose their column defaults and both runtime roles lose USAGE and SELECT on them | ACCESS EXCLUSIVE on both tables, briefly | do not run `release/alpha6-upgrade/app-role-grants.sql` after this: it hands the sequences back (`scripts/runtime_roles.py ensure` replays the revoke) |
| 0170 | Repairs a selector row whose compartments drifted from its owner's, then binds the column to the compartment catalogue | SHARE ROW EXCLUSIVE on `core.selector` | **Refuses** over a key nobody registered, naming the keys and the two remedies; it cannot fire on a database coming from Alpha 7a. 0.63 s |
| 0171 | A claim is inserted live, as the bound user, at the database's clock, for the request role | SHARE ROW EXCLUSIVE on `core.assertion` | |
| 0172 | The request role loses INSERT, UPDATE and DELETE on the ontology tables, `comms.platform` and `ingest.category_rule` | none beyond the revoke | a no-op for a role that does not exist; its downgrade grants the three back |
| 0173 | Four indexes on `core.assertion`, so the invariant triggers, the canvas's evidence mark, the evidence register and the claim history find claims by index instead of scanning the table | SHARE on `core.assertion` while it builds, which blocks writers of claims | about 2 s on a case of 1,000,000 claims; the downgrade drops them |

**7. Settings.** A stack needs none of the new ones to start, except the
collector's key in production (step 4).

| Setting | Where | Unset means |
|---|---|---|
| `NOCTORNAL_PERSONA_KEK`, `_ID`, `_RETIRED` | `collector.env` only | the collector refuses to start; the API must not hold the key and the register says so |
| `NOCTORNAL_COLLECTOR_INLINE` | development | persona acts queue for the collector; `1` has the API run them itself, and production refuses it |
| `NOCTORNAL_ACT_WAIT_SECONDS`, `NOCTORNAL_ACT_TTL_SECONDS` | API | a route waits 8 seconds (never more than 25) for an act it queued; an act that nobody claims lapses after 900 seconds (60 to 3600) |
| `NOCTORNAL_ANALYSIS_SOCKET`, `_LOCAL`, `_WORKER_CONCURRENCY`, `_WORKER_MAX_BYTES` | API, the worker | production with no socket refuses to parse hostile bytes; `NOCTORNAL_ANALYSIS_LOCAL=1` parses in a local child on purpose; the worker runs 2 requests at once and reads at most 1 GiB |
| `NOCTORNAL_ARCHIVE_MAX_MEMBERS`, `_MAX_TOTAL_BYTES`, `_MAX_MEMBER_BYTES`, `_MAX_RATIO`, `_MAX_DEPTH`, `_WALL_S`, `_MAX_TREE_MEMBERS` | Lab | 200 members, 256 MiB, 64 MiB for one member, a ratio of 100, two levels, 60 seconds, and 1,000 members in a whole tree |
| `NOCTORNAL_WEBHOOK_SIGNATURE` | API, cron | `v1` signs as before; `v2` signs a timestamp with the body and needs `NOCTORNAL_WEBHOOK_SECRET`; an unknown value, or `v2` with no secret, holds webhook deliveries and refuses a production start |
| `NOCTORNAL_RELAX_SEASONING_DAYS` | API | 7; `0` turns the rule off and nothing else does; a value that is not a whole number from 0 to 365 is held to 7 and refused at a production boot |
| `NOCTORNAL_RETENTION_SWEEP_AUTHORITY`, `NOCTORNAL_RETENTION_SWEEP_ACTOR` | `scripts/retention_sweep.py` only, passed with `-e` | a real sweep refuses; never put them in `secrets.env` |
| `NOCTORNAL_SETUP_TOKEN` | API, optional | in production the first-run route does not exist (404) and the first account is made from the server; set, it is 32 or more characters and is deleted once used |
| `POSTGRES_PASSWORD`, `NOCTORNAL_MIGRATION_DATABASE_URL` | moved out of `secrets.env` | the API and every cron job refuse to run holding either |
| `REDIS_URL` | changed | must sign in as `noctornal_limiter`; the `redis` service refuses to start otherwise |

The Configuration table in `release/INSTALL.md` lists these and the other
settings the code reads, with their defaults. Move a webhook receiver to v2
before the sender: docs/07 gives the order, the replay window and a verifier.

Database roles: no new role. `noctornal_app` and `noctornal_worker` lose
privileges (0135, 0143, 0144, 0155, 0156, 0169 and 0172), and
`noctornal_egress` is unchanged and holds nothing on the new tables. New
services in the production stack: `collector` and `analysis-worker`. New env
files beside the compose file: `migrate.env` (read by the migrate job alone),
`collector.env` (the persona key) and `caddy.env` (`NOCTORNAL_HOSTNAME`,
`NOCTORNAL_SAMPLE_HOSTNAME` and `NOCTORNAL_TLS_MODE`, read by Caddy alone).
`postgres-init.env`, which Alpha 7a already had for the two runtime role
passwords, now holds `POSTGRES_PASSWORD` too. The one dependency change is
`psycopg[binary]` from `>=3.1` to `>=3.2`.

**8. After the upgrade, verify both ledgers.** `python scripts/audit_verify.py
--anchor-file <a file this host cannot write> --record`. Both chains must be
INTACT. A fork written by Alpha 7a's concurrent writers is reported as legacy
(below the 0149 boundary) and does not break `intact`; a fork above the
boundary is a break. The boundaries on the first estate were 6153 and 1210.

**9. Move the persona credentials sealed under the TOTP key**, in the
collector: `scripts/rewrap_secrets.py --persona` to report, then `--apply`
(`infra/production/README.md`, "Upgrading any existing deployment").

**10. Read the readiness register.** `collector_split`,
`retention_sweep_current` and `row_level_security_enforced` (82 tables) are
the ones this release adds or widens.

**11. Find the notification addresses 0148 will not deliver to**, and ask
their owners to set a single address:

```sql
SELECT user_id, channel FROM notify.preference
 WHERE address IS NOT NULL AND NOT (length(address) <= 254 AND address ~
   '^[A-Za-z0-9_+''-]+(\.[A-Za-z0-9_+''-]+)*@[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)*$');
```

**12. Know what the credential scrub left.** A claim's rationale that copied a
credential URL before this release keeps it (invariant 5), and so does an
e-mail selector read out of a non-http link's userinfo
(`ftp://user:pass@host` stored as `pass@host`). docs/17, "Known residuals at
Beta 1.1", has the queries that find both.

Nobody is signed out: sessions Alpha 7a minted work after the upgrade
(verified: Alpha 7a's bearer tokens served each user's cases), and passwords
and TOTP secrets sealed by Alpha 7a open unchanged (a password and TOTP
sign-in on the upgraded, dumped and restored database).

**What a downgrade cannot restore.** `alembic downgrade 0124` on the upgraded
first estate ran with no refusal and left a schema identical to Alpha 7a's
(comments and whitespace inside function bodies aside) and identical
runtime-role privileges (11,300 grants compared); upgrading again reached the
same schema and privileges. What is lost or not put back:

- 0137 and 0138 have no-op downgrades: the removed credentials and the
  released selector owners are kept nowhere. The audit rows 0137 and 0168
  wrote stay, because the log is append-only.
- 0131 drops `supersedes_id` (each replaced claim keeps `superseded_by`),
  0136 drops `prior_value` (a later re-upgrade derives it again from the audit
  rows, and 0137 scrubs it again, writing one more summary row), 0134 drops
  the selector labels, and 0139 drops `storage_version_id`, so an exhibit
  lodged after the upgrade reads the latest version of its key again.
- 0149's fork boundary is recorded again on a re-upgrade, higher, so forks
  written while it was absent count as legacy.
- Over data only Beta 1 writes, a downgrade refuses and names the count: 0156
  (persona acts pending or running), 0159 (ARCHIVE_MEMBER screening results),
  0160 (ARCHIVE findings), 0162 (forum rows read as a member), 0163
  (compartmented sources) and 0165 (sign-out acts pending or running). 0133,
  0134, 0141 and 0147 stop on the unique index they rebuild when Beta 1 has
  stored two rows that differ only by labels, with a raw PostgreSQL unique
  violation whose DETAIL prints the duplicated key, which may be a selector
  value; their docstrings say so. Below 0017 a live database refuses on
  foreign keys by design (CONVENTIONS.md).

**Backups and restore.** A `pg_dump -Fc` of the upgraded database, restored
with `pg_restore` into a new database on the same cluster, gave identical row
counts in every table, identical runtime-role privileges, row security on 82
tables, both chains INTACT with the same tails and boundaries, and a password
plus TOTP sign-in that served the right cases. Two things the operator does
that the first documented backup did not say:

- Create the roles `noctornal_app`, `noctornal_worker` and `noctornal_egress`
  in the target cluster **before** `pg_restore`. Without them it reports the
  failed GRANTs and carries on, which leaves the runtime roles with no
  privileges. Then `pg_restore -d <database> <file>` as the owner, then
  `scripts/audit_verify.py`.
- From 0139, an exhibit lodged after the upgrade records the object-store
  version it was put as, and every read asks for exactly that version. The
  documented bucket backup (`mc mirror` to disk) keeps bytes and not version
  ids, and a version id cannot be chosen on upload, so evidence restored into
  a new MinIO from that mirror reads as missing and raises an integrity alarm
  for each exhibit. The recovery after such a restore is an owner step that
  keeps the hashes fixed and makes those exhibits read the latest version
  again, each read still verifying its SHA-256:

  ```sql
  ALTER TABLE core.evidence DISABLE TRIGGER evidence_anchors_fixed;
  UPDATE core.evidence SET storage_version_id = NULL WHERE storage_version_id IS NOT NULL;
  ALTER TABLE core.evidence ENABLE TRIGGER evidence_anchors_fixed;
  ```

  Preserved samples have the same limit, which `infra/production/README.md`
  already states, and the samples bucket stays out of the backup on purpose.

Two revisions were corrected by the upgrade review before release, so they
differ from any earlier build: 0130's refusal now names the watches and says
the upgrade stopped at 0129, and 0137 also redacts the credential-bearing
pairs and a `//user:pass@` authority in a proposal rationale whose context
window had cut the link before its scheme (on the first estate, three triage
rationales kept `?token=`, `#access_token=` and `//admin:...@`). Claims are
not touched.

### Installing it, and the first sign-in

`release/install.sh` and `release/install.ps1` are one wizard of eight
numbered steps. Step 1 only looks at the machine, every step checks before it
acts and is safe to repeat, the account is made (and its password and
authenticator QR shown once) before the API starts, and a fictional demo case,
Operation Latticework, is offered at the end (`--demo`, `--no-demo`,
`--open`). `release/start.sh`, `release/start.ps1` and `start.cmd` start it
again, and `release/START-HERE.md` is the one page to follow: what to have,
three steps, the first sign-in, five things to try and a table of the
commonest problems. The console's first sign-in shows a six-step tour of its
own accord, and Help, Getting started, shows it again. The tour and the Help
panel are built with `textContent` only, so a display name written as markup
shows as text.

### Row-level security on every case table (F51)

The audit log is under a policy of its own: a case's members read its
timeline, review history and triage state, its readers run on definer
functions or named system purposes, and attaching a quarantined record to a
case copies its triage state onto the case (0166 to 0168). The ingest record
family, that is the records, the victims' credentials, the dead letters and
the PII authorisations, is under policy too, and the request role writes only
the columns a request writes (0152 to 0155). `collect.persona_act` is new and
under policy. The registry holds 82 tables under policy and defers none:
`rls_registry.DEFERRED` is empty, and a registry test names any table that
carries labels and is in none of the three lists. Row security is enabled and
never forced, so the schema owner is not bound, and a production boot refuses
a request role that is the owner or a superuser.

### The persona vault, the collector and the act queue (docs/00 decision 174)

A collection persona's credential is sealed under a key of its own,
`NOCTORNAL_PERSONA_KEK`, and the only production service that holds it is
`collector`. It runs every persona act the console asks for (a Telegram chat
looked up, joined, checked, marked as a member chat or rebound, a forum
sign-out, and Poll now of a source a persona reads) and every scheduled poll,
which the cron loop no longer does. The API queues an act in
`collect.persona_act` (0156) and answers with its outcome, or "queued" while
the collector has not finished it; the console follows it under Feeds,
Persona acts. The collector's heartbeat (0157) feeds the readiness row
`collector_split`, which is red when no collector has run, none has been seen
for ten minutes, its key does not open the credentials it sampled, an act has
waited more than two minutes, a credential is still sealed under the TOTP
key, or the API holds the persona key. A step-up is read from the session's
own time, which only a sign-in writes, and not from the act row's copy.

### The isolated analysis worker (F42)

Static triage, archive expansion, watch patterns and forum page parsing read
bytes written by the people under investigation, each in a bounded child. In
production no such child runs in `api`, `cron`, `collector` or `lab-triage`:
they hand each read over a Unix socket to `analysis-worker`, a container with
no secrets, no network, a read-only root, no capability but KILL, SETGID and
SETUID, and a user of its own for each child, which the worker kills before it
answers. It was run for real with the compose settings: a child could not
reach the network, the socket, another process's environment or memory, `/tmp`
or shared memory, and a crash, a hang, a spin and a flood each came back as a
bounded outcome. Production with no worker configured refuses to parse
hostile bytes unless `NOCTORNAL_ANALYSIS_LOCAL=1` says otherwise.

### Secrets, Redis and the production stack (F52)

`POSTGRES_PASSWORD` and the owner's connection string left `secrets.env`:
`postgres-init.env` and `migrate.env` hold them, each read by one service, and
the API and every cron job refuse to run holding either. Redis runs an ACL
with its default user off, and the limiter signs in as `noctornal_limiter`,
which can read and write `rl:*` keys and nothing else. Every job script makes
the same refusal on a published credential, naming the variables and never the
values, and exits 2 (`notify_drain --help` and `sandbox_dispatch --help` no
longer run the job). The production stack builds its image once and the other
services use it, `minio-init` names a service-account key MinIO would refuse
before it tries, every container's log is bounded at five files of 10 MiB,
every container drops its capabilities, the Postgres service has a 1 GB
`shm_size` (Docker's 64 MB made parallel queries fail with DiskFull under
load), Caddy sends Strict-Transport-Security
and keeps the CSRF and setup tokens out of its log, and every image is pinned
by digest. The documented backup writes outside the checkout, private from
the first byte and encrypted in the pipe, and the cron loops stop on the
stop signal after the pass in hand.

### The ledgers: audit, custody and claims

The audit and custody chains take their number inside the chain lock (0149),
so concurrent writers no longer fork them, and the request role cannot name
another user or date a row (0150, 0151) or draw the sequences itself (0169).
`/audit/verify`, `/audit/custody/verify` and `scripts/audit_verify.py` return
the tail they checked and say plainly that a verification cannot see the tail
being cut off or the chain being rewritten and re-hashed; `audit_verify.py
--anchor-file ... --record` keeps an anchor on a file the host cannot write
and answers HELD, REWRITTEN or MISSING against it. A claim is never rewritten
or deleted by a runtime role (0135), is inserted live, as the bound user, at
the database's clock (0171), and a correction records the value it replaced so
that retracting the correction puts the supported value back (0136).

### Analysis: REGE

The Analysis pane's Regular roles card and `GET /cases/{id}/analytics/rege`
find entities that stand in the same kinds of ties to the same kinds of
others, where CONCOR finds those in the same position, so a second launderer
serving a different crew shares a role without sharing a contact. It is
White's REGE over three rounds, cut by average linkage, with its caps set from
the measured cost (docs/03).

### The Lab: archive expansion

After static triage, an archive of a kind the build reads (zip and OOXML, tar,
and tar compressed with gzip, bzip2 or xz) is walked in a child and each
accepted member becomes a sample of its own, screened before its row is
written, carrying its archive's case, labels and submitter, never lower
(0158 to 0160). A member that matches a prohibited-content list isolates the
whole tree for good. Caps are named when they refuse: 200 members, 256 MiB, 64
MiB for one member, a ratio of 100 and 60 seconds per archive, two levels, and
1,000 members in a whole tree. RAR and 7-Zip are not expanded, and the
sample's card says so.

### Load and performance

Four indexes on the claims table (0173) let the invariant triggers, the
canvas's evidence mark, the evidence register and the claim history find
claims by index, where the only indexes by entity, tie and exhibit covered
live claims and a case of a million claims was scanned whole. Application
connections open with JIT off, because row security inflates the planner's
cost estimates and JIT then spent 1.5 to 2.4 seconds compiling a read. The
numbers are in the review section below.

### Collection: the forum member path, compartments and Telegram

XenForo and MyBB boards are read as a signed-in persona under a collection
authority whose scope is MEMBER_READ, which the database refuses to record
without a member-access reference. The persona's session cookies are sealed
beside its credential, one jar per board, and cleared by every stop; every
post and profile read this way says MEMBER, names the persona and the
authority (0161, 0162), and a board that reflects the password or a cookie
into a page does not get it stored. A collection source can carry
compartments, and every document it collects carries them (0163, 0164, F43).
`scripts/telegram_live_check.py` is the end-to-end check an operator runs
with the deployment's own Telegram account (F31), and the persona path
through the real egress listener is tested.

### What the review's fixes changed

The 2026-10-03 review is described below. By area, in plain words:

- **Merges, selectors and ties.** A merge, a reversal, the merge history and
  the merge approvals are visible only where both entities are, and a
  member below an entity cannot merge it away (0132). A selector and a live
  tie are unique per labels, so recording one never tells a caller about a
  hidden row (0133, 0134), and a merge over duplicate ties the merger cannot
  read sets them aside, recorded, where it used to refuse and name them. A
  hidden element answers as a missing one on every route that takes an id.
- **Claims and URLs.** A correction can be retracted, a valid-to can be set
  after creation, the selector index follows the graph, and a URL's userinfo
  and credential-bearing query values are dropped on every path, including
  `POST /selectors` (which refuses a link with a password) and the stealer
  layout `url:login:password`. 0137 scrubbed what was already stored.
- **Evidence, retention and reports.** An exhibit's identity is fixed when it
  is lodged and it names the stored version it reads (0139 to 0142). Identical
  bytes are one exhibit per labels, the second exhibit of the same bytes has a
  key the store can list and so can be purged, a destroyed exhibit says so in
  its own custody trail, and a purge records one tombstone per outcome and
  marks each exhibit as soon as it is destroyed. A legal hold can be placed on
  a case and on an exhibit through the API, only someone cleared for the
  material can lift one, placing a hold no longer spends the destruction
  meter, and a hold entered during a purge keeps every exhibit the purge has
  not reached. A report counts the compartments of its entities and ties, and
  states the number of exhibits it withheld only as the case's disclosure
  setting allows.
- **Notifications and egress.** A notification address is one plain address
  (0148), a delivery is judged at the labels its case has now and not the
  ones it had when it was raised, feeds above the egress floor are not polled,
  and a lookup waiting for sign-off is cancelled when its provider's exposure
  is raised.
- **Sessions and HTTP.** A revoked session stays revoked, the request role
  cannot read an account's credential columns or forge step-up (0143, 0144),
  the first account on a production stack needs a setup token or the server
  (`NOCTORNAL_SETUP_TOKEN`), a request body over 1 MiB is a 413, a request that
  presents no credential is refused before an upload is read, a bad bearer
  token writes no audit row, a failed sign-in records a typed value only when
  it is shaped like an address, a lone surrogate in a body is a 422, and the
  live socket drops a change hint for a reader below the labels of what
  changed and closes a first frame over 8 KiB.
- **Collection and the Lab.** A BOM-less UTF-16 feed is refused, watch
  patterns run in the isolated worker, a hostile archive can no longer hide
  members from expansion and screening (a zip appended to a zip, a bad tar
  header after the first, a multi-stream compressed tar), and a poll reads at
  most 500 items of a feed and warns about the rest.

### Closed earlier, and first described in the Alpha 8 draft

A persona is refused at creation on an egress profile that cannot carry persona
traffic (F35). A run's warnings keep a typed Telegram id (F36). A fingerprint
copied from gpg parses whole in a contact block, parser version cb-2 (F37).
The webhook has an opt-in signature v2 with a timestamp (F28), and watches
match forum signatures and Telegram chats (F47). The second person who turns
off a case's merge switch must have held `case.update` on the case for seven
days (F39, open question 12), and an undated legacy claim is dated by
superseding it, never by writing onto it (open question 11, Alembic 0131).
`scripts/retention_sweep.py` destroys collected documents past their clock,
dry by default, under a declared authority and a named account, and is not
scheduled: who runs it is for the owner and counsel (F30).

### The review, the re-verification and the release reviews

**The 2026-10-03 review.** An adversarial review of the build at commit
718f92d, each area's findings put to a second reader who tried to refute
them, kept 82 of 84 findings: 16 high, 25 medium and 41 low, none critical.
Every one is now fixed or stated. Seventy-seven are fixed, one (rls-6) is
fixed for account credentials and stated for the rest, and four are stated
and not fixed: a forged `Authentication-Results` header on mail the border MTA
never stamped (http_ui-007), the duplicate-sample refusal as a one-bit
existence signal (lab-6), no sweep for dead letters and caseless ingest
records (evidence-unswept-unattached-and-dead-letter), and an audit anchor
that an operator has to record (evidence-chain-no-anchor). docs/17, "The
2026-10-03 review at Beta 1", lists all 82 by area with each one's status.
Reproduction steps are not published.

**The re-verification.** Seven independent readers re-ran every reproduction
against the merged code (each as the request role, with row security on) and
tried to break each fix. They found each original finding closed or stated,
and found new ones, most of them a sibling of a finding already fixed: a label correction
that told a held selector from a free one, a merge that named ties the merger
cannot read, flagging or minimising a conversation above the caller's labels,
`POST /selectors` storing a password, the `url:login:password` stealer layout,
INSERT into the claims table, a report that ignored the compartments of its
entities, a BOM-less UTF-16 feed, the size of an archive tree, a board that
echoes the persona's secrets, `launch.sh` evaluating `.env.local`, lone
surrogates in a body and an upload read before its 401. Each was fixed with a
regression test shown failing first, or recorded in docs/17 where the answer
was a decision.

**The nine release reviews.** Each ran against the merged build, exercised one
area and fixed what it found with a test that failed before the fix:

- **Install on a clean machine.** An Ubuntu 24.04 VM rebuilt from a base image.
  On the release candidate, from the install command to a working console took
  6 minutes 11 seconds on a machine with the prerequisites (most of it pulling
  1.1 GB of images) and to a first sign-in 6 minutes 52 seconds; the earlier
  run that found the installer's defects took 7 minutes 41 seconds, and
  sign-in took 0.5 seconds. A stop and start took 21 seconds with
  the data intact, a re-run 31 seconds with `.env.local` unchanged byte for
  byte, and a reinstall with cached images 58 seconds. Everything listened on
  127.0.0.1, and the install added 1.49 GB. Nine installer and document
  defects were fixed, among them a packager that wrote backslash zip entries
  under Windows PowerShell 5.1, and printed commands that failed on a
  script with no execute bit. The authenticator codes were computed from the
  printed secret.
- **Analyst workflows.** 11 accounts and 536 logged API calls over 146 route
  shapes (among them 243 answered 200, 59 answered 201, 64 answered 403 and
  62 answered 404; the one 500 was fixed), and every console pane for four roles in
  headless Chromium with 156 screenshots. Hidden elements answered as missing
  on every route probed. Four defects: an exhibit above the caller's labels
  answered 403 where a missing one answered 404, an unknown platform on a new
  conversation was a 500, flagging a handle nobody in the conversation has
  changed nothing and said it had, and the console wrote a denied-access
  audit row for every route a reader cannot use each time it opened a case.
- **Load and performance.** Run against a database of 300 users and 60 cases,
  one of them an AMBER case of 101,000 entities, 300,000 ties and 1,000,000
  claims under RED, AMBER_STRICT and compartmented labels (1.25 million claims
  and 20,200 exhibits in all), through uvicorn as the request role with row
  security applied and the rate meter off, at 1, 10 and 50 concurrent users.
  Before the fixes, past a few hundred thousand claims the graph view, the
  trust projection, metrics, the report build, ego and the evidence register
  never answered within 120 seconds, and every create paid a scan of the whole
  claims table at commit (154 ms for an entity, 143 for a tie). Four claim
  indexes (0173) and connections that open with JIT off fixed it. Median
  latency at 1, 10 and 50 users, before then after: the graph view of 2,000
  entities, over 120 s then 1.7, 2.2 and 8.1 s; the register of 15,000
  exhibits, never finished then 2.4, 4.1 and 16.9 s; claim history, 0.8, 1.4
  and 5.4 s then 58, 128 and 714 ms; search, 2.3, 3.4 and 14.9 s then 0.6, 1.0
  and 4.2 s; the proposals queue, 2.8, 14.9 s (39 of 50 requests were 500s) and
  13.3 s then 0.7, 1.2 and 4.6 s; creating an entity, 154 ms then 9 ms in the
  service and 93, 207 and 1,044 ms then 55, 120 and 727 ms through the API. The
  case list, a node, a selector lookup and the audit events cost 34 to 74 ms
  for one user and 520 to 700 ms for 50, set by a fixed cost of about 45 to 55
  ms a request, and one process topped out near 75 requests a second. Fifty
  subscribers on the live socket each heard all 30 writes in about a second,
  and the audit chain took about 700 appends a second and the custody chain
  about 237, serialising on the lock as designed. The ceiling the review gives:
  writes, entity and claim reads, selectors, search and audit hold at 100,000
  entities and 1,000,000 claims per case, with single-user reads under a second
  (the register 2.4 s, a report 2.7 s) and no errors at 10 users; the canvas,
  the metrics, the report and ego are built for about 5,000 entities a case,
  past which they answer truncated, and ego and path answer 404 for a centre
  outside the first 5,000; at 50 users cheap reads reach about 3 seconds at
  the 95th percentile, and heavy reads failed with 500s until the production
  Postgres service was given `shm_size: 1gb` (it had Docker's 64 MB, and
  parallel queries failed with DiskFull, 332 times in one run), which this
  release does. Every number is from a Windows host talking to Postgres in
  WSL2, where a statement costs about 1.2 ms of round trip and a connection
  about 14 ms, so the fixed per-request cost and the throughput ceiling are
  pessimistic for a Linux deployment. The before figures for the projection
  paths are one request each that outlasted the client's timeout.
- **Authorization.** A route inventory of 394 method and path rows (150 through
  the case gate, 182 through the global gate, 28 gated in the handler, 24
  that serve only the caller's own rows, 10 public or on their own
  credential), 39 representative requests by 11 accounts with no wrong cell,
  and 46 probes of hidden against missing and random ids over 12 element
  families, which found 8 differences (7 exhibit routes and the capture
  route) before the fix and no real one after. The
  database had 124 tables, 82 under row security, and all 54 definer
  functions pinned their search path. It found and fixed the exhibit existence
  answer above, a liaison grant that could be made with no end, and a request
  role that could write the ontology and reference vocabulary (0172).
- **Evidence and egress.** Four serious defects, one an invariant 8 breach:
  a notification e-mail and webhook were judged at the labels the notice had
  when it was raised, so a case raised from AMBER to RED still sent its AMBER
  summary; one purge that destroyed three exhibits and was refused on a
  fourth recorded a single tombstone saying four were locked until retention; the second
  exhibit of the same bytes sat at a key MinIO does not list and so could never
  be purged; and placing a hold spent the destruction meter. A whole-chain
  verify over 1.5 million audit rows fell from 34.7 to 23.0 seconds, and the
  Python memory it held from 380 MB to almost none.
- **Collection, personas, the Lab and the worker.** 18 defects, the worst a
  hostile archive that hid members from expansion and screening three ways. The
  isolated worker was run for real in WSL with the compose settings and 21
  hostile archives, and a hostile child could reach nothing it should not.
- **Upgrade from Alpha 7a.** The measurements and the steps are in the
  upgrade section above. It stopped at 0130 on the hand-written watch and went
  on once that row was corrected, kept every table's row count, left both
  chains INTACT, served every user their own cases, and downgraded to Alpha 7a's
  schema and back.
- **Production deployment.** The production stack brought up from its README in
  WSL on Docker 29.1.3 with Compose 2.40.3. Three high defects would have stopped
  a fresh install, and all three are fixed: two services exporting one image
  tag failed the first `up --build`, `minio-init` died on service-account keys
  longer than MinIO's bounds with an error naming no variable, and turning
  lookups or the sandbox on in `secrets.env` crash-looped the sample origin
  and the Lab worker. All 13 long-running services came up healthy, TLS 1.2
  was refused, only Caddy's two ports were published, and the image was 123 MB
  compressed with no test suite, no key and no `.env` file in it.
- **Code quality.** 99 test files run one at a time against a row count of all
  125 tables after each: 69 of them (every eighth) gave 1,178 passed and 0
  failed, and three suites that left queued triage runs behind, the cause of
  five readiness failures in a full run, were fixed. The console has no
  `innerHTML`, `insertAdjacentHTML` or `console.log`; `app.js` is 1.84 MiB and
  the console 2.35 MiB uncompressed, about 0.66 MiB with gzip.

### Known and not fixed

docs/17 listed each with its area and what would close it, under "Known residuals
at Beta 1" (now "Known residuals at Beta 1.1", with what Beta 1.1 closed in its
Closed index); the material ones, in plain words:

- **The request role is not a wall in every table.** A statement injected into
  a request can still write the unpolicied configuration tables (egress
  destinations, routes and profiles, collection sources, retention rules,
  ingest keys, the Jira destination), set an exhibit's or a case's legal hold
  to false or change its retention date by an UPDATE, and read every account's
  case membership and every session's metadata. Sealed columns outside the
  accounts table read as ciphertext or a keyed hash. No application route does
  any of this, and each needs a migration to close.
- **A hold has no console control.** An exhibit and a case are held and
  released through the API (`POST /api/v1/retention/legal-hold` and
  `POST /api/v1/retention/cases/{id}/legal-hold`); only the collected
  document's hold has a button. A hold entered while a purge runs waits for the
  exhibit in flight, and that exhibit is destroyed.
- **Two outbound paths judge less than they should.** A sample download never
  calls the egress gate, and a report released to e-mail, a webhook or Jira is
  judged on the destination's typed ceiling and not on
  `NOCTORNAL_SMTP_CEILING`, `NOCTORNAL_WEBHOOK_CEILING` or
  `NOCTORNAL_JIRA_CEILING`. Collection's TLP checks pass no compartments,
  while a compartmented source is polled on purpose: which is right needs a
  decision.
- **A body can be read before it is refused.** A request with a junk bearer
  token or cookie is still read and spooled to disk up to the route's cap (256
  MiB for an exhibit) before its 401, because telling a live session from a
  junk one takes the database. A size-limited `/tmp` and a body limit in
  Caddy close it.
- **Any bound user can plant state in the audit log.** The audit log's insert
  policy admits any row, so an analyst who is not on a case can append a
  state-bearing row naming it (a triage verdict, a category correction), which
  its readers then take as the newest. Attribution holds, because the row
  names the planter.
- **The backup does not carry exhibit version ids**, and a restore needs the
  runtime roles first (above). The audit chain's tail anchor is the operator's
  to record.
- **Past the measured ceiling.** The canvas, the metrics, the report and ego
  are built for about 5,000 entities a case. The ego and path views build
  only the first 5,000 entities by creation time and answer 404 for a centre
  outside them, and nothing sets a `statement_timeout` on request
  connections, so an abandoned request keeps running (ten stacked register
  queries were seen, the oldest ten minutes old).
- **Credentials a pattern cannot find.** A secret in a URL path with no
  separator, a `?l=` or `?hash=` value, and a bare `alice:pass@host` are not
  recognised, and claim rationales written before 0137 keep a credential they
  copied.
- **Not audited.** No third party has audited any of it.
- **Deliberate absences.** WebAuthn (password and TOTP today), a console form
  that creates a watch (F53), the object stores reached outside the egress
  routes (F41), and a sweep for dead letters (F55).

Legal review is required before any active case load. docs/16 L1 to L5 are
still open, and nothing in this release settles them.

## Alpha 7a: 2026-09-30

A one-fix revision of Alpha 7. It comes from installing the published Alpha 7
zip on a clean machine (a fresh Ubuntu 24.04 VM).

### The installer no longer races Postgres's first start

On a fresh volume the Postgres image starts a temporary server to run its
init scripts, reachable only over the Unix socket, then stops it and starts
the real one. The installer's readiness probe ran `pg_isready` without
`-h`, so it answered on that socket, and the installer went on to run the
migrations into "the database system is starting up" and stopped there. The
probe now goes over TCP, where only the real server answers, as the compose
healthcheck does. `test_script_invariants` holds the `-h 127.0.0.1` on the
probe. Only a first install on fresh volumes was affected; anyone whose
Alpha 7 install stopped with that message should use this release's
`install.sh`.

Nothing else changes: no migration (Alembic stays at 0124), no new test, no
behaviour of a running deployment. Still alpha, still not audited, and still
not lawful to operate against real material until docs/16 L1 to L5 are
settled outside this codebase.

## Alpha 7: 2026-09-25

Everything since Alpha 6: the fifteen roadmap features (F1 to F15), the six
things Alpha 6 left (L1 to L6), and the egress proxy (S2). Collection can
now read forums and Telegram, but only under a written two-person
authority and through an exit that is not the investigating host's own
address; the Lab triages every sample it holds, scans it with the YARA
rule sets a Security Officer has activated, screens it against
prohibited-content hash lists, and can send it to a self-hosted CAPEv2;
Search finds similar wording and, where an operator configures a model
server, similar meaning; the Analysis pane gains roles (CONCOR), a
projection of forums and wallets to ties between entities, and a scope of
accepted ties only; Comms checks detached signatures and keeps a register
of vendor keys; Jira, a delivery ledger with a screen of its own and
outbound lookups join the integrations; and which operations take two
people is now a policy that two people change.

Underneath all of it, every outbound connection the product makes goes
through one client, one address policy and one function that chooses its
route, and in production through the egress proxy, which is now the only
way out of the deployment: the application network is internal, and every
connection the proxy makes is recorded in a ledger the application cannot
write. docs/20 is that contract. The decisions this release took are
docs/00 68 to 151, and docs/16 gains three determinations and a claim to
confirm externally. Row-level security (S1) now stands behind the access
gate on 66 tables, and the request role can no longer write accounts,
sessions, roles, assignments or break-glass grants; fifteen tables are not
under it yet, each with its work named (docs/17 F51).

Still alpha, still not audited, and still not lawful to operate against
real material until docs/16 L1 to L5 are settled outside this codebase.
Alpha 6 stands at Alembic 0068, so an upgrade applies 56 revisions, 0069 to
0124; several change existing data, two take an exclusive lock on the
notification tables for their whole run, and many refuse a downgrade once
the new features hold data. The readiness register grows from 18 checks to
43, none of the new ones blocking. The steps an existing deployment takes
are the next subsection.

6095 tests (`def test_` functions). On CI, with every extra installed and both
runtime database roles present, 8996 passed and none skipped; the tests
written for the extras being absent pass on a second leg that installs
none of them.

### Upgrading from Alpha 6

**1. Stop the API and every cron loop, and back up.** Stop the API, the
sample origin, and on a production stack `cron` too, before anything
migrates. 0095 takes an ACCESS EXCLUSIVE lock on `notify.delivery` for the
whole revision, and 0097 does again, so every merge, approval and
notification waits until they commit; 0084 builds four indexes under a
SHARE lock on `collect.proposal`, `comms.contact_block`,
`collect.watch_hit` and `core.tag_assignment`; 0072 builds its index in
the migration's transaction. Back up the database, the buckets and
`.env.local` (or `secrets.env`) exactly as the Alpha 6 notes say. The
backup is the way back: 0096 rewrites stored webhook addresses and cannot
restore them, 0071 relabels captured documents, and most of the new tables
refuse a downgrade once they hold a row (step 4).

**2. Get the code and reinstall.** The installers install the exact
versions in `constraints.txt`. numpy, selectolax and pefile are now
installed with the API, and cryptography 47 or later is required. Two
extras are opt-in: `telegram` (Telethon and python-socks) and `yara`
(yara-x), through `install.sh --with-telegram --with-yara`,
`install.ps1 -WithTelegram -WithYara`, or the image's `NOCTORNAL_EXTRAS`
build argument (`telegram`, `yara` or `telegram,yara`). By hand:
`pip install -c constraints.txt -e packages/ontology -e "apps/api[telegram,yara]"`.
Without an extra the feature it serves stays off and its readiness row says
so.

**3. Settings.** A development stack needs none of the new ones to start.
The installers write `COLLECT_RAW_BUCKET` (default `noctornal-collect-raw`,
the bucket raw collected markup is kept in, with no object lock), and the
development compose file's `minio-init` creates it on the next `up`. Every
other new capability is off until an operator turns it on:

- collection: `NOCTORNAL_FORUM_SOURCE_CEILING` and
  `NOCTORNAL_TELEGRAM_SOURCE_CEILING` (CLEAR, GREEN or AMBER; unset means
  that kind of collection is off), and `NOCTORNAL_FORUM_ALLOW_DIRECT=1`
  (development only, to read a public forum with no egress proxy);
- the egress proxy: `NOCTORNAL_EGRESS_PROXY_URL`,
  `NOCTORNAL_EGRESS_INTERNAL_CIDRS` and the keys of step 6;
- comms: `NOCTORNAL_WKD_CEILING` (key lookups) and
  `NOCTORNAL_GPG_PATCHED_AS` (attests a distribution gpg that carries the
  upstream fixes under an older version number);
- similarity: `NOCTORNAL_EMBED_WORDING` (on by default) and the
  `NOCTORNAL_EMBED_MEANING_*` settings (a model server; off unless its URL
  is set, and then a ceiling and, outside this host, a written authority
  are required);
- integrations: `NOCTORNAL_JIRA_CEILING`, `NOCTORNAL_JIRA_NETWORK`,
  `NOCTORNAL_JIRA_CA_FILE`, `NOCTORNAL_OUTBOUND_LOOKUPS` (only `on`
  sends), `NOCTORNAL_LOOKUP_CA_FILE`, and the development-only
  `NOCTORNAL_WEBHOOK_ALLOW_HTTP` and `NOCTORNAL_JIRA_ALLOW_HTTP`;
- the Lab: `NOCTORNAL_SAMPLE_ANALYSIS_MEMORY`,
  `NOCTORNAL_SAMPLE_ANALYSIS_MAX_BYTES`, `NOCTORNAL_SAMPLE_FUZZY_MAX_BYTES`,
  `NOCTORNAL_SAMPLE_ANALYSIS_TIMEOUT_S`,
  `NOCTORNAL_SAMPLE_ANALYSIS_CONCURRENCY`, `NOCTORNAL_YARA_SCAN_TIMEOUT_S`
  and `NOCTORNAL_YARA_MAX_UPLOAD_BYTES` (all with defaults),
  `NOCTORNAL_HASH_SET_AUTHORITY` and `NOCTORNAL_MAX_SCREENING_LIST_BYTES`
  (screening), and the `NOCTORNAL_SANDBOX_*` settings (the CAPEv2 target;
  its exposure and ceiling have no default).

`infra/production/secrets.env.example` lists each, commented out. A
production start refuses a value it cannot use, naming the variable and
never the value: an http webhook URL, either `ALLOW_HTTP` flag, a ceiling
that is not CLEAR, GREEN or AMBER, an unreadable CA file, lookups on with no
egress proxy, `NOCTORNAL_FORUM_ALLOW_DIRECT`, and a sandbox with no proxy.

**4. Apply the migrations.** `alembic upgrade head` from the repository
root, as the schema owner, as before; the installers and launch scripts run
it too. Each revision is its own transaction, so a refusal keeps every
revision before it and nothing of its own, and after any refused downgrade
run `alembic upgrade head` again to return to a state a release runs on.
What each does to an existing database:

- **0069** makes the compartment registry read its bound columns from the
  catalog (docs/00 decision 71). No data changes. Downgrade refuses while
  any binding beyond 0059's eighteen exists.
- **0070** gives `collect.document` compartments (metadata only on
  Postgres 16), a partial GIN index, and a `document_tsv` trigger that
  fires only when indexed text changes. Downgrade refuses while any
  document carries a compartment.
- **0071 changes existing data.** It labels every capture made before this
  release from the cases that cite it: the compartments every citing case
  holds, when all are compartmented, and a classification raised to the
  least citing case's, never lowered, each with a
  `DOCUMENT_LABELS_BACKFILLED` audit row and one summary row. People not
  read into those compartments stop seeing those captures in Collected and
  Search. A capture no lock fits is left unlabelled, counted on the
  register and listed by `scripts/legacy_records.py`. Its downgrade
  changes nothing, and once it has labelled a document 0070's downgrade
  refuses.
- **0072** adds a partial index on `ingest.record(duplicate_of)`, built in
  the transaction. An INVALID index of that name is rebuilt; a valid one
  with another definition is refused.
- **0073 changes existing data**, narrowly: the two seeded retention
  rationales that cite design documents are reworded, only where the rule
  is still exactly as seeded and unconfirmed, with an audit row each. No
  period moves.
- **0074** makes an approval request write-once where it matters (a
  trigger; no rows change).
- **0075** adds the two-person policy: two permissions, the change ledger,
  the per-operation mode and `iam.separated_duty.origin`. It refuses to
  upgrade over a pair a two-person change added whose ledger row a
  downgrade dropped. Downgrade refuses while any operation is stricter than
  its default or a pair a change added still exists.
- **0076** adds the merge switch's epoch and the trigger that makes
  turning it off take a second signature. Its downgrade restores the
  one-signature switch.
- **0077** drops `iam.permission.requires_dual_control` and
  `iam.dual_control_request`, which nothing read or wrote. It refuses,
  naming the count, if that table holds any row. The downgrade restores
  both.
- **0078** lets custody record a read by the product itself (SYSTEM) and
  adds the SCANNED action. Downgrade refuses once any SYSTEM or SCANNED
  row exists.
- **0079 changes existing data:** every held sample's stored triage gaps
  are rewritten to the new vocabulary (the five checks static triage now
  runs become pending, archive expansion unavailable, and the stored
  prohibited-content screening gap is removed, because it is now derived).
  Nothing is queued: triaging samples held before this release is step 5.
  Downgrade refuses once a run has started or a machine analysis exists.
- **0080** adds YARA rule sets, versions, activations and compiled builds.
  Downgrade refuses while any rule set exists.
- **0081** records what a poll asked for, who asked, its notes and deleted
  items, and a source's parser settings. Downgrade refuses while any run
  carries a request log.
- **0082** makes a persona one account on one platform and binds sources
  to a persona or an exit. Existing forum personas read platform NULL
  until someone sets it. Downgrade refuses while any source is bound or
  any persona names a platform.
- **0083** adds the two-person collection authority and its permissions.
  Downgrade refuses while any authority exists.
- **0084** adds a document legal hold's reason and who placed it, and four
  indexes (above). Downgrade refuses while any document is held.
- **0085 changes existing data:** existing egress profiles get
  `reach_changed_at` and existing bindings `bound_at` of `-infinity`, so
  authorities confirmed before it stay valid; the never-written
  `endpoint_ciphertext` column is retired by a CHECK. It adds exits,
  integration routes and their destinations, the binding history, and the
  permissions `egress.manage` and `egress.log.read`. Downgrade refuses
  while any profile carries an exit, any route or destination exists, or
  the binding history holds a row.
- **0086** adds the connection ledger, its sequence, and the grants for
  the proxy's own role `noctornal_egress` where that role exists.
  Downgrade refuses while the ledger holds a row.
- **0087** records a verification's signature form, signing primary and
  class. Existing rows read CLEARSIGNED. Downgrade refuses while any row
  is DETACHED or verified on a primary key.
- **0088** adds the vendor key registry. Downgrade refuses while it holds a
  row.
- **0089** adds a verification's key citation and attribution and the
  UNATTRIBUTED outcome, and makes the verification ledger refuse UPDATE
  and DELETE. Rows written before it stay valid. Downgrade refuses while
  any row cites a key or is UNATTRIBUTED.
- **0090** adds key lookups and their two permissions. Downgrade refuses
  while any lookup row exists.
- **0091 to 0093** add similarity spaces, their queue, and document,
  exhibit and claim vectors (built on empty tables, so they are instant),
  and `embedding.manage`. Nothing is refused on the way down: vectors are
  derived, and the next pass after an upgrade embeds again (for a meaning
  index, sending the eligible text to the model server again, audited).
- **0094** drops `collect.document.embedding`, which every row held as
  NULL.
- **0095 changes existing data** and locks `notify.delivery` for its whole
  run: it adds a stable cause, the exposure that left, the queue time and
  an event id, with cause and exposure backfilled from what the code that
  ran could have sent (a SUPPRESSED row whose detail matches none of the
  known sentences reads LEGACY). Downgrade is lossless.
- **0096 changes existing data, for good:** every stored webhook address
  in the delivery ledger is rewritten to its withheld form (scheme and
  host kept, path replaced by a fingerprint). The downgrade is a no-op,
  because the withheld text was a credential.
- **0097** adds the Jira destination, its links, events and a case's veto,
  and locks `notify.delivery` again for its run. Its downgrade drops the
  destination with its sealed credential, the links and the vetoes (the
  audit rows remain) and does not refuse.
- **0098** adds lookup providers and their exposure changes. Downgrade
  refuses while any lookup exists, and otherwise destroys the sealed keys.
- **0099 to 0101** add the lookup ledger, the provenance from an answer to
  its proposals and claims (constraints added NOT VALID, and left so), and
  planned batches, with `lookup.request` and `lookup.authorise`. Each
  downgrade refuses while any of its rows belongs to a case under legal
  hold.
- **0102** adds prohibited-content screening and its two permissions.
  Downgrade refuses while any result records a match.
- **0103 changes existing data:** every existing detonation becomes
  RECORD_ONLY, and is never dispatched or changed. It adds everything a
  real send records. Downgrade refuses while any SUBMIT row exists.
- **0104** adds forum post and member side tables. Downgrade refuses while
  either holds a row.
- **0105** adds a Telegram persona's enrolment time and constraints. **It
  refuses to upgrade**, naming the counts, when an existing Telegram
  persona has no egress profile, is registered on a venue, or shares its
  profile with another Telegram persona: give each its own profile first.
  Downgrade refuses while any persona has an enrolled session.
- **0106** adds Telegram chat and message records. Downgrade refuses while
  any chat row exists.
- **0107 changes existing data:** the Telegram platform's durable selector
  type in the comms catalogue becomes TELEGRAM_ID (it read TELEGRAM_UID,
  which is not an ontology type).

**5. After migrating, on the server.** Run `python scripts/legacy_records.py`
and keep its output: it lists the captures 0071 could not label, the Triage
claims accepted before Alpha 6 with no observation date, and the ATTRIBUTE
claims readable below their material or attached across cases. Nothing
fills or moves them (docs/00 decision 80). To triage the samples held
before this release, run `python scripts/lab_triage.py --backfill`, which
decrypts every held sample and is therefore the operator's decision, and
audited. Run `python scripts/embed_pass.py --limit 0 --max-seconds 0` once
to build the first similar wording index, and then on a schedule: the
production compose file does not run the pass yet (docs/17).

**6. A production stack: the egress proxy.** From this release the
production application network is internal, and the API, the cron loops
and the sample origin have no route to the internet. Follow
`release/egress-upgrade/README.md`: Docker Compose 2.24 or later; generate
the keys (`scripts/egress_setup.py keygen`); write the three new env files,
`egress-proxy.env`, `egress-client.env` and `postgres-init.env`, none of
them in `secrets.env`; create the role `noctornal_egress` on the existing
volume (`egress_setup.py role-sql`); run `egress_setup.py preflight`; then
`up -d --build`. The compose file gains four services: `egress-proxy`,
the only service besides caddy that reaches out, alone on the new `exits`
and `models` networks; `lab-triage`, a loop running
`scripts/lab_triage.py`; `lab-cron`, a loop running
`scripts/sample_screen.py` and `scripts/sandbox_dispatch.py`; and
`embed-pass`, a loop running `scripts/embed_pass.py`. The `cron`
loop also runs `scripts/lookup_drain.py`.

**Create the `smtp` and `webhook` integration routes before the API and
cron serve on the new code.** `egress_setup.py adopt` proposes both from
`SMTP_HOST` and `NOCTORNAL_WEBHOOK_URL`, and the passive default profile
that feeds are read through, and creates them when you type `yes`. Until
the routes exist every email and webhook delivery is held PENDING rather
than failed, and they all go out, capped per drain, once the routes exist;
feeds are refused for want of a route. The `jira`, `wkd`, `embeddings`,
`sandbox` and `lookup-<key>` routes are created under Administration,
Egress when those integrations are configured. A production process with
any outbound use and no proxy now refuses to start.

The production image now installs the distribution's gnupg, which
reports a version below the floor PGP verification enforces. Set
`NOCTORNAL_GPG_PATCHED_AS` once you have checked that its changelog
carries the fixes; until then every PGP check records NO_VERIFIER and
`pgp_verifier` says why.

**7. The least-privilege role's grants.** Where `noctornal_app` existed
when the database migrated, each revision revoked from it what its new
tables must not allow, and nothing more is needed. A role created after
the upgrade needs the grants by hand, and so does a database on which
`release/alpha6-upgrade/app-role-grants.sql` is run again: its blanket
grant gives the role full DML on every table, the new ledgers included.
Run it first, then these, as the schema owner:

```sql
REVOKE UPDATE, DELETE ON iam.dual_control_policy_change FROM noctornal_app;
REVOKE DELETE ON lab.yara_ruleset, lab.yara_ruleset_version, lab.yara_activation FROM noctornal_app;
REVOKE UPDATE, DELETE ON lab.yara_compiled, lab.yara_compiled_rejected FROM noctornal_app;
REVOKE DELETE ON collect.collection_authority, collect.collection_authority_target FROM noctornal_app;
REVOKE INSERT, UPDATE, DELETE ON collect.egress_binding FROM noctornal_app;
REVOKE INSERT, UPDATE, DELETE ON collect.egress_connection FROM noctornal_app;
REVOKE USAGE, UPDATE ON SEQUENCE collect.egress_connection_seq FROM noctornal_app;
REVOKE DELETE ON comms.pgp_key_acquisition, comms.pgp_key FROM noctornal_app;
REVOKE UPDATE, DELETE ON comms.pgp_verification FROM noctornal_app;
REVOKE DELETE ON comms.pgp_key_lookup FROM noctornal_app;
REVOKE DELETE ON notify.jira_link, notify.jira_event FROM noctornal_app;
REVOKE DELETE ON ingest.provider, ingest.provider_exposure_change FROM noctornal_app;
REVOKE DELETE ON ingest.lookup, ingest.lookup_result FROM noctornal_app;
REVOKE UPDATE, DELETE ON ingest.lookup_attempt FROM noctornal_app;
REVOKE DELETE ON ingest.lookup_batch FROM noctornal_app;
REVOKE DELETE ON lab.screening_list FROM noctornal_app;
REVOKE UPDATE ON lab.screening_hash FROM noctornal_app;
REVOKE UPDATE, DELETE ON lab.screening_result, lab.screening_review FROM noctornal_app;
REVOKE DELETE ON lab.detonation FROM noctornal_app;
REVOKE DELETE ON collect.telegram_chat, collect.telegram_message FROM noctornal_app;
```

Each line is the complement of what that revision's `GUARDED_TABLES`
lets the role keep; a role created later needs them by hand.
The proxy's own role is granted by 0086 where it exists when the database
migrates; `egress_setup.py role-sql` prints its grants for a role created
later.

**8. The system database role, for row-level security.** Before the
API serves on the new code, create `noctornal_worker`: on a fresh volume
set `NOCTORNAL_WORKER_DB_PASSWORD` in `postgres-init.env`; on an existing
cluster run `python scripts/runtime_roles.py ensure --production` as the
schema owner after migrating, which creates or repairs both runtime roles
and makes the IAM plane read-only to `noctornal_app`. Then set
`NOCTORNAL_WORKER_DATABASE_URL` in `secrets.env` for every application
service except the sample origin (the compose file blanks it there).
Production refuses to start without it, refuses it on the sample origin,
and refuses it when it names the same role as `DATABASE_URL`. Sessions
issued before 0110 are signed out; everyone signs in once more.

**9. Start, and read the readiness register.** Twenty-five rows are new,
none blocking. On an upgraded stack expect these to be red until the step
behind them is done: `egress_routes_cover_sources` until the routes of step
6 exist; `egress_boundary` in production until the proxy runs;
`embedding_wording_current` until the first pass of step 5;
`captured_documents_compartmented`, `triage_claims_within_labels` and
`triage_claims_dated` while the records of step 5 exist;
`pgp_verifier` in the production image until the gpg is attested;
`row_level_security_enforced` wherever the API still connects as the
schema owner; `role_analysis_thread_capped` on
a numpy built on Apple's Accelerate, which cannot be held to one thread;
and `forum_collection` while `NOCTORNAL_FORUM_ALLOW_DIRECT` is set. The
rest pass or carry a caveat while the feature they watch is off.

**10. Tell the people who use it.**

- A capture into a compartmented case now works, and is stored under the
  case's compartments; a case walled off for victim data still refuses
  capture. Some captures made before this release are now labelled with
  their cases' compartments (step 4, 0071), and people outside those
  compartments no longer see them.
- Forum and Telegram sources are read only under a collection authority
  recorded by one person and confirmed by a Security Officer, and only
  where the deployment declares a ceiling. A source without one is held,
  not failed.
- The delivery ledger moved from the Inbox to Administration, Integrations.
- Turning a case's merge switch off now takes a second Lead investigator on
  the case (Triage, Dual control); the deployment-wide policy is changed
  under Administration, Two-person controls by an administrator and a
  Security Officer.
- `KEY_MISMATCH` verifications recorded before this release for a
  signature by a vendor's signing subkey were a misreading; verify them
  again (docs/17, untrusted data). So should `CONFIRMED` bindings that no
  contact block ties to their holder.
- Script clients. A collection run's error class names the precise failure
  (`HttpStatusError`, `UnresolvableHost`, `DestinationRefused` and the
  like) where it said `CollectionError`. A contact block citing a document
  answers 400 or 201 where it answered 500. The capture reply and the
  proposals list carry the document's compartments. `GET
  /api/v1/collection/sources/{id}/egress` names only personas the caller
  may see and says one bit about the rest. `GET /api/v1/collection/documents`
  returns a hold's reason only to holders of `retention.manage`. Every
  analysis route takes `review_scope`, `one_mode`, `one_mode_weighting`,
  `max_venue_size` and `one_mode_min_shared`. `POST /api/v1/cases/{id}/comms/pgp/verify`
  loads the binding, the contact block and the key under the caller's
  labels before anything runs.

### Outbound connections: one client, one policy, and the egress proxy

Every outbound HTTP request now goes through one pinned client
(`pinned_http.py`), which connects only to the address it checked or
tunnels to the name through the egress proxy, bounds the whole call by one
wall-clock allowance, never retries, and never lets a credential or a body
follow a redirect off its origin. One address policy (`egress_policy.py`),
shared with the proxy, refuses cloud metadata addresses (now including
Azure's 168.63.129.16) and the deployment's own networks on every route;
private space is reached only through a rule that names it. A host with a
trailing dot or a non-ASCII name is normalised, and a numeric host name
such as `2130706433` is refused. Every outbound connection takes its route
from one function, `egress.route_for`. The egress gate refuses a
destination that has no gate record instead of treating it as in-app.

**The egress proxy.** In production it is the only way out: one internal
listener speaking HTTP CONNECT and SOCKS5, which the API and the cron loops
reach at `NOCTORNAL_EGRESS_PROXY_URL` while their own network has no route
to the internet. Persona traffic leaves only for a running collection, a
live two-person collection authority or a logout, and only to the site of
the source it serves; an act such as an enrolment or a join reaches a
source's site only under that source's own authority, and a persona with no
source yet reaches only its profile's own networks. Widening a profile or
binding a persona to another profile voids the authorities recorded before
the change. Integrations reach only the exact host and port entries an
administrator allowed, private addresses only when an entry names their
network, and a local model server only through an `embeddings` entry that
names its network. Every connection is recorded in an append-only,
hash-chained ledger that only the proxy's own database role writes. Exits
(residential pools, VPNs, Tor) are sealed for the proxy alone and never
shown again. docs/20 is the whole contract; docs/00 decisions 68, 72, 77,
84, 85 and 107 to 111 record why.

**Administration, Egress**, and `scripts/egress_setup.py` for headless
setup, create and retire egress profiles and integration routes, seal
exits, set the passive default that feeds are read through, dry-run a
destination, and read and verify the connection log within your clearance.
Two permissions: `egress.manage` (SYS_ADMIN, step-up) and
`egress.log.read` (SYS_ADMIN, SECURITY_OFFICER). Three readiness rows:
`egress_boundary` (whether the boundary is in force, and through a running
proxy whether it accepts this process's key and refuses a private
destination), `egress_routes_cover_sources` and `egress_exits_open`, and behind them
the production start refusal.

### Collection: the foundation, forums and Telegram

**The foundation (for F3 to F5).** Every adapter builds on one contract:
per-poll budgets and pacing, a custody log of what each poll asked for
(written once when the run ends), raw markup kept per item in its own
bucket and deleted with its document, parser drift recorded as a PARTIAL
run and a DEGRADED source, and 429 backoff. Run start times are recorded
from now on, and older runs say "not recorded". Sources can be added,
bound, deactivated and read from the console (Feeds, Sources). Personas
carry their platform, account id, active hours, and the pauses and locks a
platform imposes, which nothing a person does can shorten.
**Forum and Telegram sources are not read until a declared ceiling and a
two-person collection authority cover them**, public boards included; an
authority is recorded by a collector and confirmed by a Security Officer,
scoped PUBLIC_READ or MEMBER_READ, and there is no active scope because
nothing in the product posts, messages or buys. docs/16 L3 and docs/18 A3
no longer describe an ACTIVE_ENGAGEMENT control that never existed. A held
source is left out of the schedule, not recorded as a failure. The
per-persona and per-source request gap now waits the whole gap when the
host clock has stepped back, where it waited none.

**Forums (F3, F4): XenForo and MyBB.** Public threads and boards are read
on the foundation, under a confirmed authority and a declared ceiling,
through the source's own egress profile, and never from this server's own
address: with no proxy a forum source is refused before any request.
Pages are parsed in a bounded child process, because a hostile board can
serve markup the parser takes minutes over. Quotes and signatures are cut
from each post; the posts it quotes, its signature and its reactions are
kept beside it, and so are member profiles when asked for. Edits become new
versions, and a deletion is recorded only when the posts on both sides of
it are read again. Sign-in walls, anti-bot challenges, rate limits and
parser drift are each recorded as themselves, and one forum is read at a
time. MyBB times are read only under the board's declared zone and
formats. Adding a source asks for pages per poll, pages rechecked and
member pages, and for MyBB the board's zone and formats; collected forum
documents offer Forum details. The authenticated forum path is not built.

**Telegram (F5).** Monitoring over MTProto with Telethon, behind the
collection authority, the egress proxy and the AMBER ceiling: personas with
a sealed login enrolled on the server with `scripts/telegram_persona.py`,
chats added by username or id, an attended join, a membership check, a
rebind, the poll itself, a console section (Feeds, Sources, Telegram chats)
and a readiness row. A direct route is refused in every environment. A
Telegram persona keeps one egress profile for life, and no two share one.
A chat's provenance follows how it is read (OPEN_GROUP without joining,
PERSONA_PARTY as a member). No media is downloaded. The comms catalogue's
Telegram entry now names the ontology's TELEGRAM_ID. docs/16 C18 lists what
the adapter assumes about Telegram, and docs/17 F31 is the operator's
end-to-end check.

**Retention and holds on collected documents.** A legal hold can be placed
on a collected document, and on every earlier version, with a reason that
only those who place and lift holds can read. A hold on any case that
cites a document holds it too, and a purge never runs past one. A purged
document loses its title, address, author identities, raw markup and its
forum and Telegram side rows. A hold placed while a purge runs can no
longer report success on a document the purge destroyed. Form tokens in
collected markup are scrubbed in linear time on hostile pages.

### Analysis

- **Accepted ties only (L3).** Every measure can be computed over the ties
  a reviewer has accepted, and the result lists what it left out by review
  state (unreviewed proposals, disputed, rejected, superseded). Runs under
  this scope are stored, cached and charted apart from the default.
- **Forums and wallets projected to entities (F2).** Forums and channels,
  and wallets and transactions, can be projected to ties between the
  entities they link: co-posters, co-controllers, and a payer's controller
  to a payee's. A shared venue counts less the more entities share it, two
  memberships tie only if they overlapped in time, a venue over the chosen
  limit draws nothing and is named, and every exclusion is listed. Derived
  ties are marked derived, never stored and never drawn on the graph. A
  view that would derive more than 50,000 ties, or compare more than
  1,000,000 dated periods, is refused before any work. Conversations stay
  with the Comms pane's co-participation view.
- **Roles (F1).** A Roles card finds entities in the same position (CONCOR,
  one to four splits), states the fit first, shows each relation's block
  densities with the tied blocks marked in words, and lists pairs alike but
  not tied as leads. numpy runs on one BLAS thread per process, and the
  readiness row `role_analysis_thread_capped` says whether that held.
- The pane checks whether the runs on screen still hold with one request
  instead of one per card. New routes: `GET /analytics/currency`,
  `GET /analytics/concor` and `GET /analytics/concor/latest`; new limits
  `analytics.one_mode` and `analytics.concor`.

### Similarity search (F6)

Search gains a Match choice: Exact words as before, Similar wording, and,
when an operator configures a model server, Similar meaning. Similar
wording runs on this host and sends nothing anywhere: it finds reposts,
light edits and the same passage written in Cyrillic or in any common
transliteration, and shows each hit as a near duplicate, much of the same
wording or some shared wording, with the passages the texts share quoted as
the hit writes them, never as a bare score. Every collected document,
exhibit and live claim has a Similar button. Similar meaning is off unless
configured; it never receives compartmented material, victim data or
anything above its declared ceiling, any server outside this host needs a
written authority (always, in production), every batch and query is
audited before it is sent, and a server that answers with something other
than vectors fails that batch without stopping the rest. Administration,
Embeddings rebuilds, activates, retires and rechecks the indexes
(`embedding.manage`); a retired index is not replaced until someone presses
Rebuild. `scripts/embed_pass.py` keeps the indexes filled.
`collect.document.embedding`, which nothing ever wrote, is removed.

### Comms: detached signatures, vendor keys and key lookups (F10)

- The verification queue shows what was checked, when and with what
  outcome, to readers allowed to see the check, and Verify this claim fills
  the Verify form with the claim it confirms.
- Detached signatures can be checked beside the file they sign (upload the
  file itself; a pasted copy can lose Windows line endings). A signature
  made by a signing subkey now confirms a claim of the published primary
  key. gpg must be 2.4.9 or later, or an attested patched build, and never
  starts an agent; the readiness row `pgp_verifier` says which.
- Vendor keys can be added to a case by paste or file, with where they
  were obtained, and their fingerprint confirmed against a contact block
  line or a named publication. A binding is confirmed only when a cited
  contact block ties the key to its holder; otherwise the check is
  recorded as UNATTRIBUTED, and the verification ledger can no longer be
  rewritten or deleted.
- Vendor keys can be looked up in a Web Key Directory. This is off by
  default, goes only to directories an administrator names on the `wkd`
  route, and each lookup is asked for by one person and approved and sent by
  another, each confirming who they are when their sign-in is not recent.

### The Lab: static triage, YARA, screening and the sandbox

**Static triage and fuzzy hashing (F11).** After a sample is submitted,
static triage computes its imphash and Rich header hash, its ssdeep and
TLSH fuzzy hashes, and scans it with every active YARA rule set. It runs
outside the upload, in child processes started without the deployment's
secrets and limited in time (on Linux in memory and file writes too, and
on Linux such a child can still read those secrets from other processes of
the same user; the readiness page says so). Every read of the bytes is
verified against the recorded SHA-256 and written to the access ledger,
naming who asked or the product itself. Findings are the Lab's and never
reach a case by themselves: a hash reaches one only when an analyst
proposes it, and a YARA family only as an analyst's assessment with a
confidence. Similar samples finds samples by imphash, Rich header, ssdeep
score, TLSH distance and shared rules, among the samples you may see, and
the queue can be searched by a hash. ssdeep and TLSH are ported into the
tree and held to the reference implementations' vectors.

**YARA (F12).** Rule sets are labelled and versioned in the Lab's Rules tab,
uploaded by a malware analyst with their licence (`sample.yara.manage`),
and activated from Oversight by a Security Officer who did not sponsor
them (`sample.yara.activate`), who writes down the licence clearance when
the source asks for review. Compiled builds are an insert-only history
this host checks before loading. Retrohunt is manual and scoped to what you
may see.

**Prohibited-content screening (F13).** Every held and incoming sample is
compared, by exact md5, sha1 and sha256, with hash lists a Security Officer
imports. Nothing can be imported until counsel's authority to hold them is
recorded (`NOCTORNAL_HASH_SET_AUTHORITY`) alongside the ingest policy. A
match takes the sample out of the Lab for everyone and for good, preserves
its bytes under a legal hold (or never stores a submission where rejected
material is destroyed), voids its retrieval authorisations, refuses any
waiting detonation, and alerts the Security Officers and the designated
person without content. The officer reviews each match under Oversight.
Screening compares exact hashes against the lists this deployment imported:
no match does not mean the material is lawful to hold.

**Sandbox (F14).** A detonation can now be sent to one self-hosted CAPEv2
through the `sandbox` integration route, as the encrypted archive only, by
the sandbox worker. A second person signs it off in the product when the
sandbox is exposed or the sample's network route or analysis machine is
live. The worker refuses a CAPE that answers without a token, records
exactly what left and what came back, never resends, and records CAPE's
report as a machine analysis whose selectors reach a case only through the
proposal path. A report is read as hostile input: a part the reader does
not understand is recorded as a gap, and a report that cannot be fetched is
given up after the configured wait instead of being retried for ever.
Record-only requests are unchanged and are never sent, and every detonation
recorded before this release is one.

### Integrations and lookups (F7, F8, F15)

- **Administration, Integrations** shows every outbound channel with its
  egress route, an outbox with drain and retry, and the delivery ledger,
  moved from the Inbox, with a cause and the exposure that left for every
  delivery. An account that manages only integrations opens straight onto
  it. Webhook addresses are withheld. SMTP and webhooks leave by the
  integration routes `smtp` and `webhook`, and a missing route holds
  deliveries instead of failing them. Webhooks follow no redirect and read
  neither HTTP_PROXY nor HTTPS_PROXY.
- **Jira** is an opt-in notification channel: one operator-declared
  destination on the `jira` route (`NOCTORNAL_JIRA_NETWORK` names a
  private Data Center network), with a sealed credential, a ceiling, field
  exposure, a per-case veto and idempotent issue links. Its answers are
  read as hostile, and a Jira failure never stops the other notices.
  Nothing comes back from Jira.
- **Outbound lookups**: a provider registry (VirusTotal v3, Shodan host,
  MISP restSearch) under
  Administration, Providers, with sealed keys bound to their origin and
  route. Each provider has an exposure level (NONE, VENDOR or PUBLIC);
  lowering it takes a second administrator, whose approval is bound to the
  address approved, and moving a provider asks again. The host switch
  `NOCTORNAL_OUTBOUND_LOOKUPS` ships off. A VENDOR or PUBLIC lookup waits
  for a named colleague's sign-off in the product (Records, Lookups).
  Personal data is refused, and a sample's hash leaves only once the
  sample is screened with no match. Quotas are counted from the attempt
  ledger, answers are cached per case and raised as Triage proposals with
  Show answer and File as exhibit, and NONE batches ("Look up all" on an
  entity, cancellable) are sent by `scripts/lookup_drain.py` in the cron
  loop. Permissions `lookup.request` and `lookup.authorise`.
- Readiness rows `notify_outbox_draining`, `jira_destination` and
  `outbound_lookup_providers`, none blocking.

### Governance: two-person controls, compartments and retention

- **Two-person controls (F9).** Administration has a Two-person controls
  section: each operation that takes two people, who asks, who signs
  second, how long a signature lasts, whether anything enforces it yet,
  which permission pairs no role may hold, the changes waiting and their
  history. Changing any of it takes two people: an administrator proposes,
  a Security Officer who is not also an administrator countersigns, and the
  administrator applies it. The database accepts a policy write only as
  part of the change that accounts for it. Merges can be set to need a
  second signature on every case in the deployment. A Security Officer who
  administers nothing reviews waiting changes under Oversight, Two-person
  changes, and is notified without the justification being quoted.
- **Countersigner protection.** For seven days after someone else resets or
  re-enrols an account's credentials, reactivates or unlocks it, or gives
  it a role that countersigns, that account cannot countersign a policy
  change, and the refusal says who did what and when (UTC); the database
  checks it again when the change is applied. Approval requests can no
  longer be rewritten after they are raised or decided.
- **The case merge switch is on screen (F9b).** Triage, Dual control shows
  and sets whether a case's merges need a second signature. Turning it on
  takes one signature; turning it off takes a second Lead investigator on
  the case, approved against the switch as it stands.
- **Retired (F9c):** `iam.permission.requires_dual_control` and
  `iam.dual_control_request`, which nothing read or wrote.
- **Compartments.** The compartment registry reads its bound columns from
  the catalog, so a column any later migration binds is guarded without
  restating the guard, and the readiness row `compartment_bindings_intact`
  watches it. Capture works in compartmented cases (L1): a captured
  document is stored under its case's compartments, and every list, search,
  watch hit, claim card and Triage read checks them.
- **Leftovers.** Triage claims written under older rules are listed by
  `scripts/legacy_records.py` and counted on the register (L2).
  `ingest.record` has an index on `duplicate_of` (L4). MEGA, matrix.to,
  web.telegram.org chat and twitter hashbang links keep their identity, a
  MEGA key or a Telegram Web login token never becomes part of a selector,
  links in prose lose trailing punctuation, and existing selectors are
  listed, not rewritten (L5). The two seeded retention rationales no longer
  cite design documents on screen (L6). Contact blocks citing a document no
  longer answer 500. Relabels and triage clicks no longer rebuild a
  document's text index, and a purge empties it.

### Row-level security (S1)

Row-level security now stands behind the access gate on 66 tables: the
case record, entities, ties, exhibits, claims, exhibit links and custody;
hypotheses and their evidence, assumptions, working sets and merges;
collected documents and everything that hangs off them, forum and Telegram
side tables included; Triage's proposals, watches and their hits; the
deception records; stored analysis runs and the saved canvas; the Lab
(samples, runs, detonations, screening results, preservation
authorisations and YARA rule sets); the communications records (bindings,
contact blocks, conversations, messages, the PGP registry and ledger and
the stoplist); and selectors, tags, tombstones, merge records, two-person
requests and the vectors of claims and exhibits. A query that forgets the
gate's check, or a statement injected into a request, sees only what that
user may read. The policies mirror the gate: assignment, clearance with a
break-glass raise, compartments, and an element's labels composed over its
case's. A row that belongs to no case (a collected document, a YARA rule
set, a Lab sample's own labels) is held to the reader's case-less ceiling,
so a grant on one case never raises it. The verb and the step-up stay in
the application (docs/00 decisions 137 to 151).

The API now runs on two database roles besides the owner. Requests use
`noctornal_app`, which reads through the policies and can no longer write
accounts, sessions, roles, assignments, break-glass grants or download
tickets; sign-in, administration and ticket issue run on a separate system
connection as `noctornal_worker`, which bypasses row security and owns
nothing, so it still cannot switch off the append-only triggers. Each
request's connection is bound to its session by a proof derived from the
session token, which a statement inside the request cannot forge. Work
that must see every row (purges, legal holds, lock extension, merges, the
counts of withheld material, sample intake, minimisation, ingest scoring,
the readiness counts and every script) runs as a named system purpose.

Fifteen tables are not under row security yet, each with the work it
needs named in `rls_registry.py` and docs/17 F51: the audit log, Telegram
chats, the ingest records, the lookup ledger and the notification tables.
On those, a statement injected into a request still reaches every row the
request role can.

Converting the readers found and fixed several that failed open. A
lookup read its entity's and sample's labels through joins that a hidden
row drops, so a selector on an entity above the requester read at the
case's label and could have been sent to a provider; it now reads the
labels whatever the requester may see. Registering, activating and
rechecking a similarity index, and the console's embedding pass, ran as
the administrator and saw only their cases: an administrator on no case
registered an index with no exhibits or claims, and activating one deleted
their queue entries. Every readiness count now covers the whole
deployment. The sign-off notice for a Lab analyst's detonation request
carries the case's labels; the request used to fail. Minimisation drops
every message body of a conversation and reports that count. A legal hold
on an exhibit is placed whatever the officer's own clearance, and a hold
that finds nothing is refused instead of reported as placed. The saved
graph layout no longer returns entities the reader cannot see, and merge
counts are the reader's.

### The readiness register

Twenty-five new rows, none blocking, bringing the register to 43:
`compartment_bindings_intact`, `captured_documents_compartmented`,
`triage_claims_within_labels`, `triage_claims_dated`, `egress_boundary`,
`role_analysis_thread_capped`, `dual_control_policy_changeable`,
`sample_static_analysis`, `yara_rules_active`,
`collection_sources_configured`, `collection_authority_current`,
`egress_routes_cover_sources`, `egress_exits_open`, `pgp_verifier`,
`pgp_key_directory`, `embedding_wording_current`,
`embedding_meaning_endpoint`, `notify_outbox_draining`,
`jira_destination`, `outbound_lookup_providers`,
`prohibited_content_screening`, `sandbox_integration`, `forum_collection`,
`telegram_collection` and `row_level_security_enforced`. Each counts and never names, and none counts a
row a label hides from some administrator.

### Dependencies and development

numpy, selectolax and pefile are installed with the API, urllib3, certifi
and idna are declared rather than inherited, and cryptography 47 or later
is required; Telethon and python-socks are the `telegram` extra and yara-x
the `yara` extra. Every pin is in `constraints.txt`, and NOTICE.md lists
each new distribution with its licence, reproduces lexbor's notice, and
carries the TLSH and ssdeep notices for the ports in `fuzzyhash.py`. CI's
test job has two legs: "Tests and migrations" with every extra, and "Tests
without optional extras", which runs the tests marked `extras_absent`; if
branch protection lists required checks, add the second. The migration
round-trip tests run first in a suite, because they migrate the database
the rest use. New suites cover the outbound contract against a stub proxy
and against the real one.

### Known and not done

Recorded in docs/17 rather than fixed here: no route or script sweeps
collected documents past their clock (F30); a webhook signature carries no
timestamp (F28); a persona can be created on a profile that cannot carry
persona traffic, which readiness flags and the proxy refuses; watches match neither forum signatures nor Telegram chats; the
object stores are reached outside the egress routes; and the second person
on a case's merge switch has no seasoning rule, which is open question 12
in docs/00. Fifteen tables are not yet under row-level security (F51),
and the schema owner's password still reaches the runtime services (F52).

## Alpha 6: 2026-09-24

Everything since Alpha 5.2, ending in a review, the rest of that review's
findings, and the checks before tagging. The work of September comes
first: the program can be deployed as a service (`infra/production`), the
API can run as a database role that cannot switch off the audit
triggers, the console holds no credential, roadmap items 8 to 12 landed
(item 13's scheduler is the Wave 1 cron, and its adapters stay unbuilt),
and the documentation was cut to what is true. Then the 2026-09-22 review
of the console and the code behind it, which verified 229 problems. The
first fixes took 75 of them, all twelve criticals among them, and a
second review of those fixes found 43 more, all fixed. The release checks
then ran the installer on a clean machine and found the development stack
publishing Postgres, Redis, MinIO and Mailpit on every interface, behind
the passwords written in its compose file; it publishes them on 127.0.0.1
only now. Last, the other 154 findings were closed before tagging rather
than left for the next release, with the seven gaps the known-open list
named (among them a closed case that still accepted writes, and no
password reset anywhere) and six pieces of security work, DNS-rebinding
protection for collection among them, and a review of that pass found
50 more problems, all fixed before tagging. The entries below run
newest first, from that review back to Wave 1.

The owner took four decisions during the review (docs/00, 61 to 64). A
rejected malware sample is kept, encrypted and under a legal hold, instead
of destroyed, and getting it back takes two people. The role that was
called Case owner is shown as Lead investigator and stays separate from
the Security Officer: the Lead investigator reveals victim PII only under
an authorisation the Security Officer alone grants, the Lead investigator
or the administrator invokes break-glass and the Security Officer alone
reviews it, and no role may hold both halves of either pair. The archived
MinIO build stays pinned, with the risk accepted in writing, and the
readiness register now proves that the object store refuses to delete a
locked object instead of reading the bucket's configuration. Three more
came with the last pass: a password is reset by an administrator, never
by an emailed link; a CLOSED or ARCHIVED case is read-only for its
content while its governance still works; and the API no longer grades a
claim that arrives without one.

Still alpha, still not audited, and still not lawful to operate against
real material until the five blocking items in docs/16 (L1 to L5) are
settled by somebody outside this codebase. Alpha 5.2 stands at Alembic
0059, so an upgrade applies nine revisions, 0060 to 0068, and three of
them change existing data in ways a downgrade does not undo: 0062 revokes
victim-PII authorisations, 0064 rewrites tie confidences, raising ties an
analyst had lowered, without an audit event for any tie it changes, and
0067 sets the review state of the ties entered before it, with an audit
event for each. An existing deployment has steps to take before it
serves again, among them a query to run before migrating; they are the
next subsection.

3448 tests (`def test_` functions); 5051 collected items on
a live stack, 5040 passed and 11 skipped here (the
least-privilege role tests, which need a database initialised with
`NOCTORNAL_APP_DB_PASSWORD`).

### Upgrading from Alpha 5.2

An Alpha 5.2 deployment is the development stack (`infra/docker-compose.yml`,
started by `release/install.sh`, `release/install.ps1` or the launch
scripts), or the same program pointed at your own Postgres, Redis and MinIO
through `.env.local`. Alpha 5.2 stands at Alembic 0059, so this upgrade
applies nine migrations, 0060 to 0068. `infra/production` did not exist in
Alpha 5.2; step 9 is for a stack deployed from it since. Take the steps in
this order. Re-running the installer, or a launch script, performs steps
5 and 6 and starts the API, so run one only once step 4 is done, and never
before step 3, which has to happen before anything migrates. Each step
says what the installer does and how to do it by hand.

**1. Stop the API, and back up.** If you also run a sample origin (a
second process of this code, with `NOCTORNAL_PUBLIC_ORIGIN` set to the
value of `NOCTORNAL_SAMPLE_ORIGIN`), stop it too. Three of the nine
migrations change existing data and a downgrade restores none of them
(0062 revokes authorisations, 0064 rewrites tie confidences, 0067 sets
ties' review state), and 0063's downgrade refuses once any sample is
preserved, so the backup is the way back. The
database, from the repository root:

```sh
docker compose -f infra/docker-compose.yml exec -T postgres pg_dump -U noctornal -Fc -f /tmp/before-alpha6.dump noctornal
docker compose -f infra/docker-compose.yml cp postgres:/tmp/before-alpha6.dump ./noctornal-before-alpha6.dump
```

The dump is written inside the container and copied out, so the same two
lines work in bash and in Windows PowerShell, whose `>` would re-encode a
dump piped through it; `pg_restore` reads the file back. On your own
Postgres, run the same `pg_dump -Fc` against it.

The evidence and raw buckets, with the `mc` that ships inside the MinIO
server image (the credentials are the development compose file's own):

```sh
docker compose -f infra/docker-compose.yml exec -T -e MC_HOST_local=http://noctornal:dev_only_change_me@127.0.0.1:9000 minio mc mirror local/noctornal-evidence /tmp/before-alpha6/evidence
docker compose -f infra/docker-compose.yml exec -T -e MC_HOST_local=http://noctornal:dev_only_change_me@127.0.0.1:9000 minio mc mirror local/noctornal-raw /tmp/before-alpha6/raw
docker compose -f infra/docker-compose.yml cp minio:/tmp/before-alpha6 ./minio-before-alpha6
```

Measured on a throwaway stack running the Alpha 5.2 compose file: both
buckets came out byte for byte. Both copies stay inside their containers
until you remove them (`exec -T postgres rm /tmp/before-alpha6.dump` and
`exec -T minio rm -r /tmp/before-alpha6`, after the same
`docker compose -f infra/docker-compose.yml`). On your own MinIO, mirror
the same two buckets with your own `mc`. The samples bucket is left out on
purpose: it holds live malware, and a copy of it sits where no rejection
reaches, so copy it only if counsel has said to.

Copy `.env.local` with the database, now and every time you back the
database up: a dump restored without it has lost more than its sign-ins.
Its `NOCTORNAL_TOTP_KEK`, and any retired key in
`NOCTORNAL_TOTP_KEK_RETIRED`, seals every column `security/sealed.py`
lists: each enrolled authenticator's secret, each persona's collection
credential, each stored victim credential, the data key of every sample,
preserved samples included once there are any, and an egress profile's
endpoint, a column nothing writes yet. Without the key
that sealed them none of those opens again: no enrolled account can sign
in (login answers 503), and no persona credential, victim credential or
sample can be read again. Nothing recovers them short of the key. Keep
the copy as carefully as the dump, because together they open all of it.

**2. Get the code, and keep `.env.local`.** Update the checkout to
`v0.6.0-alpha`, or unpack the release zip. The zip carries no `.env.local`,
and the installers write a new one, with a new TOTP key and a new ingest
pepper, whenever they find none. A new key opens none of what the old one
sealed (step 1): sign-in answers 503, no persona credential, victim
credential or sample can be read again, and the
`kek_ring_opens_stored_secrets` readiness row goes red. A new pepper
invalidates every issued ingest key, and a credential searched for or
ingested again no longer matches the victim-credential fingerprints
already stored. If you unpack into a new folder, copy `.env.local` into it
before running anything there. The compose file names its project
`noctornal`, so a new folder attaches to the same Docker volumes. The
installers now install the exact versions listed in `constraints.txt` at
the repository root, which the tag and the zip carry, and stop if it is
missing; a virtual environment made under Alpha 5.2 is brought to those
versions the next time an installer runs. By hand, add
`-c constraints.txt` to each `pip install`.

**3. Record the ties migration 0064 will change.** 0064 (step 6) sets
every tie's confidence to the highest grade among its live claims and
writes no audit event for the ties it changes, so the upgraded database
keeps no record of what they held before (step 1's dump does, but only as
a whole database). It also raises a tie an analyst
had lowered with a correction beneath a claim that is still live. Before
anything migrates, and with the API still stopped, save the list from the
repository root:

```sh
docker compose -f infra/docker-compose.yml cp release/alpha6-upgrade/0064-ties-before.sql postgres:/tmp/
docker compose -f infra/docker-compose.yml exec -T postgres psql -U noctornal -d noctornal -f /tmp/0064-ties-before.sql -o /tmp/ties-before-alpha6.txt
docker compose -f infra/docker-compose.yml cp postgres:/tmp/ties-before-alpha6.txt ./ties-before-alpha6.txt
```

Keep the file with the backup. Each row is a tie the upgrade will change:
its case, the value it holds now, the value it will hold, its latest
confidence correction, `analyst_lowered` (an analyst's correction set
today's value and the upgrade will raise it) and `soft_deleted`. The query
reads and changes nothing and runs on the Alpha 5.2 schema; on your own
Postgres, run the same file with `psql`.

**4. Add the new settings to `.env.local`.** The installers leave an
existing `.env.local` untouched, so it lacks the lines a fresh install now
writes:

```sh
INGEST_BUCKET=noctornal-raw
PRESERVE_BUCKET=noctornal-preserved
NOCTORNAL_REJECTED_SAMPLE_DISPOSITION=preserve
NOCTORNAL_MAX_EVIDENCE_BYTES=256MB
NOCTORNAL_MAX_SAMPLE_BYTES=64MB
```

- `INGEST_BUCKET` and `PRESERVE_BUCKET` are the defaults the code already
  uses, written out so they can be seen.
- `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION` is `preserve` when unset.
  `destroy` restores Alpha 5.2's behaviour and belongs only where counsel
  has said rejected material must not be kept (docs/16 L1); a legal hold on
  the sample or its case still refuses a destruction. Any other value
  refuses every rejection that disposes of the bytes until it is corrected.
- The two caps. Alpha 5.2 accepted exhibits and samples up to 256 MiB each.
  Left unset, both stay at 256 MiB and the register's
  `evidence_size_cap_declared` row is red. The lines above keep exhibits at
  256 MiB and lower samples to 64 MiB; declare `NOCTORNAL_MAX_SAMPLE_BYTES=256MiB`
  to keep what you had. The units are binary (`256MB` is 256 MiB). A value
  that is not a size, or is outside 1 MiB to 64 GiB, stops the API from
  starting, and a changed value takes effect only at a restart.

The other settings this release reads are new too, and a development
stack needs none of them:

- `PRESERVE_ENDPOINT`, `PRESERVE_ACCESS_KEY` and `PRESERVE_SECRET_KEY`, the
  preservation store's account. Unset, each falls back to its `SAMPLE_*`
  value and then to `MINIO_ENDPOINT`, `MINIO_ACCESS_KEY` and
  `MINIO_SECRET_KEY`, which suits the development stack, and the register
  says it is using the fallback. If you gave `SAMPLE_ACCESS_KEY` an account
  limited to the samples bucket, every rejection is refused with
  AccessDenied until these three name an account that may write, read and
  set a legal hold in the preservation bucket.
- `PRESERVE_SECURE`, which falls back to `SAMPLE_SECURE` and then to plain
  HTTP, never to `MINIO_SECURE`.
- `NOCTORNAL_TOTP_KEK_ID` (default `env:v1`) and
  `NOCTORNAL_TOTP_KEK_RETIRED` (default empty), the key ring. Leave both
  alone until you rotate the key; the runbook is in `security/envelope.py`.
- `EVIDENCE_LOCK_HORIZON_DAYS` (default 3650), how far ahead one step may
  lock an exhibit in storage. An exhibit is now locked to its case's
  retention date when that is later than the 365 days from lodging, and
  extending the date lengthens every exhibit's lock, never beyond this
  many days from the day it is done. Nobody can shorten a COMPLIANCE
  lock, which is why it has a ceiling.
- `NOCTORNAL_ENV`. Only the exact value `production` means anything: it
  makes the API refuse to start on a development secret, and
  `infra/production` sets it. Leave it unset here.

**5. Create the preservation bucket, with object lock.** Object lock can
only be switched on when a bucket is created.

On the development stack, run `docker compose -f infra/docker-compose.yml
up -d`, which the installers and the launch scripts also run. Its
`minio-init` runs on every `up` and now creates `noctornal-preserved` with
object lock. Measured on a throwaway stack built from the Alpha 5.2 compose
file: after `up -d` with this release's file, the bucket existed with
object lock on, both readiness proofs passed against it, and a held write
made the way a rejection makes it succeeded.

On any other MinIO, create it yourself, with no default retention (a
preserved sample is protected by a per-object legal hold, not a retention
period):

```sh
mc mb --with-lock <alias>/noctornal-preserved
```

If a bucket of that name already exists without object lock, `mc mb
--ignore-existing --with-lock` reports success and changes nothing, and
every rejection into it is refused as a bucket that "would not take a legal
hold". It has to be removed and created again. To check a bucket, `mc stat
--json <alias>/noctornal-preserved` shows `"ObjectLock":{"enabled":"Enabled"}`.
Do not rely on `mc retention info --default`: on a correctly locked bucket
with no default rule it prints "Object locking is not enabled." (measured).

The same `up -d` replaces the MinIO images. Both compose files now pull
`quay.io/minio/minio:RELEASE.2025-04-22T22-12-26Z` and
`quay.io/minio/mc:RELEASE.2025-08-13T08-35-41Z`, because Docker Hub's
`minio/minio` and `minio/mc` stopped answering anonymous pulls (the MinIO
entry below). A stack that ran `minio/minio:latest` may have been on a
newer server than the pin: on the build machine that tag was
`RELEASE.2025-09-07T16-13-09Z`. The throwaway stack moved from that release
to the pinned one on the same volume, started, and served an object the
newer release had written. That is one small volume and not a proof for
yours, which is one more reason for step 1.

The same `up -d` recreates the other containers from this release's file
too, and keeps their data volumes. Mailpit is pinned to
`axllent/mailpit:v1.31.0` instead of `latest`. It publishes every port on 127.0.0.1
only, so a tool on another machine that reached the stack's Postgres,
Redis, MinIO or Mailpit no longer can, while everything on the host itself
carries on. Until it runs, a stack keeps the old bindings on every
interface, with the passwords written in the compose file. To reach the
MinIO console or Mailpit from another machine, use an SSH tunnel (for
example `ssh -L 9001:127.0.0.1:9001 you@the-host`) rather than changing
the binding back: Docker forwards a published port ahead of the host
firewall, so ufw would not close it. And Redis now refuses writes at its
memory cap instead of evicting the rate limiter's meters, so the
RATE-LIMIT REDIS EVICTS KEYS line no longer appears when the API starts,
and `redis_limiter_store` passes on the bundled stack.

An existing `.env.local` keeps `localhost` in `DATABASE_URL`, `REDIS_URL`,
`MINIO_ENDPOINT` and `SMTP_HOST`, because the installers never rewrite
it, and it still works. A new one names `127.0.0.1`, and on Windows that
matters: with Windows' default address preferences `localhost` resolves
to `::1` first, nothing listens there now, and the refused attempt costs
about two seconds on every new connection to Postgres or MinIO before the
client tries 127.0.0.1. On Windows, change `localhost` to `127.0.0.1` in
those four lines. On Linux nothing needs to change.

**6. Apply the migrations.** From the repository root, with `DATABASE_URL`
set to the schema owner's DSN (the value in `.env.local`):

```sh
.venv/bin/alembic upgrade head        # Windows: .venv\Scripts\alembic upgrade head
```

The installers and the launch scripts run this too. Each revision is its
own transaction, so a refusal keeps every revision before it and nothing
of its own. What each one does to an existing database:

- **0060** grants the least-privilege role `noctornal_app` what it needs,
  and does nothing where that role does not exist, which is every Alpha 5.2
  stack. The role is created only when Postgres initialises a fresh volume
  with `NOCTORNAL_APP_DB_PASSWORD` set (`db/README.md`). A role created
  after this upgrade gets nothing from running `alembic upgrade head`
  again, because Alembic never re-runs a revision it has recorded; run
  `release/alpha6-upgrade/app-role-grants.sql` with `psql` as the schema
  owner instead, which applies 0060's grants and 0063's revoke.
- **0061** adds `lab.download_ticket`, the one-shot ticket a Lab download
  now crosses to the sample origin on.
- **0062** shows `CASE_OWNER` as Lead investigator. The key is unchanged,
  so no permission check, case assignment or script that reads it moves.
  It takes `victim_pii.authorise` from that role and gives it
  `victim_pii.reveal`, which no role held before, so the reveal that
  refused everyone under Alpha 5.2 now opens for a Lead investigator under
  a live authorisation and a step-up, and authorising is the Security
  Officer's alone. It adds `iam.separated_duty`, whose trigger refuses any
  grant that would give one role both halves of a two-person control.
  Then it **revokes** every live victim-PII authorisation whose grantor
  holds no current assignment on that case under a role that may
  authorise: every one a Lead investigator granted a co-lead, and any
  granted by an officer who has since left the case or whose assignment
  has expired. Each revocation writes a `PII_AUTHORISATION_REVOKED` audit
  event (actor SYSTEM) naming both people and the reason. The grantee's
  next reveal answers 451, and the Security Officer grants a new
  authorisation if one is still wanted. Those granted by a Security
  Officer still assigned to the case stand, and expired ones are left
  alone. A downgrade puts the old grants back and leaves the revocations
  in place. It refuses, by name, a database where some role would hold
  both halves of a pair, which happens only where role grants were edited
  by hand: revoke one half and run it again.
- **0063** adds the columns and the authorisation table for preserved
  samples, and two step-up permissions: `sample.preserved.authorise`
  (Security Officer) and `sample.preserved.retrieve` (Lead investigator).
  Its downgrade refuses while any sample is preserved.
- **0064** makes a tie's confidence the highest grade among its live claims
  about the tie (LOW when none grades it), holds it there with triggers,
  and backfills every edge whose stored value disagreed, writing no audit
  event for any of them (step 3 kept the record). Under Alpha 5.2 the API
  stored every new tie as LOW whatever the analyst chose, so expect ties
  to move to the grade their claims carry. A tie an analyst lowered with a
  correction beneath a claim that is still live goes back up to that
  claim's grade; the correction, the value it stated and its
  `EDGE_UPDATED` audit row are kept. A direct `UPDATE` of
  `core.edge.confidence` is refused from here on. A downgrade drops the
  triggers and does not restore the old values. A demo estate seeded
  before this revision gets the seed's grades back with
  `scripts/seed_showcase.py --owner-email you@example.com --regrade`.
- **0065** adds two trigram indexes, on `core.selector.raw_value` and
  `core.evidence.title`, for fragment search.
- **0066** adds `iam.app_user.must_change_password`, false for every
  existing account, so everyone signs in as before. An administrator's
  password reset sets it (step 8).
- **0067** gives the ties entered before this release the review state
  this release gives a tie when it is made. Under Alpha 5.2 nothing set a
  tie's review state, so every tie read PROPOSED and every node wore the
  unreviewed-proposal ring. A live tie whose founding claim is a
  person's, or which a reviewer accepted from Triage, becomes ACCEPTED,
  with an `EDGE_REVIEWED` audit event each (actor SYSTEM, "by the Alpha 6
  upgrade"), which the tie inspector's Review history shows. A tie
  founded on a machine's claim that nobody accepted stays PROPOSED. A
  downgrade leaves the states and the events as they are.
- **0068** lets a one-shot download ticket name an exhibit as well as a
  sample, which is how an exhibit of attacker markup (a captured email,
  page or HAR) is now produced through the sample origin (step 8). It
  changes no existing row, and its downgrade deletes the exhibit tickets,
  which are one-shot and short-lived.

Then list the lowered ties for the analysts:

```sh
docker compose -f infra/docker-compose.yml cp release/alpha6-upgrade/0064-ties-after.sql postgres:/tmp/
docker compose -f infra/docker-compose.yml exec -T postgres psql -U noctornal -d noctornal -f /tmp/0064-ties-after.sql -o /tmp/ties-lowered-alpha6.txt
docker compose -f infra/docker-compose.yml cp postgres:/tmp/ties-lowered-alpha6.txt ./ties-lowered-alpha6.txt
```

Each row is a tie whose latest live confidence correction states a lower
grade than the tie now holds, with who made the correction and when. A
tie the analyst lowered and later put back is not listed. A tie
corroborated at a higher grade after the correction is, and its rise may
be deserved, so each row wants an analyst's judgement rather than a redo.
To lower a tie again: add a claim at the lower grade (the tie inspector
has the control), then retract the claim that grades it higher.

**If a downgrade is refused.** A downgrade below 0063 on a database that
holds a preserved sample undoes 0068 to 0064, commits each, and stops at
0063 with 0063's refusal. No release runs on that state: the tie rule and
its triggers are gone, so a confidence correction that would change a
tie's grade fails with a 400, and a claim added or retracted no longer
moves its tie. Run `alembic upgrade head` to return to 0068, which derives
every tie again. Going back to Alpha 5.2 once a sample is preserved means
restoring step 1's backup, and each preserved copy then stays in
`noctornal-preserved` under its hold, named by no row, where nothing in
the product can delete it.

**7. Start the API and read the readiness register** (Administration in the
console, or `GET /api/v1/admin/readiness` as a system administrator,
signed in within the last 15 minutes: an older session gets 403
"re-authentication required", and signing in again cures it). A
sample origin starts on the new code too, with the same settings as the
API, step 4's included: a Lab download now reaches it on a one-shot ticket
(0061) that only the new code redeems, and it is the process that reads a
preserved sample back out of the preservation store. Rows that are new or
stricter, and may be red on an upgraded stack:

- `preservation_bucket_object_lock`, new. Red with `NoSuchBucket` until
  step 5 is done, and red when the bucket is not locked or the account
  cannot set a hold. A rejection into a missing or unlocked bucket is
  refused, and the sample stays where it was.
- `evidence_size_cap_declared`, new. Red until
  `NOCTORNAL_MAX_EVIDENCE_BYTES` is declared, and again whenever it is
  edited without a restart.
- `app_db_role_not_owner`, new. Red wherever the API connects as the schema
  owner or a superuser, which is every Alpha 5.2 stack (the development
  compose's `noctornal` is both). Expected there, and not blocking.
- `kek_ring_opens_stored_secrets`, new. Red when a stored secret was sealed
  by a key that is not in the ring; a replaced `.env.local` (step 2) is one
  way to get there. The rotation runbook is in `security/envelope.py` and
  `infra/production/README.md`.
- `ingest_pepper_set`, new. Red only if `NOCTORNAL_INGEST_PEPPER` is unset;
  both Alpha 5.2 installers wrote it.
- `credentials_not_published`, new and not blocking. Red while any
  credential in the process's environment is a value published in this
  repository or a vendor default, naming the variables and never the
  values. That is every development stack, whose compose passwords are in
  the source, and it is expected there. A process with
  `NOCTORNAL_ENV=production` refuses to start on the same values.
- `redis_limiter_isolated`, new and not blocking. Red when the rate
  limiter's Redis also holds keys the limiter did not write, in its own
  database or another one. It reads counts, never a key or a value.
- `evidence_bucket_object_lock`, stricter. It passed on the bucket reporting
  a lock configuration. It now writes a canary, `.noctornal-worm-canary`,
  under a one-day COMPLIANCE retention, and passes only when the store
  refuses to delete that version and records COMPLIANCE on it, so a store
  that accepts a lock and deletes anyway, or records GOVERNANCE, now fails.
  `preservation_bucket_object_lock` makes the same proof in the
  preservation bucket, and a second one with `.noctornal-hold-canary` under
  a legal hold. Those objects are the register's: a COMPLIANCE canary
  cannot be deleted until its day is up (later probes remove the old
  ones), and the hold canary is kept for good.
- **The blocking tier**, new. While any of `prohibited_content_policy`,
  `sample_origin_configured`, `retention_rules_confirmed` or
  `security_officer_present` is red, `POST
  /api/v1/collection/sources/{id}/run` answers 409 naming them and
  `scripts/collection_poll.py` refuses its whole pass. A stack that polled
  sources under Alpha 5.2 stops polling until all four pass. The
  development stack sets neither the policy nor the sample origin, the six
  seeded retention rules are placeholders until somebody confirms each
  one, and `security_officer_present` stays red until an active account
  holds `SECURITY_OFFICER`, which no account the installer made does
  (step 8).

**8. Tell the people who use it.**

- Rejecting a sample now preserves it (step 4), and the Lab's confirmation
  names the sample and says what will happen to its bytes. Getting a
  preserved sample back takes a Security Officer's authorisation naming one
  Lead investigator for one sample, for at most thirty days, and then that
  Lead investigator, who receives the same encrypted archive a download
  returns, through the sample origin, so a retrieval needs
  `NOCTORNAL_SAMPLE_ORIGIN` just as a download does. Nothing in the product
  deletes a preserved copy or lifts its hold; that is an operator's act, on
  counsel's instruction. Samples rejected under Alpha 5.2 were destroyed,
  and stay so.
- Case owner reads Lead investigator on screen, and a Lead investigator can
  reveal victim PII under a live authorisation from the Security Officer.
- Ties may read a different confidence than they did (0064), and the list
  from step 6 names the ones an analyst had lowered. Ties now carry a
  review state a reviewer can set from the tie inspector, and the
  unreviewed ring stays only on ties founded on a machine's claim (0067).
- A CLOSED or ARCHIVED case is read-only: its content can be read but not
  changed, and its governance (reopening, holds, retention, sharing,
  break-glass, purge) still works. Reopen a closed case to work on it.
- A forgotten password is reset by an administrator from the account's
  card in Administration, which shows a one-time password once. Its first
  sign-in asks for a new password and a fresh authenticator code. The last
  administrator is reset from the server's shell with
  `scripts/bootstrap.py reset-password --email ...`. Everyone can change
  their own password under Account.
- Rejecting a sample now asks for a fresh sign-in first.
- An account an administrator creates must choose its own password at its
  first sign-in, and so must one made with `scripts/bootstrap.py
  create-user` while any other account exists (the installers' advice for
  a Security Officer). The first account on an empty database keeps the
  password it was given.
- A capture is stored no lower than its case's classification, and a
  capture into a compartmented case is refused until collected documents
  can carry compartments.
- An exhibit of attacker markup (a captured email, page or HAR) is
  produced from its card through the sample origin (0068), so producing
  one needs `NOCTORNAL_SAMPLE_ORIGIN` just as a sample download does.
- Saving a later retention date on a case asks first, because it
  lengthens every exhibit's storage lock (step 4). An exhibit lodged
  before this release is locked for its original 365 days; the Evidence
  pane says which ones end before their case's date and can lengthen
  them.
- Every analysis run stored before this release reads as not current
  once, until it is run again: a run is now also keyed on the entities'
  names and types.
- Each two-person control needs two people. Nobody may authorise their
  own victim-PII reveal or preserved-sample retrieval, and break-glass is
  now refused when nobody but the invoker holds `SECURITY_OFFICER` (under
  Alpha 5.2 a sole officer could invoke it). What a one-person install has
  depends on how its first account was made. The console's first run gives
  it four roles, Security Officer among them, so that operator cannot
  invoke break-glass. `release/install.sh` and
  `scripts/bootstrap.py create-user` (the command the launch scripts print
  when no account exists) give it Lead investigator and system
  administrator only, so that install has no Security Officer at all:
  break-glass is refused as it was under Alpha 5.2, nobody can grant a
  victim-PII authorisation (under Alpha 5.2 a case owner could) or a
  preserved-sample retrieval, and `security_officer_present` stays red and
  blocks collection (step 7). The installers now say so when they finish
  and print the command that makes a second person the officer. Either
  way, give `SECURITY_OFFICER` to a second person, with that command or
  with Grant role in Administration.
- Script clients. `POST /api/v1/auth/login` answers 204 with the cookie
  pair and no body: use the `__Host-session` cookie's value as a Bearer
  token, or send the cookie with an `x-csrf-token` header matching
  `__Host-csrf` on unsafe methods, or mint a session with
  `scripts/bootstrap.py session`, which the audit trail records as an
  MFA-bypassed login. `POST /api/v1/samples/{id}/reject` with
  `purge_bytes: true`, the default, now disposes of the bytes as
  `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION` says, which is to preserve them
  unless the deployment chose `destroy`; the API document says so, and
  `GET /api/v1/samples/policy` reports the disposition in force.
  `POST /api/v1/cases/{id}/edges`
  refuses a top-level `confidence` (send `assertion.confidence`), and a
  correction that would lower a tie beneath a live claim answers 409.
  `POST /api/v1/cases/{id}/report` with `fmt=markdown` answers 409: the file
  now comes from `POST /api/v1/cases/{id}/report/release` with destination
  `export`. A bare positive Telegram id is refused as a selector;
  `python scripts/telegram_bare_ids.py` lists the rows recorded under the
  old assumption for an analyst to confirm, and changes nothing.
  Every body that records a claim (`POST` and `PATCH` of nodes and edges,
  and adding an assertion) must now carry the claim's `basis`,
  `reliability`, `credibility` and `confidence`; a missing one answers 422
  naming it, where Alpha 5.2 recorded a direct observation graded F6 and
  LOW. Any write to a CLOSED or ARCHIVED case's content answers 409 "Case
  is read-only". A login for an account whose password an administrator
  reset answers 403 with the problem type
  `urn:noctornal:problem:password-change-required` and no session; repeat
  it with `new_password` and a fresh code. `POST
  /api/v1/samples/{id}/reject` needs a session that signed in within the
  last 15 minutes. Accepting a proposal the caller was never shown answers
  404, as rejecting and deferring one already did, and accepting a claim
  onto an entity labelled below the material it came from answers 409.
  Lab writes on a sample whose case is CLOSED or ARCHIVED answer 409. A
  dead letter reached through a case replays only into that case or into
  quarantine. `scripts/collection_poll.py` stops starting polls after
  `--max-seconds` (a source it did not reach is counted in a new
  `deferred=` field), and each fetch has its own wall-clock allowance.

**9. A stack deployed from `infra/production` on main before this
release.** The development stack cannot be turned into one in place: the
least-privilege role exists only on a volume initialised with
`NOCTORNAL_APP_DB_PASSWORD`, and this release has no tool that moves a
stack's data. Back one up first as the Backups paragraph of
`infra/production/README.md` now says: the database, the evidence and raw
buckets, and `secrets.env`. After `git pull`, and before the update below,
which migrates, record step 3's list through that stack's Postgres:

```sh
docker compose -p noctornal-prod -f infra/production/compose.yml exec -T postgres \
  sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" psql -h 127.0.0.1 -U noctornal -d noctornal' \
  < release/alpha6-upgrade/0064-ties-before.sql > ties-before-alpha6.txt
```

and after the update, the same with `0064-ties-after.sql`. On a stack
whose database is already at 0064 or later, the first query returns
nothing, because there is nothing left for 0064 to change. Then add to
`secrets.env` what `secrets.env.example` now carries: `PRESERVE_BUCKET`,
`PRESERVE_ACCESS_KEY` and `PRESERVE_SECRET_KEY` (you choose them, and
`minio-init` mints them as an account that can write, read and set a hold
in that bucket and cannot delete or lift one),
`NOCTORNAL_REJECTED_SAMPLE_DISPOSITION`, and
`NOCTORNAL_MAX_EVIDENCE_BYTES` if yours predates it, because a production
boot refuses without it. Then the README's update:

```sh
docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

`minio-init` creates the locked bucket and the account, and `migrate`
applies the revisions the database lacks before the API starts. Without
the two keys the preservation store falls back to the `SAMPLE_*` account,
which cannot reach the bucket, so every rejection that disposes of the
bytes is refused. A production API now also refuses to start while any
password or secret in `secrets.env` is a value published in this
repository or MinIO's default (step 7, `credentials_not_published`), and
names each variable it refuses; replace those before the update.

### A review of the last pass, before tagging

The pass below was reviewed as a whole against a running copy of the demo
estate before anything was tagged. It found 50 problems, each shown to be
real before it was fixed: 24 were traced end to end when they were
reported, and the 26 smaller ones were proved by whoever fixed them. All
50 are fixed. The finding the pass had left half done, producing an exhibit
of attacker markup, is finished too.

**Security.**
- Accepting a claim from a contact block wrote its identifier onto the
  entity it named, at that entity's labels. A block classified RED under
  a compartment, attached to a CLEAR persona, put the RED identifier and
  the forum address it came from in front of every reader of the case,
  including the readers the Triage queue had hidden the proposal from,
  while the card showed a TLP:RED chip. The accept is now refused (409)
  unless the entity already carries the block's classification and
  compartments, the card says why and offers no Accept, and the service
  checks the same rule for every caller, not only the route.
- A capture was stored at the level picked on the form, AMBER by default,
  whatever the case was, and a document is case-less: a RED case's
  capture could be listed among AMBER readers' collected documents. A
  capture is now stored no lower than its case, the form starts at the
  case's level and offers nothing below it, and a capture into a
  compartmented case is refused, because a collected document cannot yet
  carry compartments. Text captured before keeps the label it was first
  stored at, and a reply never names a label above the reader.
- The deception pane's Propose looked for an existing proposal without
  the reader's labels, so it both revealed and silently swallowed
  proposals above them. It now reads the queue the way Triage does.
- Dead-letter replay under break-glass counted no use of the grant, made
  a record at the fragment's own labels without checking the target case
  was cleared for them, and could put a fragment into a case its batch
  never fed, which then showed that batch's other dead letters to the new
  case's readers. Each replay is now counted and gated at the fragment's
  labels, and a fragment goes back only to its own case or to
  quarantine. Exhibit export and category correction each counted two
  uses of a grant per request and now count one; a case-wide rescore
  reached only through a grant now counts its one.
- `collection.fetch` had a timeout per socket operation and none
  overall, so a watched source that answered one byte at a time could
  hold the collector pass and the notification drain for as long as it
  liked. Each fetch now has a wall-clock allowance covering every hop,
  connection, handshake, header and body, and `collection_poll.py` a
  budget for the whole pass (`--max-seconds`); a source it runs out of
  time for is counted as deferred.
- The Lab accepted assignment, analysis, proposals, detonation requests
  and rejection on a sample whose case was CLOSED or ARCHIVED. They are
  refused like every other content write, and the card says so.
- An account an administrator created kept the password the
  administrator had seen. It must be replaced at its first sign-in, as a
  reset one already was, and so must one made with `bootstrap.py
  create-user` while any other account exists. A refused must-change
  sign-in no longer spends a single-use recovery code or reads as the
  account's last sign-in.
- The tab title carried the case code and its TLP marking, and the
  browser keeps titles in its history after sign-out. It reads "Case"
  now.
- The ingest key secret stayed on screen through pane changes and case
  switches. It is cleared as the Administration one-time credentials are.

**Exhibits of attacker markup can be produced.** A captured email, page
or HAR is never served from the console's origin, and until now that
meant it could not be produced at all. Export on such an exhibit now
mints a one-shot ticket (the same permission and fresh sign-in as any
export; migration 0068 lets a ticket name an exhibit), and the file is
fetched from the separate sample origin as an encrypted archive, with an
EXPORTED custody row.

**An exhibit's lock follows its case.** An exhibit was locked in storage
for 365 days from lodging whatever its case's retention. It is now
locked to the case's retention date when that is later, and extending
the date lengthens every exhibit's lock, both capped at ten years ahead
in one step (`EVIDENCE_LOCK_HORIZON_DAYS`). Nobody can shorten a lock,
so the case record asks before saving a later date, with the date
spelled out. An exhibit locked for less time than its case is retained
says so, and the Evidence pane can lengthen those locks. The count it
reports covers only exhibits the reader may see.

**Analysis, ACH and first seen.**
- The Analysis pane counted a DISPUTED tie as reviewed, and told the
  analyst every tie behind the brokers and the removal set had been
  reviewed when some were disputed.
- A renamed entity kept its old name in cached results, and the run
  still read as current. Stored runs are keyed on labels and types too
  now, so every run stored before this release reads as not current
  once, until it is run again.
- Moving the as-of time while a run was computing put the old instant's
  results under the new graph. The trend chart left out the run just
  made.
- ACH hid every stance once no hypothesis was left live, and said
  nothing had been scored; its assertion picker survived a case switch
  and offered the last case's claim; and the pane now says when cells
  above the reader were left out.
- An entity's first and last seen dropped every sighting of a persona
  merged into it, and an entity accepted from Triage had none, although
  its capture is dated.

**Smaller.** A sign-in more than 15 minutes old, on any case action that
needs a fresh one, is asked to sign in again; it used to be told it
lacked a permission it holds, which only report export had been taught
not to say. Canvas names are placed clear of the on-canvas controls,
which had cut handles into other plausible handles. The Evidence register
refreshes after an exhibit is linked, claimed or retracted. The coverage
chip counts what a focus draws. Triage acts on the proposal the analyst
picked even after a live reload, and every A, R or D dialog names it; a
Reviewer is not offered an Undo their role cannot perform; a closed
case's proposals no longer count as waiting. The Case record and Status
dialogs are modal. The tag picker no longer sends its prompt as a tag.
The Share dialog's end time is UTC, as every other time is. A malformed
certificate hash is a 422 instead of a 500, and a vishing call no longer
proposes the victim's own SIP host as attacker infrastructure. A
`REDIS_URL` carrying its password as a query argument is accepted, and
redacted in logs. An ElastiCache limiter is no longer reported as
shared. The launchers print install commands that use
`constraints.txt`. The demo seeders and tests use `.example` hosts.

The README screenshots were taken again on this console, and taking them
found two more. On a tall window, Trend in the Analysis pane scrolled the
whole workspace up under the header, where nothing the analyst could do
scrolled it back; the workspace can no longer be scrolled by a script at
all. And the trend printed its lowest value in the top right corner,
which on a rising line is where the newest and highest point sits; both
ends now share one label on the left.

### The rest of the review, the seven gaps, and security work

The 154 findings of the 2026-09-22 review that the sections below left
open are closed before this release instead of after it: 148 are fixed,
5 turned out to be fixed already on the release candidate, and one was
fixed in part here and finished in the section above. Each
fix was checked by someone other than its author before it was merged,
and the merged result was reviewed again as a whole. The seven gaps the
known-open list named are closed too, and six pieces of security work
were done that no finding asked for.

**A CLOSED or ARCHIVED case is read-only.** The server accepted writes to
a closed case. Now every route that writes case content (the graph,
claims, corrections, tie review, evidence and its links, captures,
proposals, comms, analysis, tags, samples) answers 409 "Case is
read-only" on a CLOSED, ARCHIVED or PURGED case and writes a
`CASE_READ_ONLY_REFUSED` audit event. The check sits in
`authorize_object`, which every one of those routes already calls, so a
route added later inherits it. Governance still works on a closed case:
reopening it, legal holds, retention, sharing, break-glass and purge.
The console turns the write controls off on such a case, including the
ones a pane draws after it opens, and says what the server refuses.

**Password reset, issued by an administrator.** There was no way to reset
a password. An administrator now resets a colleague's password from the
account card in Administration (`POST /api/v1/admin/users/{id}/password`,
`user.manage` with a fresh sign-in). The reset issues a one-time
password, shown once, signs out every session the account had, and clears
any lockout. The next sign-in with it opens no session: it asks for a new
password, and only then signs in (migration 0066 adds the flag that
enforces this). Anyone can change their own password under Account
(`POST /api/v1/auth/password`, the current password required). The last
administrator, whom nobody can reset from the console, is reset with
`scripts/bootstrap.py reset-password --email ...`, which calls the same
service. There is no emailed link, by decision: a reset goes through a
person who knows the colleague.

**The API no longer grades a claim for you.** A request that left the
grade out was recorded as a direct observation graded F6 and LOW, which
no analyst chose. Basis, reliability, credibility and confidence are now
required on every body that records a claim, and a missing one is a 422
naming it. The console's Correct... is a graded form for the same
reason. Corrections recorded before this release keep the old defaults,
and the console still labels them as corrections rather than by that
basis.

**First seen is derived.** Nothing ever wrote an entity's first-seen
date, so the column was always blank. First and last seen now come from
the observation dates of the entity's live claims, read where they are
shown, with no migration and nothing new to keep in step.

**A tie can be reviewed.** Every tie read review PROPOSED forever,
including ties an analyst entered and proposals a reviewer had accepted,
so every node wore the unreviewed ring and the inspector's "Unreviewed
proposals" equalled its tie count. A tie a person enters is now ACCEPTED
when it is made, one founded on a machine's claim is PROPOSED, and the
tie inspector has a Review section (`proposal.review`, an
`EDGE_REVIEWED` audit event, and the tie's review history). Migration
0067 gives the ties entered before this release the state they would
have had, with an `EDGE_REVIEWED` event each, "by the Alpha 6 upgrade".

**A capture's classification reaches its proposals.** A proposal raised
from a RED capture was accepted at AMBER unless the reviewer changed it.
The capture's level is now written into each proposal, shown on the
Triage card, and is the default and the floor of the accept: the
strictest of the proposal, its source and the case. A reader who was
never shown a proposal gets a 404 on accepting it, as on reject and
defer, instead of a refusal that named the proposal's label.

**Rejecting a sample needs a fresh sign-in,** since a rejection moves the
bytes into a store they leave only with two people.

**Security work.**
- `collection.fetch` checked where a name resolved and then let the
  socket layer resolve it again, so a resolver that answered a public
  address to the check and a private one to the connect got through (DNS
  rebinding). Each hop is now resolved once, every answer is checked, and
  the socket connects to the checked addresses by number, with the Host
  header, SNI and certificate check still on the name. Redirects are
  followed hop by hop under the same rule, a URL carrying a user name and
  password is refused, and a TLS context that does not verify is refused.
  A policy-enforcing egress proxy for persona traffic is still not built.
- A production process refuses to start when any service credential is a
  value published in this repository or a vendor default (the
  development compose passwords, MinIO's own default), naming the
  variable and never the value. The readiness register reports the same
  on every process as `credentials_not_published`. User names and access
  keys are not refused; replace them anyway.
- `redis_limiter_isolated`, a new readiness row, reports when the rate
  limiter's Redis also holds other keys, which an eviction policy or a
  flush aimed at them would take with it. It reads counts only, never a
  key or a value.
- The dependencies are pinned. `constraints.txt` fixes all 47
  distributions the API installs, each checked for wheels on Linux,
  Windows and macOS for Python 3.12 to 3.14, and the installers, CI and
  the production image all install through it. Mailpit is pinned to a
  release instead of `latest`.
- On a case above the invoker's clearance, one request under break-glass
  could record two uses of the grant, so a grant ran out at half its
  allowance and its review read double. Each request now records one.
- A registered compartment can be renamed or retired from Administration
  (`POST /api/v1/compartments/{key}/rename` and `/retire`, with a fresh
  sign-in). A retirement is refused while anything still carries the
  key, and the refusal counts what does and names only what the
  administrator can already open.

**The rest, by pane.** The highs among the 154:
- Triage. Ctrl+A, Ctrl+D and Ctrl+R accepted, deferred and rejected the
  focused proposal, and the single letters fired from anywhere on the
  pane. Letters now work only in the list, A asks first, an accept can be
  undone, and browser chords are left to the browser. Cards say what a
  proposal attaches to what, carry their TLP mark, and open the document
  they came from. The graph's "unreviewed proposals" ring now counts what
  Triage lists.
- Approvals and notifications. "Open approvals" opened the current case's
  approvals, not the request's. A merge approval showed two UUIDs and no
  requester; it names both entities, which one leaves the graph, and who
  asked, and offers only the buttons the server allows that person.
- Analysis. Results stayed on screen as current after the graph or the
  as-of time moved; they are now marked stale or cleared. The trend
  plotted when someone pressed Run instead of the world time measured,
  and cut off its newest runs on first use. "Brokers worth a look" called
  ordinary high-degree actors structural-hole spanners.
- Competing hypotheses. A row never scored against one hypothesis was
  called undiagnostic; a stance's note was never shown and was erased on
  every rescore; "refute this first" never appeared; a hypothesis could
  not be accepted, rejected, edited or removed from the console; and
  Cancel on "Why withdraw it?" withdrew the assumption anyway.
- Feeds. Dead letters did not say which feed failed, showed one global
  list in every case, and could not be replayed; a watched-selector hit
  named no selector; queue and quarantine records could not be opened,
  linked, discarded or attached.
- The graph. Ordinary navigation spent the analytics budget until Node
  size switched off and the evidence headline disappeared; metrics now
  have their own allowance and are cached. At 200% zoom the timeline,
  legend and most projection controls could not be reached.
- Evidence. The upload form could not record when, where or under what
  authority an exhibit was obtained.
- The Lab. A malware analyst could not assign a sample or record findings
  from the console.
- Administration. Compartment read-ins could be neither seen nor set, so
  nobody could be given access to a compartmented case from the console.

The mediums and lows are in the same panes: custody rows a court can
read (names, UTC to the second, the lock's end), the exhibit register
paged instead of capped at 200, search across collected documents and
claims, quiet hours applied in the zone they are labelled with, loading
states that stop claiming "Every source is healthy." before anything has
loaded, error banners below the app bar that expire, the case record
shown and correctable, the open case and pane kept in the address so a
reload or Back returns to it, and contrast raised to AA on every raised
sheet.

- Left open by this pass. An exhibit of attacker markup (a captured
  `.eml`, page or HAR) could not be produced, because it may leave only
  through the separate sample origin, and exhibit locks were not extended
  when a case's retention was; the section above finishes both. Still to
  do: the Analysis pane has no reviewed-ties-only projection, and the
  cron scripts and the migration job do not refuse a published credential
  the way the API does.

### What the release checks found

Before this release was tagged, the installer was run on a clean Ubuntu
24.04 machine, then run again on the fixed tree, and the documents were
read against the code. `release/CLEAN-VM-INSTALL.md` records both runs,
in sections 9 and 10.

**The development stack no longer puts its services on the network.**
`infra/docker-compose.yml` published Postgres, Redis, MinIO and its
console, and Mailpit on every interface, with the passwords written in
that file, and every release before this one did the same. On a Linux
host, anyone who could reach the machine could log in to Postgres as a
superuser and to MinIO as root. A host firewall did not help: Docker
forwards a published port through its own NAT rules before ufw sees the
packet, and on the clean machine Redis and Postgres still answered with
ufw denying all incoming traffic. Every port is now bound to 127.0.0.1,
`test_compose_exposure.py` refuses any other binding, and `SECURITY.md`,
which said the file published its ports to localhost, says 127.0.0.1. A
stack started from an earlier release keeps its old bindings until
`docker compose -f infra/docker-compose.yml up -d` recreates its
containers, which keeps the data volumes; the upgrade notes above include
that step.

**Redis no longer evicts the rate limiter's meters.** The development
Redis ran `allkeys-lru`, so under memory pressure it could delete a live
meter, and a deleted meter admits the subject it was refusing with a full
burst. Every start of the API printed RATE-LIMIT REDIS EVICTS KEYS, and
the readiness register's `redis_limiter_store` failed on a fresh
install, over a setting the bundled stack had chosen. It runs
`noeviction` now, as the production file already did: at its 1 GB cap it
refuses writes, and each limit falls back to its declared
`on_backend_failure`.

**minio-init's log no longer opens with an error.** It waited for MinIO by
running `mc alias set` until it worked, and the attempts made before MinIO
listened logged "mc: <ERROR> Unable to initialize new alias ... connection
refused" on every clean start, which is the line anyone reading the log
after an unrelated failure would take for its cause. The wait is quiet
now, and bounded: if MinIO has not accepted the credentials after about
two minutes, it shows the real error once and exits 1.

**Mailpit answers SMTP at once.** It looked up the reverse DNS of every
client before greeting it, and on the development machine the greeting
took between 1 and 10 seconds, against a send timeout of 10.
`--smtp-disable-rdns` turns the lookup off; on the clean machine the
greeting took 4 ms.

**The installers and `release/INSTALL.md`.**
- Both Windows recovery commands in `INSTALL.md`, the `create-user` one
  and the TOTP-bypass session one, had a BACKSPACE byte where
  `scripts\bootstrap.py` belonged, so each printed as `scriptsootstrap.py`
  and failed when copied. Every tagged release from Alpha 1 to Alpha 5.2
  shipped them that way.
- The first command printed after the account was made was
  `python scripts/bootstrap.py demo-case`, which exits 127 on a stock
  Ubuntu (it has no `python`) and names the wrong seeder. `install.sh`,
  `launch.ps1` and `bootstrap.py create-user` now print the console
  address and the README's First run command with the project's
  interpreter, `.venv/bin/python` or `.venv\Scripts\python`, and
  `bootstrap.py`'s import hint names `.venv` instead of a `pip install`
  that PEP 668 refuses.
- The Debian and Ubuntu advice is
  `sudo apt update && sudo apt install python3.12-venv`: on a fresh cloud
  image the package lists are empty, and the install alone answers "has
  no installation candidate".
- Nobody holds the Security Officer role on a fresh install, so the
  blocking `security_officer_present` check fails, collection runs and
  break-glass are refused, and nobody can read the audit trail.
  `install.sh` and `launch.ps1` count the officers and, when there are
  none, say so and print the command that makes a second person one.
  The command's example address is `security.officer@example.org`, which
  the showcase seeder does not use. `INSTALL.md` says the same, and that the readiness
  register wants a sign-in from the last 15 minutes.
- The banners and `INSTALL.md` said four legal decisions and pointed at a
  README section that does not exist. They say five, L1 to L5, and name
  the heading in the README at the project root. `release/README.md`,
  `release/MANUAL.md` and `ARCHITECTURE.md` say five too, and
  `release/MANUAL.md` no longer says that a rejection destroys the sample.
- A new `.env.local` names every service `127.0.0.1` rather than
  `localhost`. Nothing listens on `::1` once the ports are bound to
  127.0.0.1, and Windows tries `::1` first
  for `localhost` and waits about two seconds for the refusal. An existing
  `.env.local` is never rewritten; the upgrade notes above say what to
  change in it.
- `install.sh` checks the API port before starting it and stops with the
  message `INSTALL.md` quotes. `--help` in both shell scripts stops at the
  end of the header. Both launchers name the ports the compose file
  publishes. `alembic` with no `DATABASE_URL` refuses in one line that
  names `.env.local`, where it ended in a traceback. The README and
  `INSTALL.md` share one prerequisites table, from the clean machine's
  measurements. `INSTALL.md`'s test recipe makes a scratch database,
  because some tests migrate the database they are given down and back
  up.
- The warning printed when `.env.local` is written spoke of
  authenticators alone. The installers and launchers now say that the key
  in it seals persona and victim credentials and every stored sample's
  key as well, and that none of them can be decrypted without it.
- What the installers, the launchers and `scripts/*.py` print, `--help`
  text included, carries no em dash, en dash or spaced double hyphen, as
  the server's copy already did, and the installers and launchers agree
  their plurals with their counts.

Tests hold each of these against the scripts and the code.

**Control bytes are refused in every tracked text file.**
`scripts/check_source_hygiene.py` looked for NUL and not for the
BACKSPACE that broke those two commands, and it read a fixed list of
suffixes that left out `start.cmd`, the Dockerfile, the Caddyfile and
other tracked text. It now refuses every control byte except tab, line
feed and carriage return, in every text file the repository tracks.
`test_source_hygiene.py` proves the check on bytes built for it, and
compares the files it reads with the files git calls text.

**Upgrading from Alpha 5.2 has written steps.** The upgrade notes above
take an existing deployment through it in order, and
`release/alpha6-upgrade/` holds the SQL they use.
`0064-ties-before.sql`, run before migrating, lists every tie migration
0064 will change and the value each holds now, because the upgraded
database keeps no record of them. `0064-ties-after.sql` lists the ties an
analyst had lowered, for a second look. `app-role-grants.sql` grants a
least-privilege role created after the upgrade what 0060 and 0063 would
have, because Alembic never re-runs a revision it has recorded.
`test_alpha6_upgrade_contract.py` holds the grants file to the
migrations, and `test_alpha6_upgrade_ties_pg.py` runs both tie queries
against a database shaped the way Alpha 5.2 leaves one and holds them to
what 0064 does. The production README's backups paragraph now gives the
command that copies the evidence and raw buckets, through the
`minio-init` service since MinIO publishes no port there, where it had
two commented `mc mirror` lines and no alias to run them with. It also
says that `secrets.env` goes with every backup, because the TOTP key in
it seals persona credentials, victim credentials and every sample's data
key as well as the second factors.

For script clients, `POST /samples/{id}/reject` no longer documents
itself as destroying the bytes, and its `purge_bytes` field says what
each value does, so the API document shows the change of default.

**Two smaller ones.** The production compose file tags the image it
builds, and nothing held that tag to the version, so this release would
have gone on building `noctornal-api:0.5.2`; `test_version_contract.py`
now requires the two to be equal. And `scripts/refresh_counters.py`, which
regenerates the counters the documents quote, crashed on Python 3.12, the
documented minimum, because `Path.read_text` takes `newline` only from
3.13. It reads bytes and decodes them now.

### New README screenshots, and what taking them found

All 16 screenshots in the README are new, taken from the restyled console
on the TLP:CLEAR showcase case, each against the README paragraph it
illustrates. Several captions changed to say what the console actually
does.

**The showcase case is TLP:CLEAR now.** The README promised a CLEAR case,
but its own recipe could only make an AMBER one: `demo-network` hard-coded
the case's label, and graph writes default to AMBER.
`bootstrap.py demo-network --classification` sets the label for the case
and every node and tie in it. The default is still AMBER, and the README
recipe asks for CLEAR.

**`scripts/seed_readme_showcase.py`** runs after the other seeders and
gives the case enough to show what the README says. It seeds:
- exhibits linked to about half the graph, a custody log with a read and
  a verification, and a legal hold;
- one inferred tie, and a few non-person entities on structural edges;
- selectors, and comms bindings with a parsed contact block;
- triage proposals, one of them disputed;
- notifications from a second fictional account, and a break-glass grant
  awaiting review;
- analytics runs at three as-of dates;
- one GREEN exhibit, so a CLEAR report withholds something.

Everything is written through the services. A test proves that the social
projection's metrics for the fifteen identities do not change, because the
analytics paragraph depends on them.

**Copy.**
- Every em dash, en dash, spaced double hyphen and bracketed plural ending
  is gone from the console and from server strings a user can see. Tests
  now refuse all four.
- Counts agree in number, including in stored notification text.
- Times are printed the way the console prints them everywhere.
- The Lab says KiB, as the Evidence pane does.

**Fixes the screenshots exposed.**
- The Deception help described the Received chain upside down. The README
  paragraph did too.
- ACH's rule for an unfinished row contradicted its own warning.
- The analytics Trend showed when each run started, not the world time it
  measured. It now has an As of column.
- The report preview called its scope "the whole case" beside a smaller
  count. Its redaction statement also broke around its bold run, and it
  said "not recorded" for dates it had withheld.
- An exhibit's acquisition time came from the API host's clock, and its
  custody row's time from the database's. A database clock behind the
  host showed an exhibit acquired after its own ACQUIRED row. Both now
  come from the database.
- The Tox preview wrapped a key over two lines. Notification preference
  selects stretched across the pane. The canvas hint named the Mac key on
  every platform.
- Stale "Phase 3" copy, and copy written for developers, was removed.
- Search now says when a hit came through an attribute.
- The custody log names the person, not an id.
- The CI job installs the `dev` extra, so the QR reference encoder is
  present and the no-skip gate passes.

### A second review, of the merged result

A second review, of the usability fixes below taken together, found 43
more problems. Each was shown to be real before it was fixed, and all 43
are fixed.

**Security.**
- A report's competing hypotheses went out whatever the target level, and
  their cells read nodes and assertions above it. A RED case prepared at
  GREEN produced a TLP:CLEAR file naming the operation's suspect. The
  hypotheses now go only where the case header does (otherwise they are
  counted as withheld). Their cells are read at the reader's level, in the
  report and in `GET /ach`, and feed the document's mark.
- The one-time credentials card in Administration (password, TOTP secret,
  QR) survived sign-out and was shown to the next person to use the tab.
  It is cleared whenever a session ends or another account signs in.
- `defang()` left a bare host live when its query held `x://`.
- A case-scoped break-glass grant showed RED collected-document titles and
  source names in the inspector. Documents are every source's, so they
  keep the analyst's own ceiling.
- Accepting a proposal wrote elements at any classification the reviewer
  named. It is now held to their ceiling, like every other write.
- Report tables escaped nothing: a `|` in a handle moved the TLP column,
  and a line break in a label could add a `**TLP:CLEAR**` line.

**Break-glass.**
- A sole Security Officer could invoke a grant nobody else could review.
  It is refused, and the officers alerted exclude the invoker.
- A live grant can no longer be reviewed. The review judges everything
  done under it, and a verdict used to take it off the only list that
  could end it.
- The count, the invoke pane and both cards now say the same thing about
  what is counted.

**Preservation and readiness.**
- A rejection no longer holds the audit-chain lock across an S3 DELETE.
- A held copy written but not read back is reported as a copy that
  exists.
- A later record-only rejection cannot overwrite a preserving one.
- The preservation check now proves the LEGAL HOLD the samples rely on,
  not only COMPLIANCE retention.
- The probe fails when the store records GOVERNANCE for a COMPLIANCE
  request, instead of calling it proven.

**Console.**
- The Analysis pane, sociogram replies, saved layouts and typed entry
  forms no longer carry one case into the next.
- The break-glass chip notices a grant ending.
- Idle expiry is no longer postponed forever by live-channel refetches.
- The first-run sign-in leaves the sign-in form usable after sign-out.
- The edge inspector can add a claim, so a tie's confidence can be
  lowered without retracting the claim that carries its exhibit.
- Egress checks ask for a fresh sign-in, rather than calling an expired
  one a refusal.
- A real purge is bound to the dry run it confirms.
- Share shows role names and when a colleague's emergency access ends.
- An officer-only account's view is called Oversight.

**Search.**
- A pasted Gmail `+tag`, googlemail or IDNA address finds its selector.
- The trigram index 0065 added is now used.
- A merged record's name finds its survivor.

### The 2026-09-22 usability and code review, and the owner's decisions

The 2026-09-22 review of the console and the code behind it produced 229
verified findings (12 critical, 78 high, 105 medium, 34 low). This release
fixes 75 of them: all twelve criticals, 53 highs and the ten medium and low
findings that share their code. The other 154 stay on the review's list, in
`ROADMAP-REMAINING.md`. The fixes add migrations 0062 to 0065, so with
Wave 1's 0060 and Wave 2's 0061 an Alpha 5.2 database, which stands at
Alembic 0059, moves to **0065**.

**Owner decisions, recorded in docs/00 (61 to 64) and docs/17.**
- A rejected malware sample is preserved by default, not destroyed. Its
  encrypted bytes move, with the data key kept, into an object-locked
  store (`PRESERVE_BUCKET`, default `noctornal-preserved`) under a legal
  hold. Getting them back takes two people: the Security Officer
  authorises and the Lead investigator retrieves.
  `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION=destroy` opts back into
  destruction, which a legal hold still refuses (0063).
- The Lead investigator reveals victim PII and the Security Officer alone
  authorises it. Break-glass is invoked by the Lead investigator or the
  administrator and reviewed by the Security Officer alone. Both pairs are
  separated duties, so no role can hold both halves. The upgrade revokes,
  with an audit event each, any authorisation a Lead investigator granted
  a co-lead (0062).
- `CASE_OWNER` displays as **Lead investigator**. The key is unchanged, so
  no permission check moved.
- The archived MinIO build stays pinned, with the risk accepted in writing.
  The readiness register no longer reads the bucket's lock configuration;
  it proves write-once. It writes a canary under a one-day COMPLIANCE
  retention and passes only when a delete that names that version is
  refused, on both the evidence and the preservation buckets.
- The placeholder retention periods are a deployment setting, which the
  register already blocks on. They are no longer listed as a defect.

**The sociogram.**
- The hollow "unevidenced" mark had never drawn. It now uses area and is
  never a fade, because opacity is reserved for confidence.
- A tie's confidence comes from one place: its strongest live assertion.
  Migration 0064 backfills the ties whose stored value disagreed, and
  writes no audit event for them. That includes raising a tie an analyst
  had lowered with a correction beneath a claim that is still live. The
  upgrade notes above give a query to run before upgrading, which records
  every tie it will change, and one to run after, which lists the lowered
  ties for an analyst to look at again.
  The confidence picked on Add relationship now reaches the tie; before,
  every new link was stored as LOW.
- Parallel ties bow apart, and `[` and `]` step through them.
- Fit frames the whole case.
- Labels thin out by priority instead of vanishing below 0.7x.
- Add relationship no longer pre-selects an accusation or pre-grades a
  claim, and the endpoints can be searched.
- A selected entity offers Link from and Link to.

**Evidence.**
- "Evidenced" has one definition. The canvas, the coverage figure, the
  report column and the inspector all use it.
- A failed hash check shows as a red HASH MISMATCH, no longer as a grey
  "not checked".

**Search.**
- Entities are found by the selectors attributed to them (wallet, Jabber,
  Tox, email, handle), exactly or in part, with the matching selector
  named (0065).
- Fragments of handles, domains and file names match.
- A capped list says how many matched (`with_total`).

**Lab.**
- The state filters work.
- Reject names the sample and says what will happen to its bytes.
- Inside a case, the queue is that case's samples.
- The custody ledger says who did what.

**Deception.**
- The capture and email detail cards were never visible. They are now.
- URLs in an email body are defanged.
- Analyst notes render.

**Governance.**
- A break-glass grant from the console raises what it names, on the open
  case. A header chip stays up while any grant is live. Starting or ending
  a grant reloads the open case.
- Review cards name the people involved. A verdict is confirmed before it
  is recorded, because the server will not revisit it.
- Purge is a dry run by default. A real purge confirms by case code and
  names what the dry run counted.
- Sharing names people rather than ids.
- Administration is reachable without opening a case.

**Reports.**
- A report file now comes only out of the egress release, so it has been
  judged at the gate.
- The console will not save a cleared document whose `content_digest`
  differs from the one previewed.
- `POST /report` refuses `fmt=markdown` and points to the release.

**Case switching.**
- Search, Report, Feeds, Triage, Comms, the Lab and Deception drop
  the previous case's results.
- A reply that lands after a switch is discarded.
- A load that fails says so and offers Retry, instead of reading as empty.
- The header shows the case's state.

**Dates.**
- Every time on screen is UTC and says so.
- A date-only value is a calendar day and no longer shifts a day west of
  UTC.

**First run and session.**
- The one-time credential card keeps the password and authenticator
  secret until they have been used, or until the operator confirms losing
  them. It shows a QR code.
- Recovery codes can be obtained from the account panel.
- Idle expiry warns five minutes ahead. Signing in again carries on in
  the same case, pane and form, and says whether the last action saved.

### A destroyed data key is not an unopenable one

Destroying a rejected sample (the only disposition until the review pass
above, and now one a deployment must declare) destroys its data key along
with the bytes it opened, deliberately, so that nothing can decrypt the
object if it survives a bucket-lifecycle race. `lab.sample.data_key_ciphertext` is NOT NULL, so
"the key is gone" is recorded as zero bytes.

The key-ring inventory counted those rows as sealed material and handed
them to AES-GCM, which rejected the empty nonce with a `ValueError` that
was not in `envelope.UNOPENABLE`. It escaped every caller that had asked
only whether a blob opened. One rejected sample was enough to take the
whole `kek_ring_opens_stored_secrets` readiness check out, so the register
reported an exception where it should have reported on the key ring, and
said nothing about the ring at all.

`rewrap_secrets.py --apply` hit the same rows in its `--legacy-key-file`
mode, which visits every row rather than only those under a retired id,
and aborted mid-pass. That is the recovery tool, run under pressure after
restoring a key.

Fixed at the root: `MalformedBlob` names the third way a stored secret
fails to open and joins `UNOPENABLE`, so a short blob is reported rather
than raised, and an empty ciphertext is excluded from the inventory and
the rewrap because it is the absence of a sealed row, not a broken one.
A login against a malformed secret now answers 503 naming the readiness
check, as it already did for a missing or wrong key.

### The installer did not work on a clean machine

`release/INSTALL.md` promises the installer "checks what it needs and
tells you exactly what to do if one is missing, rather than failing
halfway". Run on a VM built for it, Ubuntu 24.04 from the official cloud
image with nothing added, it failed halfway three times. `release/CLEAN-VM-INSTALL.md`
records the run.

**It could not build a virtual environment on any stock Debian or Ubuntu.**
A guard for this existed and asked the wrong question: `import venv`
succeeds there, because `venv/` ships in `python3-minimal` while
`python3.12-venv` carries the `ensurepip` that actually creates the
environment. The guard passed, said nothing, and the install died two
steps later inside `python -m venv`, in Python's voice rather than its
own. It now asks for `ensurepip` and names the versioned package, derived
from the interpreter it selected.

**The failed environment was then mistaken for a good one.** A failed
`venv` links `bin/python` before it dies, and the "already built" test was
`-x "$VENV_PY"` alone. So the second run reported `.venv already exists`
and died with `No module named pip`, a message further from the cause than
the first run's, which never again mentioned the real fix. Installing the
package the first run named did not help; only `rm -rf .venv` did, and
nothing said so. The test now requires `bin/pip`, a half-built environment
is named and rebuilt, and a failed `venv` removes its own wreckage.

**Every non-interactive install died silently at the account prompt.**
`docker compose exec` forwards the parent's stdin to the container even
with `-T`, which disables the TTY and not the attach, so sixty iterations
of the Postgres readiness loop drained whatever the installer was given.
`read` then hit EOF and returned non-zero, and under `set -e` the script
ended there, before the branch written to handle empty answers. The user
saw the output stop mid-sentence at `Email: `, with exit 1 and no message.
Anyone at a keyboard was fine, because a pty does not reach EOF, which is
why it stood. Fixed by redirecting the probe's stdin and guarding both
reads, which is also what makes that fallback branch reachable at all.

Two smaller ones: the generated `.env.local` omitted the upload caps, so a
new install carried a readiness warning and could not be promoted to a
production deployment without meeting a boot refusal; and the shell scripts
shipped `100644`, so `./release/install.sh` answered "Permission denied".

All five are fixed and re-verified on the same VM. A single run with a file
on stdin and no terminal now installs and serves: migrations to `0061` (the
head that day), an
account with password and TOTP, `/ui/` answering 200. Five static checks in
`test_script_invariants.py` hold them, in the same style as that file's
existing installer tests, because nothing here is reachable by running the
suite.

### MinIO's open source is archived, and CI found out first

CI went red on a commit that changed documentation and nothing else. The
step that failed was `Start MinIO`, in one second, which is a pull failure
rather than a readiness timeout. Reproduced on the build machine the same
day: `docker pull minio/minio:latest` answers **"pull access denied for
minio/minio, repository does not exist or may require 'docker login'"** to
an unauthenticated puller, on a host that had pulled that image a week
earlier. `minio/mc:latest` is gone the same way.

This is the second time an unpinned MinIO image has done this. The CI file
already carried a comment about the first: `bitnami/minio:latest` stopped
resolving on 2026-07-26 when Bitnami moved their catalogue, and the fix
then was to switch to Docker Hub's own `minio/minio:latest`, which is the
image that has now gone.

All four references (the CI step, and the server and `mc` images in both
compose files) now pull from **quay.io, which MinIO publishes to directly,
at a pinned RELEASE tag**. Both were verified by pulling and running them,
and the development stack was recreated on them: buckets created, object
lock configured, full suite green at 2519 passed. `latest` is what both
outages have in common, so neither pin is `latest`.

**Then the repin failed on the next step, and that is the real finding.**
CI fetched `mc` from `https://dl.min.io`, which now answers 410 Gone: *"The
open-source MinIO Server, MinIO Client (mc) and MinIO KES projects are
archived and no longer maintained. MinIO does not provide product support,
security updates, or security advisories for them, and does not accept or
process vulnerability reports concerning them."* `curl` without `-f` saved
that notice as the binary and exited 0, so the failure surfaced sixty
seconds later as thirty alias retries rather than as a download error. The
step runs `mc` from the pinned image now, through `MC_HOST_local` because
each `docker run --rm` is a fresh container and an alias would not survive
to the next one. Rehearsed locally against a throwaway MinIO on the port CI
uses: three buckets, GOVERNANCE 365d on evidence, and no lock on samples,
which is what docs/11's destruction path requires.

**The archiving itself is the owner's decision, not a CI chore.** The WORM
guarantee under every exhibit in this system now rests on software that
will receive no security fix, and that is a sentence a disclosure process
will eventually ask about. It is recorded as `docs/17` F24, with the three
options and their costs, and against `docs/16` C2, which is the
confirm-externally item it changes. Nothing is broken today and nothing
here should be settled by whoever next sees a red build.

### The documentation pass

Two thousand lines lighter, with nothing true removed.

**Four documents were doing no work.** `TestFlight.md` was a dated record of
installing an artefact three releases old, at 52 migrations and 1269 tests,
whose three defects were all fixed within the week; the procedure it followed
is `release/INSTALL.md`. `db/concept/` was a 467-line SQL sketch for comms,
the lab and ingest, all three of which shipped and migrated past it, and it
had already misled one reader: the 2026-07-25 survey reported the write-only
ingest constraint as concept-only when it had been live since migration 0033.
`db/seed_ontology.sql` was a third copy of the ontology, marked REFERENCE
ONLY and asking to be kept in sync by hand; measured, it was 6 node types, 22
edge types and 44 selector types behind the generated seed and held nothing
the generated one lacked. All three are gone.

**Two registers had become archives.** `ROADMAP-REMAINING.md` was 1,020 lines,
of which perhaps 150 said what was left; the rest was nine dated narratives of
review passes, and a table of nine gaps every one of which was marked closed.
`docs/17-flagged-for-review.md` was 717 lines, over half of it entries that had
been fixed. Both now carry what is open, and the closed entries survive as a
one-line index each with the date that closed them. The history they held is in
this file, which is where a dated record belongs.

**Three documents were nearly deleted and should not have been.**
`docs/02-architecture.md`, `docs/09-roadmap.md` and `docs/14-enhancement-map.md`
looked like duplicates of ARCHITECTURE and the roadmap. They are cited 85 times
by the code as the provenance of a rule: `docs/14 U2` is why an under-cleared
analyst is told that something was withheld, and eight call sites say so. They
were restored and cut instead, to the brief, the phase exit criteria and the
enhancement items, and the division of labour is now stated at the top of each:
docs/02 is what was specified and why, `ARCHITECTURE.md` is what was built.

**Every em dash and en dash is gone,** 1,272 of them, replaced by the
punctuation the dash was standing in for: a full stop where an independent
clause followed, a comma for a qualifying phrase, a colon before a definition,
parentheses for an aside, a hyphen for a range. Three passes were needed. The
first classified line by line, and these documents are hard-wrapped, so it read
the clause after a break as a phrase when the verb was on the next line. The
second bounded a block at a blank line, so an aside opened inside one bullet and
closed inside the next, leaving a parenthesis unbalanced. The third reads whole
blocks, bounds them at list items and table rows, refuses to touch code, and
asserts that the parenthesis count it changed is balanced.

**And the stale claims each of those exposed.** `docs/10`, `docs/11` and
`docs/12` still opened with "Status: concept. Not implementation-ready." for
three phases that had shipped. `docs/17` still listed login timing
equalisation as deferred, a year after a test pinned it, and the deferred table
described the API as connecting as the table owner, which the production
deployment stopped doing in Wave 1. `docs/02` said there was no production
manifest. `ARCHITECTURE.md` cited two documents by line number, and said
`docs/16` holds **four** blocking legal items where it holds five: the same
undercount the 2026-07-26 correction caught in the roadmap and the counsel
pack, still sitting in the third document.

**And one the pass caused and then caught.** The generated head counter
matched `` `0001`-`0061` `` through a fixed-width lookbehind on the en dash,
so removing the dash turned that check off silently. Repairing it found
that the same pattern had never matched the prefixed form,
`` `db/migrations/versions/0001`-`0061` ``, which had been quoting 0059 on a
0061 tree the whole time. A counter written in a shape nothing checks is the
defect this tree keeps finding in itself; this is the third instance.

### Roadmap items 8 to 13: a size policy, a key ring, a refusal, one alpha, and the gate on dead letters

**8. The exhibit size cap is a declared policy.** It was a module constant
(256 MiB, changed by editing source) on an upload whose every accepted
byte is locked under COMPLIANCE for the retention period, which is a
decision about a permanent commitment nobody in the deployment had taken.
`NOCTORNAL_MAX_EVIDENCE_BYTES` declares it (bytes, or `512MiB`), read once
by the router through `config.declared_cap`; a production boot refuses
without it, and refuses either cap declared unusably; the readiness check
`evidence_size_cap_declared` reports what THIS process enforces and says
"restart" when the environment has been edited underneath it; the console
reads `GET /cases/{id}/evidence/policy` once and prints the cap beside the
picker, and refuses a larger file before the upload starts (the server
stays the authority). The sample cap is declared the same way
(`NOCTORNAL_MAX_SAMPLE_BYTES`, on `/samples/policy`), without the boot
insisting, because that bucket is not locked. docs/08 owns the policy and
says what to do above the cap: not split the exhibit.

**9. The envelope's `key_id` selects a key.** It was written beside every
blob and read by nothing: `decrypt` accepted it and used the one
environment key regardless, docs/05 promised a rotation runbook nothing
could run, and a KEK that changed under a live database surfaced as an
`InvalidTag` out of a login (a 500 to the analyst) while the register
stayed green because its only KEK check asked whether the value was 32
bytes. Now a ring: `NOCTORNAL_TOTP_KEK` is the active key under
`NOCTORNAL_TOTP_KEK_ID` (default `env:v1`), `NOCTORNAL_TOTP_KEK_RETIRED`
holds `id=base64` keys that only open, and `decrypt` selects by the
blob's recorded id. The readiness check `kek_ring_opens_stored_secrets`
opens up to a thousand rows per (table, key id) across the five sealed
columns and COUNTS, because before the ring every blob was recorded as
`env:v1` whatever key sealed it, and one row's verdict is not a group's.
It says which of the two faults it found: no key of that id, or a key
of that id that does not open the blob. Login answers **503 by name**
(`AuthOutcome.SECOND_FACTOR_UNAVAILABLE`), after the password verified,
burning no lockout attempt and naming the check. `scripts/rewrap_secrets.py
--apply` re-seals every row under the active key, compare-and-set per row,
and `--legacy-key-file` brings home rows a pre-ring key sealed under the
same id. The four-step runbook is in `security/envelope.py`, the template
and the production README.

The development database this was written against is the case the check
exists for: 93 enrolled accounts and 153 samples, all `env:v1`, of which
65 accounts and 69 samples opened under no key on the machine: test
rows left by killed runs on 2026-09-10, sealed by a `.env.local` that has
since been regenerated. The register on that machine is red on the new
check until they are deleted, which is the correct answer; CI's fresh
database is green. The ring test rotates AWAY from whatever key it finds
and back again in a `finally`, so it can run on that database too.

**10. A bare positive Telegram id is refused.** docs/17 F1's residual
since 2026-07-26: `1234567890` was assumed `u:` on a strong selector, so
an MTProto channel observed as a bare number merged with a same-numbered
user. `telegram_id_norm` now returns nothing durable for it and
`noctornal_ontology.refusal()` says why in one sentence naming `u:<id>`
and `c:<id>`. It is the sentence `SelectorStore` raises, `comms.normalise`
returns as its note (it also accepts the typed forms now, which it did
not), and the contact-block parser records beside an unresolved
`Telegram:` line. Closing it exposed a hole beside it: `SelectorStore.
record` stored whatever the normaliser returned, and for anything it
could not reduce that was `''`: one row per case per type for every
unreducible observation, a merge lead between strangers on a strong type.
An empty canonical form is refused. Rows typed by assumption before today
keep their `u:` (nothing can recompute a type that was never observed);
`scripts/telegram_bare_ids.py` lists them per case.

**11. The canvas dims by the theme's steps.** `confAlpha` in app.js
carried its own 1 / 0.72 / 0.45. The theme had raised `--conf-low` to 0.58
for contrast (Alpha 5) and the sociogram never noticed, so the inspector
printed one opacity and the edge was painted at another, and docs/06
still said 0.45. `loadPaint` reads the three tokens through `cssVar` like
every other painter, `paintIsComplete` reports one that does not resolve,
and a test holds app.js, theme.css and docs/06 to one number.

**12. The dead-letter listing's decisions are `evaluate()`'s.** `GET
/ingest/dead-letters` decided access three ways of its own: a SQL
restatement of `require_global`, a SQL restatement of four of the five
case checks, and label predicates in the query. Each was correct on the
day it was written, and every authorization defect this tree has shipped was a
query that never called the gate. `PgAccessResolver.resolve_global`
resolves a global verb into an `AccessContext` (the relationship check
satisfied by construction, stated); `_holds_global` reads the verb and
step-up checks off the decision; the caller's cases are the ones the gate
allows one at a time; and every RETURNED row is put to the gate against
its own labels, through its case or through the global verb for an
unattached row. The SQL predicates only bound the fetch. Three tests
replace `evaluate` with a verdict of their own and watch rows appear and
vanish with it.

**13. One scheduler, one adapter: "only if you collect".** The
scheduler half is Wave 1: the cron sidecar in the production compose runs
`scripts/collection_poll.py` on a five-minute resolution and each source
keeps its own jittered cadence. The adapter half is unchanged: RSS is the
one adapter, and XenForo/MyBB/Telegram stay behind docs/16 L3 and the
owner's own condition on the item. Not built, and said so.

**Also.** `scripts/refresh_counters.py`'s head pattern was a lookbehind on
a single space, and the roadmap's live paragraph wraps between "head" and
the number, so that one paragraph said `0060` on a `0061` tree while every
other document was held exactly: the defect the tool exists to kill,
inside the tool. The pattern crosses a line break now.

### Wave 2: the console holds no credential

The console kept the login-body token in page memory for exactly two paths
that could not read the cookie: the live websocket, which authenticated
from a token in its first frame, and the Lab download, which is
cross-origin so no `__Host-` cookie can reach it. Both are closed, and the
login response no longer carries a token at all.

**The websocket takes the cookie.** `ws.cookies` is readable on an upgrade
and the cookie value IS a session token, so `_handshake` prefers it and
keeps the first frame only for `scripts/bootstrap.py session`, which mints
in a shell and has no cookie jar. A browser cannot set a header on an
upgrade, so the CSRF double-submit is impossible there; `SameSite=strict`
plus an explicit `Origin` check refused before `accept()` is what stands in
its place. Measured in a browser: sign in, open a case, reload, reopen.
The dot stays live, `sessionStorage` and `localStorage` are both empty, and
the only cookie script can see is `__Host-csrf`.

**The Lab download is a one-shot ticket.** Minted on the application origin
under the cookie session, so the double-submit applies to the mint; stored
as a hash (migration 0061, `lab.download_ticket`); redeemed exactly once by
a single conditional `UPDATE`, so two simultaneous redemptions cannot both
win; sent in the POST body rather than a URL, because a URL reaches the
access log, the Referer and the history. Sixty seconds, because it is a
hand-off between two requests the browser makes back to back.

**Then the token went.** `POST /auth/login` answers 204 with the cookie
pair and nothing else. `deps.session_token` still accepts a Bearer, which
is how a script client and the `#token=` hand-off work; what is gone is
login handing one out. Twenty-seven test files that read the token from
that response now mint a session directly, the way `bootstrap.py` does.

**What the review caught, and it was not small.** Sign-in was completely
broken: `doLogin` still read `out.token` from a response that had become a
204, `_fetch` returns null for a 204, and every form sign-in threw, was
swallowed by the catch, and told the analyst "Unexpected error" while the
server had in fact signed them in and set the cookies. There is now a pure
test that login answers 204 with no body, which nothing had covered.

Two security defects were closed after the first pass. The redemption
audited every failed presentation including one that matched no row (a
path reachable on the sample origin with no credential at all, writing into
an append-only hash-chained log), so an unknown ticket is now a sampled
warning and the route carries a named rate limit. And the redemption
re-checked the sample's labels but not the ACCOUNT, so inside the
sixty-second window a deactivated analyst still got the archive; it now
re-derives the account and the permission, and the residual is stated
exactly where it is bounded.

A third finding predates this wave: `/api/v1/live` is routable on a process
configured as the sample origin, because the middleware that makes that
process serve bytes and nothing else never runs for a websocket scope. The
upgrade is refused there now.

**A control that would have shipped silently broken.** The `Origin` check
compared only against the configured origin. The shipped launcher binds
`127.0.0.1:8000`, `NOCTORNAL_BASE_URL` keeps its matching default, the
console is opened at `localhost:8000`: two genuinely different origins,
correctly distinguished, and the result was that every live socket was
refused for every developer, before `accept()`, which reaches a browser
with neither code nor reason. It was found by opening the console, not by
reasoning. The rule now also accepts the origin the request arrived on,
which is the ordinary same-origin test, needs no configuration, and is not
weaker: a cross-site page cannot make `Origin` and `Host` agree.

**Known.** The one residual on the ticket is stated in `0061` and in
docs/17 F22: a ticket minted under a session revoked inside the following
sixty seconds can still be redeemed, by a holder whose account is still
active, still permitted, and for a sample they may still read. When this
wave landed, a `NOCTORNAL_TOTP_KEK` that did not match the one an account
was enrolled under made `POST /auth/login` answer 500, and the
`totp_kek_set` readiness check could not see it; the key ring above closed
both on 2026-09-11.

### Wave 1: it can be deployed as a service rather than run as a script

Until now the only way to run this was `scripts/launch.ps1` on a laptop:
one uvicorn process bound to loopback, the schema's owner as the database
role, the object store over plain HTTP, and a compose file whose first
line says not to derive a deployment from it. There was no Dockerfile in
the tree at all.

**`infra/production/` is the real one, and QUICKSTART now says so.** One
host, docker compose, no orchestrator. Caddy terminates TLS for the
application and the sample origin and is the only thing that publishes a
port; Postgres, Redis and MinIO are reachable only on the compose network.
A one-shot `migrate` job runs Alembic as the schema owner and everything
else waits for it. `infra/production/README.md` is the operator procedure,
including what this deployment still does not give you.

**The API no longer owns the tables it writes.** `noctornal_app` is
created at initdb (the only place `CREATE ROLE` can live, since this
tree forbids the migration role from being a superuser), and migration
0060 grants it. Verified against a running stack: the API connects as
`noctornal_app`, `core.node` is owned by `noctornal`, and
`ALTER TABLE audit.event DISABLE TRIGGER USER` comes back **"must be owner
of table event"**. That is the append-only audit and custody chain
defended by the database rather than by the application's good manners.

0060 is a complete no-op when the role is absent, because ten `*_pg` test
files need ownership to run `ALTER TABLE ... DISABLE TRIGGER`, and CI runs
both the upgrade and the downgrade round trip. CI creates the role by
running `db/init/10-app-role.sh` itself, so the ten new privilege tests run
there rather than skipping.

**A production process refuses to start on a development secret.**
`config.verify_environment()` reports every problem at once, each with what
it costs, and only when `NOCTORNAL_ENV=production`: a laptop and CI are
untouched, which is why the check is still there in a week. Measured: a
container given `dev_only_change_me` in its DSN, `SMTP_ALLOW_PLAINTEXT`
and `NOCTORNAL_ENABLE_DOCS` names all three and does not boot.

**The readiness register now refuses a quiet green.** Four of the thirteen
checks are blocking, `report()` carries `blocking_failures`, and two things
consult it: `POST /collection/sources/{id}/run` answers 409, and so does
the unattended cron path. The second was added after the first, in this
same change: a gate on the attended route only would have let the cron
poll real sources on a deployment whose blockers were red, which is
precisely the claim the tier is making. Two new
checks: `ingest_pepper_set` and `app_db_role_not_owner`.

**The sample origin is a compose service.** The same image, a second
process, its own hostname. Verified: `origin_split()` answers `app` on one
and `sample` on the other, from the server process's own environment.

**Things that run on a timer now run.** A `cron` service runs
`scripts/notify_drain.py` and the new `scripts/collection_poll.py`. The
collection runner respects each source's jittered `next_due_at` rather than
imposing a cadence (docs/04 and docs/18 both name a scheduler on a
regular tick as an operational-security failure), and a new per-source
advisory lock stops two runners corrupting one source.

**Known, and not fixed here.** When this wave landed, the websocket and the
Lab download still authenticated from the login-body token and a reloaded
session was not live; Wave 2 above closed all three. `docker exec` does not
inherit a variable exported inside a container's entrypoint, which made two
verification probes report failures the deployment did not have. Both were
the probe, and `/proc/1/environ` is what to read instead.

## Alpha 5.2: 2026-09-10

The b-revision of Alpha 5.1, closing what a re-read of it found. Alpha 5.1
wrote a linter for the previous review's examples; this closes the classes
those examples belonged to.

### The counters are generated, and the tolerance is gone

`test_doc_invariants` allowed a quoted test total to sit within five per
cent of the tree. At this size that is eighty tests of slack, and Alpha
5.1 shipped a README claiming 1627 against a tree of 1639, stale, and
green, because the drift fitted inside the band. `scripts/refresh_counters.py`
now writes every live counter (tests, revisions, Alembic head, version,
completion) from the tree, the test asserts that running it would change
nothing, and the tolerance is zero. Same arrangement as `db/schema.sql`.

Two numbers that nothing can derive are gone rather than unchecked: the
"collected items" totals, which need a pytest collection, now live only in
these per-release entries, where they are dated records of one run.

### The invariant tables are held to each other

Alpha 5 reworded invariant 7 in CONVENTIONS and ARCHITECTURE, credentials
never leave the **vault**, which runs inside the API process, because there
is no collector. The README's table, the one a new reader meets first, went
on saying "never leave the collector, decrypted only in the worker process":
two processes this build does not have, on the front page, under a linter
that was looking for the removed `sigma.js`. All three statements of each
invariant are
now held to a distinguishing word, so a row reworded into something the
tree does not do fails whatever it was reworded to.

### Behaviour that was designed and never built

Auto-merge survived the Alpha 5 pass in the ontology definition, the
Telegram normaliser, the generated TypeScript, a comms test and the README,
all describing it in the present tense. A strong-selector collision raises
`StrongSelectorConflict`, a merge *lead* an analyst confirms. The register
that catches this now reads source and tests as well as prose, and carries
its maintenance rule: when a decision record says a thing was never built,
add it here.

### Smaller, same shape

- `retract_assertion`'s own docstring still said "history is superseded,
  not overwritten" above the stamp-in-place UPDATE that Alpha 5.1 decided
  was a marked row.
- `apps/api/pyproject.toml` described itself as "Session 3 lands
  authentication", packaging metadata of a 0.5.1 release, in no linter.
- README claimed 59 revisions "all reversible". They are reversible on an
  EMPTY database, which is what the round-trip test proves; a downgrade
  past `0017` on a populated one is refused on purpose.
- README sold COMPLIANCE-mode WORM without saying the shipped compose file
  sets the bucket DEFAULT to `GOVERNANCE 365d`. The per-object COMPLIANCE
  lock `EvidenceStorage.put()` applies is the guarantee; the bucket default
  is the floor for anything written by another path.
- Three overall completion figures (92.8%, ~92%, ~95%) are now one, and
  only `ROADMAP-REMAINING.md` works it out.

**Known.** The first run of `refresh_counters.py` rewrote two dated records
it walked past: "it had 673 passing tests" and "surveyed at revision 0052".
Both were restored, the shapes were narrowed to four-digit totals and the
`Alembic head` phrase, and the tool now prints every line it changes. A
generator loose in prose is a new way to lose history, and it is on the
first page of that script.

The Redis GCRA agreement test still fails on the development box every run
and passes on CI: clock drift between the WSL container and the host, and
the injected-clock refactor is still owed.

## Alpha 5.1: 2026-09-09

Follow-up release. **Still not audited, and still not lawful to operate
against real material until the five blocking items in
[docs/16](../docs/16-legal-and-external.md) are settled by somebody
outside this codebase.** Eight items from the owner's review of Alpha 5,
each with a test that fails on the tree as it was:

- Body caps: `POST /samples` and `POST /cases/{id}/deception/emails` are
  enforced by `BodyCappedRoute` at the ASGI receive, like evidence. The
  routers' private chunked reads, which ran after the multipart parser
  had spooled the whole body, are gone.
- The CSRF double-submit compares in constant time (`hmac.compare_digest`
  over bytes; a non-ASCII header is a 403, not a TypeError).
- The login audit hashes the address the session is bound to
  (`client_ip`), not the proxy's.
- The command palette offers every pane the rail has, in rail order; a
  test holds the two together.
- Invariant 5 decided: a retraction is a marked row, stamped once, not a
  supersession; a test pins that nothing else on the row changes.
- One session story across QUICKSTART, ARCHITECTURE and SECURITY: the
  cookie is the session; the login-body token is an in-memory,
  login-lifetime capability for the websocket and the Lab download until
  those two paths accept the cookie.
- CONVENTIONS no longer claims an implemented auto-merge or cursor
  pagination, and counts 59 revisions. README refreshed (live CI badge,
  Canvas 2D, 1627 tests, 59 revisions, generated `db/schema.sql`) and now
  held by `test_doc_invariants.py` like every other document.

**Known.** CI on the release commit: 2273 passed, 0 skipped, on a fresh
database. On the development box the Redis GCRA agreement test
(`test_redis_and_python_agree_request_for_request`) fails at its usual
iteration 23 every run, clock drift between the WSL container and the
host, the injected-clock refactor still owed. The samples positive
control leaves one quarantined 64 KB `cap.bin` per full-suite run in a
reused database, because a submission writes to the append-only access
ledger and can never be deleted; the same residue policy as custody.

Not in this release, by decision: the cookie pair on the websocket and
the sample origin, a `key_id` that selects a KEK, a COMPLIANCE bucket
default, the Telegram bare-positive refusal, the confidence-threshold
alignment, RLS under a non-owner role, a collector process (and
nothing of L1 to L5 in software).

## Alpha 5: 2026-09-09

Review release. **Still not audited, and still not lawful to operate
against real material until the five blocking items in
[docs/16](../docs/16-legal-and-external.md) are settled by somebody
outside this codebase.** Nothing in this release touches those.

An external product review of Alpha 4 was accurate on every point checked.
Its recurring finding was this codebase's own signature defect: a
document, docstring or counter claiming something the code does not do.
This release answers its first two tiers.

### The documents describe the program that exists

Eight documents still described the July sketch, every piece of it removed
or never built: Next.js (removed), OpenFGA and SpiceDB (removed),
NATS and Celery (removed), three trust zones (superseded), a sigma.js
WebGL sociogram (replaced by Canvas 2D), UUIDv7 (not in the tree).
The tree has been one FastAPI process on Postgres 16 with a
vanilla console under a strict CSP, a Postgres access gate and a Canvas 2D
sociogram since August. Every live description now says so; every
reversed decision keeps its history with a dated superseded-by note; the
launch scripts no longer announce containers that do not exist; and a test
refuses any new mention of the removed stack unless the line marks it as
history. `README.md` is the owner's and was left alone.

The version is single-sourced from `pyproject.toml` (it said 0.1.0 while
the package said 0.4.0). `db/schema.sql` is generated from a migrated
database and diffed in CI. It had named five of eleven schemas under a
docstring calling it a mirror. Test and migration counts are dated
snapshots held to the tree by a test, and a document that quotes an
Alembic head must quote the real one.

### Before any second analyst

- **ACH cells can be scored from the console.** The stance route had
  existed since Phase 6 with nothing calling it. Each evidence × hypothesis
  cell opens a chooser showing the assertion's Admiralty grading and the
  five-point stance scale; the ranking re-renders on save.
- **Recovery codes can be typed.** The login field admitted six digits
  only, so the documented clock-skew fallback was a bootstrap script that
  bypasses MFA.
- **The console uses the cookie session.** `__Host-session` is HttpOnly
  with a readable CSRF half; nothing is written to web storage; logout's
  cookie deletions carry `Secure`, which browsers had been ignoring. A
  `#token=` link can no longer replace a session the browser already holds
  (it did, browser-wide, in the first cut of this change, caught by the
  adversarial review), and the server refuses to adopt a cookie for a
  different account with a 409 and an audit row. The websocket still
  authenticates from a token in its first frame, so a session restored
  from the cookie is honestly "not live" until the next sign-in, and says
  so.
- **Two `labelOf` functions became one.** The second silently shadowed
  the first, and projection-only nodes printed `null`.
- **Bodies are capped before they are buffered.** Evidence uploads had no
  cap at all onto a COMPLIANCE-locked bucket; ingest checked its cap after
  buffering the payload. Both now refuse with 413 before the bytes
  accumulate.
- **The dead-letter listing is scoped** to what the caller can read; it
  had listed every case's failures to any holder of global `ingest.read`.
- **The sample-origin check is decided by configuration, never by the
  Host header.** It had compared against `request.url`, which Starlette
  builds from a client-supplied header, and was unsatisfiable from a
  console whose CSP allowed only its own origin. Three variables and five
  verdicts now decide it; the UI CSP names the sample origin; unset means
  the control is OFF and every download refuses, in the readiness register
  and in every document that describes it. The sample origin is a second
  process of this code, a deployment decision recorded, not made.
- **The persona status write has a ceiling and checks its rowcount**; it
  had burned a RED persona for any holder of the global verb who knew the
  id, and returned 200 for an id that did not exist.
- **Credential-free websocket handshakes are refused before `accept()`**
  and bounded per peer. The first cut refused after accepting, which under
  uvicorn's websockets backend let a hostile peer hold the transport for
  ten seconds uncounted, measured, not reasoned, by the review that
  caught it.
- **Migration 0059 binds every compartment column, and the ingest key's
  forced compartment, to the registry.** A raw UPDATE or a psql typo can
  no longer file material under a compartment nobody registered. The
  migration refuses to run over legacy values and prints the cleanup.
  Eleven test fixtures and the demo seeder had been writing unregistered
  keys, several passing only because an earlier file left the key behind;
  each now registers what it writes.

### The hygiene checker was vacuous from a worktree

`scripts/check_source_hygiene.py` matched its skip list against absolute
path parts, so from any checkout under a `.claude/` directory it scanned
nothing and reported a clean tree. It now compares in-tree paths and
refuses an empty scan. It also fails the build on the owner's private
alias, which shipped on the licence page of three releases before this one.

### Known

The suite is not order-independent on a reused database (see Alpha 4).
`test_ratelimit_redis::test_redis_and_python_agree_request_for_request`
fails deterministically on the development box and has since July; its
docstring records the injected-clock refactor it needs.

Full suite on the release commit, both pytest roots, migration 0059:
**2255 passed, 3 failed**, that Redis flake, and the two version-contract
tests, which failed in the recording run because the version was bumped
while it ran and pass on the final tree.

## Alpha 4: 2026-09-02

Completion release. **Still not audited, and still not lawful to operate
against real material until the five blocking items in
[docs/16](../docs/16-legal-and-external.md) are settled by somebody
outside this codebase.** Nothing in this release touches those.

This one closed gaps rather than adding surface, and most of what it
closed was a control that existed and could not be reached, or a sentence
that claimed more than the code did.

### The custody ledger is verified for the first time

`core.evidence_custody` has been hash-chained since migration 0024, under
a docstring invoking FRE 902(13), (14), and nothing had ever recomputed
it. The internal audit log had a verifier, a CI step and a UI button; the
record actually produced to a court had none of the three.

It now has all three: `custody_verify.py`, `GET /audit/custody/verify`
under `audit.read`, a CI step beside the audit chain, and a control in
Governance → Audit chain. It checks LINK, CONTENT, FORK and GENESIS
across the whole ledger, and because the chain is global, naming an
exhibit narrows what is *reported* and never what is checked. The scoped
answer says so rather than reading like a completeness pass.

**What it still cannot see is a tail truncation.** Deleting the newest
rows orphans nothing and needs no rehash, so the ledger still agrees with
itself. That is the first entry in the module's own list of what it cannot
see, and the response carries `last_id`, `checked` and `tail_row_hash` so
an operator recording them out of band can catch a decrease. A run-to-run
equality check on the hash is *not* the defence it looks like (the hash
changes on every honest append) and the docstring says which two checks
do work.

### Break-glass raises something

Since Alpha 3 the grant is read by `PgAccessResolver.resolve()` and does
what its docstring always promised. `record_use()` is called only when the
grant is what made an access possible, so the security officer's review
queue counts accesses the grant actually bought rather than a constant
zero.

### Controls that existed and could not be reached

- **The readiness register** (`GET /admin/readiness`, and an Admin
  section) answers what this deployment can establish about itself, with
  the evidence beside each line. It is the code-side half only: the
  docs/16 items that need a human are named as out of scope, and two items
  it *can* partly check say so in their passing evidence rather than
  leaving the operator to infer it.
- **The delivery ledger**, `notify.delivery` has recorded every refusal
  since 0029 and every destination since 0044, and nothing read it. There
  is now a route and an Inbox → Deliveries view. It carries kinds,
  channels, addresses and reasons; never subjects or summaries.
- **The assumptions register** (migration 0056), the last named feature
  gap in Phase 6. An assumption is what the analysis takes for granted,
  and writing it down is what makes it reviewable. Open and confirmed
  statements reach the report; withdrawn and refuted ones do not.
- **Retention rules can be confirmed from the console.** The panel that
  lists unconfirmed rules offered no way to confirm one, so the only route
  was `curl`.
- **Escalation of an unacknowledged priority-1**, three registered
  notification kinds that had no producer, and a `notify_drain.py` cron
  entry.

### The compartment registry (migration 0057)

Compartments were free text, so a typo was a case nobody could see. They
are now registered, and every write site validates against the registry.

The migration refuses to run rather than silently skipping a value it
cannot register, and the decision about what to do with a legacy value
that cannot satisfy the format is stated in its docstring rather than
left to be discovered.

### Fixes worth naming

- **The purge reported bytes destroyed that were still in the bucket.**
  `EvidenceStorage.delete()` inserts a delete marker on a versioned,
  locked bucket and returns success. The purge now calls
  `delete_all_versions`, marks only rows whose objects the store confirmed
  gone, and counts exhibit ROWS in the operator-facing counter rather than
  object VERSIONS, which two docstrings had claimed it already did.
- **The evidence integrity alarm was an outbound-email amplifier.** It
  re-fired on every read of a corrupt exhibit, on a route with no rate
  limit, and each alarm then fanned out to every security officer. It is
  now idempotent while unacknowledged.
- **Strict session binding covered the HTTP path only.** A token refused
  on every request was accepted on the live event stream, where it also
  slid the idle window and kept the victim's session alive.
- **`/sources/{id}/run` returned a RED source's hostname** in its error
  string, under a module docstring certifying that route as safe.
- **`/analytics/latest` claimed `cached: true`** with no hash check, and
  the console rendered that as "unchanged since the last run", staleness
  reported as freshness, on the pane that names people.
- The collection listing endpoints filter on the caller's ceiling;
  `suppressed` and `triage_state` have writers; search reaches
  `collect.document`. The triage write is gated on the document's label
  and its source's, because the read is.

### The console

Custody verify, the delivery ledger, the readiness register, retention
confirmation, the assumptions register, and the analytics pane showing the
last completed run instead of an empty scoreboard. `/auth/me` now carries
`display_name`, so the app bar greets an analyst by name rather than with
their own UUID.

Also: `.h3`/`.h4` were scoped to the analytics pane while three other
panes used them and got the browser's default `<h3>`; `.pane-title` had
been in the Inbox markup since it was written and was never defined; the
keyboard sheet ran past the bottom of a short viewport with its close
button on the far side; and the two widest tables now scroll inside their
own box.

### Documentation is now checked against the tree

`test_doc_invariants.py` proved that a cited *document* exists. The
roadmap is written mostly in three other currencies (source files, test
names and endpoints) and none of them were checked. Three new tests
close that: a cited module must be in the tree, a cited test must be
defined, and a cited endpoint must be routed.

The scoreboard's overall figure was corrected from ~95% to 92.7%. It had
never been recomputed after the per-phase numbers were revised downward,
so the summary and the table it summarised disagreed, which is the same
defect the document catalogues everywhere else.

### Known

The suite is not order-independent on a REUSED database:
`test_an_expired_dead_letter_can_be_purged_even_if_it_predates_0040`
passes alone and fails when an earlier test in the same session has left a
case with expired retention and unpurged evidence. It is a property of the
fixture estate, not of the purge, and a fresh database does not show it.

## Alpha 3: 2026-09-01

Interface release. **Still not audited, and still not lawful to operate
against real material until the five blocking items in
[docs/16](../docs/16-legal-and-external.md) are settled by somebody
outside this codebase.** Nothing in this release touches those.

### The console was reskinned

Elevation now comes from LIGHT rather than paint: a translucent wash and a
hairline over a gradient ground, instead of a ladder of five opaque greys.
That is what makes a panel read as lit rather than filled, and it is the
single largest visual change here. It brings a radius scale (4/8/12/14 and
a pill), a 4px spacing scale, a shadow scale and motion tokens, the first
cut had six ad-hoc radii between 3px and 10px, which is what made the
console look a decade older than it is.

The seventeen rail tabs moved from Unicode dingbats to inline SVG. That is
not only cosmetic: a dingbat is drawn by whichever font the OS falls back
to, so the rail's weight and optical size varied per machine, and two of
the seventeen (U+2751, U+25E9) have no coverage in the stock Windows UI
font and rendered as empty boxes.

### The theme contract is now enforced

`theme.css` has claimed since it was written that app.css names no colour
outside the token file. That claim was false, and the test it named as the
enforcer did not exist. Nine raw `rgba()` literals had accumulated in
app.css and twelve hard-coded hexes in app.js, four of them duplicating
tokens the theme already defined and nothing used.

The app.js case was the worse one. The canvas painters read a token and
fell back to a literal (`PAINT.surface2 || '#2D2030'`) and `cssVar()`
returns `''` for a token that does not resolve. `''` is falsy, so a renamed
token did not fail: it silently painted the PREVIOUS theme onto the canvas
while the DOM around it painted the new one.

`test_theme_contract.py` (18 tests) now checks all of it: no colour literal
in either file, no undefined token, no dead token, no radius outside the
scale, and the colour rules the theme file declares load-bearing.

### Contrast fixes, several of them real defects

- `--text-tertiary` carried real labels at 3.79:1 for the whole of the
  first cut. It is 4.52:1 and clears AA for the first time.
- `--danger` sat at 3.70:1 while being the colour that says a thing will be
  destroyed. Now 4.99:1.
- `.chip.conf-LOW` and `.st-none` set a dim colour AND inherited a dim
  opacity, compositing to 1.83:1, a confidence label nobody could read.
  Confidence stays encoded as opacity; the floor moved to 0.58.
- Form controls had no boundary: `--hairline` measures 1.48:1 against the
  card a field sits on. A dedicated `--field-edge` measures 3.30:1. This
  cannot be fixed with a fill. The ground is near-black, so a recessed
  field reaches only 1.18:1 however dark it goes.
- `--artefact-finance` and `--alert` were 4.4 degrees apart, which violated
  the theme file's own stated rule that the two must not converge. Now 17.0.
- The seven node hues are held apart by CIEDE2000 rather than by eye: the
  closest pair went from 12.0 to 15.8.

### Responsive

Three media queries became ten, including the first height-axis rules in
the file. Every real failure in this layout was a height failure: the rail
is a column of seventeen tabs needing ~900px, and it used to `overflow:
hidden` and simply amputate the last few with no way to reach them.

The app bar no longer wraps its buttons onto two lines, and no longer
scrolls the page sideways. `#hdr-user` was 326px of that bar (a third of
it) because `/auth/me` returned a user_id and nothing else, so the pill
could only render a raw UUID. (`/auth/me` carries `display_name` and
`email` as of Alpha 4, and the bar now renders the name.)

### Also

- The read-path Postgres tests are gated on `DATABASE_URL` like every other
  `*_pg.py` file. Without one they errored in fixture setup rather than
  skipping, so a healthy local run ended `902 passed, 890 skipped, 11
  errors`.
- All sixteen console screenshots re-shot on the new UI, against the
  documented `OP-SHOWCASE-26` showcase seed. The **Analysis** pane is no
  longer the empty "Run analysis" prompt it had been in every previous
  release: brokerage, Burt constraint, effective size, communities and the
  key-player cut set are computed and shown.

## Alpha 2: 2026-08-25

Second packaged release. **Still not audited, and still not lawful to
operate against real material until the five blocking items in
[docs/16](../docs/16-legal-and-external.md) are settled by somebody
outside this codebase.** No amount of code closes them.

### New

- **Analyst administration.** Creating an account used to require a shell
  on the server with `DATABASE_URL` and the TOTP key exported. There is
  now an **Admin** pane: create analysts with one-shot credentials, grant
  and revoke global roles, set clearance, deactivate (which revokes their
  sessions), unlock after failed logins, and re-issue a TOTP secret for
  the analyst whose phone is gone. Behind `user.manage`, SYS_ADMIN only,
  step-up enforced.
- **First-run setup in the browser.** A fresh install offers setup on the
  sign-in screen instead of demanding the CLI. The door is gated on the
  user table being empty, under an advisory lock, and closes permanently
  at the first account.
- **Phase 4's read path.** `collect.document` and `collect.watch_hit`
  were written by the collector from the day the phase landed and read by
  nothing. A watch could fire four hundred times and an analyst saw the
  integer. Feeds -> **Collected** now lists documents and watch hits,
  with acknowledgement.
- **Dual-control approvals have a surface.** Before this, a case with
  dual control on merges could not be merged from the browser at all: the
  endpoint demanded an `approval_request_id` nothing could produce.
- **Metric-history trend chart** (Analysis -> Trend), the last UI gap in
  Phase 3.
- **New theme.** Wine-shifted "Mulberry Nocturne" palette; tokens live in
  `theme.css` so a reskin never touches structure.
- `start.cmd` for double-click launching on Windows.

### Fixed

- **Every phase has now had an adversarial review** -- Phase 6 was the
  last. Nine findings, all closed, including `unmerge` writing recorded
  endpoints over an edge a later live merge owned (reversal is now
  LIFO-enforced), a dry-run purge that reported all-zero counts so the
  preview could not distinguish "nothing due" from "twelve exhibits about
  to be destroyed", and a refused approval whose audit row was rolled
  back by the transaction that refused it.
- **The audit chain had no anchor.** A forged "first row" passed every
  check and left `/audit/verify` answering INTACT. Now reported.
- **Break-glass no longer claims an elevation it does not perform.** It
  never raised effective clearance; the claim is withdrawn rather than
  implemented, because an analyst who believes it worked stops looking
  for another way in during the incident it exists for.
- Four analyst panes that reported a failure as a fact about the case,
  including co-participation rendering "undefined -- undefined" on every
  row under a fully green suite.

### Still not in it

- The five blocking legal items (docs/16 L1-L5). Sample handling and
  stealer-log data must not be switched on until they are settled.
- No security audit and no penetration test.
- XenForo / MyBB / Telegram collection adapters; document embeddings; a
  collection scheduler process.
- Fuzzy hashing, YARA and sandbox detonation. Each absence is recorded on
  the sample row with its reason.
- Deferred hardening: session IP/UA binding, RLS under a non-owner
  database role, DNS-rebinding-proof SSRF protection, login timing
  equalisation.
- WebAuthn -- deliberate; TOTP is the floor.
- CONCOR; the assumptions register.

### Verification at release

| | |
|---|---|
| Tests | 1891 passing, 0 failing, 0 skipped, across `apps/api/tests` and `packages/ontology` |
| Lint | ruff clean |
| Database | Alembic head 0055 |
| Adversarial passes | 9, each of which found a real defect |


## Alpha 1: 2026-07-26

First packaged release. **Not audited; not lawful to operate against real
material until the four items in [README.md](README.md) are settled.**

### What is in it

Every phase has a service, a test suite, an HTTP API gated by the
five-part access check, an analyst pane, and at least one adversarial
review.

- **Graph and assertions**, nothing is written without a graded source.
- **Sociogram** with projections, ego networks, shortest path, and an
  as-of timeline. **Live**: another analyst's changes now arrive without a
  refresh.
- **Analytics**, centralities, Leiden communities, Burt constraint, cut
  vertices, key-player sets, signed balance. Computed over the projection
  and labelled as such.
- **Collection**, adapter interface, scheduler, persona vault, watch
  matching, and a proposal review gate.
- **Notification and egress**: one classification gate on every outbound
  path, quiet hours, digests, HMAC webhooks, and a delivery ledger that
  records refusals with their reason.
- **Tradecraft**, reversible entity merge, dual control, ACH, redacted
  report builder, retention and purge, break-glass with mandatory review.
- **Comms**, durable-identifier normalisation across 15 platforms,
  contact-block parsing, PGP verification with three outcome classes, and
  co-participation into the sociogram.
- **Samples**, separate-origin download, encrypted at rest, quarantine to
  RE queue, static triage with recorded gaps, and a detonation
  authorisation record.
- **Ingest**. Write-only keys, raw-before-parse, category classification,
  triage scoring, near-duplicate folding, and a dead-letter queue.

### Notable in this release

- **Live change push.** Postgres `LISTEN`/`NOTIFY`, statement-level, so a
  400-row write wakes a client once. The socket carries **no case
  content**. It is a hint to refetch through the gated endpoints, which
  is why it needs no filtering logic of its own.
- **The Lab pane.** Invariant 10 as a screen: metadata renders, bytes
  never do. No preview, no hex view, no `innerHTML` and no iframe anywhere
  in it.
- **Detonation / VM panel.** Records an authorisation and submits nothing,
  with the consequence of each exposure level written next to it.
- **Deceptive-character defence.** Bidi overrides and zero-width
  characters are substituted before reaching the DOM, at the data
  boundary rather than at each of the two dozen sites a label is drawn.
- **A `?` keyboard map** and a request indicator covering every fetch.

### Known limitations

Documented rather than hidden. `docs/17-flagged-for-review.md` is the
full list.

- No third-party security audit.
- WebAuthn is not implemented; authentication is password + TOTP.
- Fuzzy hashing (imphash, ssdeep, TLSH), YARA matching and sandbox
  detonation are **not built**. Each absence is recorded on the sample row
  with its reason, a NULL imphash reads as "no imports", a recorded gap
  reads as "nobody looked".
- Deferred hardening: session IP/UA binding, RLS under a non-owner
  database role, DNS-rebinding-proof SSRF protection, login timing
  equalisation.
- No collection scheduler process, collection runs when invoked.
- Metric history is not charted, and CONCOR is not implemented.

### Verification at release

| | |
|---|---|
| Tests | 1206 passing, 0 skipped, across `apps/api/tests` and `packages/ontology` |
| Lint | ruff clean |
| Database | Alembic head 0045 |
| Adversarial passes | 7, each of which found a real defect |
