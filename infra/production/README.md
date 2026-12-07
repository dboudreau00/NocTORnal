# Production deployment: one host, docker compose

This directory is the whole deployment: a reverse proxy, Postgres, Redis,
MinIO, the API, a second process serving the sample origin, a cron loop, the
collector (the one process that holds the persona key), the Lab's loops, the
egress proxy and the analysis worker. There is no Kubernetes here and no
cloud service; the target is one Linux box you control.

Read [What you are NOT getting](#what-you-are-not-getting) before you rely
on this for casework. It is short and it is the honest part.

---

## Before you start

You need:

* A Linux host with Docker Engine and the Compose v2 plugin (2.24 or later,
  for the optional egress env files), and root on it. Run the commands below as
  an ordinary user with `sudo`. The `docker compose` ones carry it because step 1
  makes the env files root's and mode 600, and `docker compose` reads them as
  whoever runs it; from a root shell, leave `sudo` off.
* **Two** DNS names pointing at that host: one for the console, one for
  sample downloads. They must be genuinely separate names. Invariant 10
  puts hostile bytes on an origin that holds no analyst session, and the
  runtime cannot tell a real split from a CNAME onto the same host
  (`docs/16` C9), so nothing will catch it for you if they are not.
* Ports 80 and 443 reachable from wherever your analysts are. Nothing else
  is published: Postgres, Redis, MinIO and both application processes are
  reachable only from the compose network.
* A checkout of this repository on the host, or a release zip unzipped there
  (a zip carries no execute bit, so the scripts below are run with `bash`).
  Every command below is run from the repository root. Nothing but the
  repository belongs in it: that
  directory is the build context of the one image every service runs, so a
  stray file there is copied into every container by the next
  `up -d --build`. In particular a database dump never goes there (see
  Backups).
* `python3`, 3.8 or later, for the installer step that writes the secrets
  files (it uses the standard library alone).

Counsel has work to do before an analyst signs in. See
[What stays red, and what a red check refuses](#what-stays-red-and-what-a-red-check-refuses).
Doing it after the stack is up is fine; doing it after the first ingest is
not, and the collection route refuses to poll until it is done.

---

## 1. Write the secrets files

```sh
( umask 077
  cp infra/production/secrets.env.example infra/production/secrets.env
  cp infra/production/caddy.env.example   infra/production/caddy.env )
sudo bash release/install.sh --production-secrets
```

The parentheses are deliberate. The `umask` is there so the two files are
created private from the first byte, and it must end with the subshell: left
in force in your shell it would also make everything you create afterwards
unreadable to the containers (the files a later `git pull` writes, which
the containers read through bind mounts). Whatever your shell's own `umask` is, [check the modes
before you start the stack](#4-start-it).

The second command (`release\install.ps1 -ProductionSecrets` on Windows,
as the user who owns the files) needs only a `python3` on the host. It
runs with `sudo` because the files it writes are root's and mode 600,
which the lock-down below makes all of them, and run as anybody else it
cannot read them; edit them afterwards with `sudoedit`. It creates
`postgres-init.env` and `migrate.env` beside `secrets.env` from their
templates, mode 600, and writes the secrets that are machine-chosen and
must agree across files:

* the **Redis password** and `REDIS_URL`, which signs in as the limiter's
  own Redis user (see [The limiter's Redis](#the-limiters-redis));
* **`redis.env` and `minio.env`**, mode 600, from the Redis and MinIO lines
  of `secrets.env`: Postgres, Redis and MinIO read no `secrets.env`, so each
  holds what it reads and nothing else. Run the step again whenever you
  change one of those lines, or the service keeps the old value;
* the **audit pepper**, `NOCTORNAL_AUDIT_PEPPER`, which keys the hashes the
  audit log keeps of a client's address and of what a failed sign-in typed
  as its email, and the preview a purge's dry run hands back, when it is missing, the placeholder, shorter than 16
  characters or a copy of the ingest pepper or the TOTP key. One that is
  none of those is never replaced;
* the **schema owner's password**, into `postgres-init.env` and inside
  `migrate.env`'s DSN, but only when Docker says the database volume does
  not exist yet. initdb fixes the owner's password for good, so on a host
  where it cannot tell, the command asks you to choose it instead.

It prints the name of everything it changed and never a value. It exits
non-zero when it refused, or when a choice is left that only you can make (the
schema owner's password, on a host where Docker cannot say whether the
database volume exists), and says what. A placeholder still in a file is
listed as a `note:` line and does not change the exit status; every one of
them needs a real value before `up`. Run it again once you have filled them
in: it changes only what still needs changing, and the notes are gone.

Six files so far, because six different readers must hold six different
things (the two egress files are in [Egress](#egress-the-only-way-out)):

| File | Read by | Holds |
|---|---|---|
| `secrets.env` | api, sample-origin, cron, the collector, lab-triage, lab-cron and embed-pass | everything below that a running process needs |
| `caddy.env` | Caddy alone | the two hostnames and the TLS mode |
| `postgres-init.env` | postgres alone | the passwords initdb takes: the owner's `POSTGRES_PASSWORD`, the request role's, the system role's, the egress role's |
| `migrate.env` | the migrate job alone | `NOCTORNAL_MIGRATION_DATABASE_URL`, the owner's DSN |
| `redis.env` | redis alone | `REDIS_PASSWORD` and `REDIS_URL`, written from `secrets.env` by the installer step |
| `minio.env` | minio and minio-init alone | MinIO's root pair and any other `MINIO_` setting of the server's, the sample and preservation account keys and the bucket names, written from `secrets.env` by the installer step |

Postgres, Redis and MinIO run as root and check nothing, so a key in their
environment would be readable to anybody who ran code in one of them: none
reads `secrets.env`, and `compose.yml` holds every secret of the
application's blank on each of them whatever its own file says
(`docs/17`, 2026-11-15).

The owner `noctornal` is the Postgres image's bootstrap superuser. Row-level
security does not bind it, and it can switch off the append-only triggers
on the audit and custody tables in one statement, so its credential is in
no file a running service reads (`docs/17` F52). `compose.yml` hands every
service but postgres and the migrate job both variables empty, whatever
`secrets.env` says; the API and the cron jobs refuse to run holding either
(and refuse a published credential too, with one code, 2, so an alert can
tell a job that would not start from a pass that failed); and the migrate
job refuses to run without its DSN, or with one still carrying a
placeholder. Moving an existing deployment to this layout is
[release/secrets-upgrade/README.md](../../release/secrets-upgrade/README.md).

`secrets.env.example` is the reference for every variable: what it is, and
what breaks when it is wrong. Work through it top to bottom. The API
refuses to start on a placeholder it can recognise, and several other
values fail quietly rather than loudly.

**The two legal declarations stop the API.**
`NOCTORNAL_PROHIBITED_CONTENT_POLICY` and `NOCTORNAL_DESIGNATED_PERSON` ship as
placeholders, and a production API, the sample origin and the collector refuse
to start while either one is: the message names both. That is deliberate. A
template copied as it stands would declare a policy nobody wrote, so there is
no way past it but a value. Put in a reference an auditor can follow to the
prohibited-content policy your counsel wrote (`docs/16` L1), and the name of
the person material is escalated to. The software records both and cannot
verify either.

`caddy.env` holds the three values the TLS terminator needs (the two
hostnames and the TLS mode) and nothing else. Caddy is the one process the
internet reaches before any sign-in, so it does not receive `secrets.env`.
On a tree from before 2026-10-03 those three lines lived in `secrets.env`:
copy them into `caddy.env` before `up`. Without the file compose refuses
the whole stack up front, before it stops anything that is running.

Generate passwords from a URL-safe alphabet, because four of them are
embedded in URLs and an unencoded `@`, `:`, `/` or `#` silently truncates a
DSN into a different, valid-looking one:

```sh
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

That makes 43 characters, which is too long for the two MinIO service
accounts `minio-init` creates. MinIO takes a service account's access key at
3 to 20 characters and its secret key at 8 to 40, and `minio-init` refuses
any other length by name, before it creates anything (and with it the API,
which waits for it). For `SAMPLE_ACCESS_KEY` and `PRESERVE_ACCESS_KEY` use
`secrets.token_hex(8)` (16 characters), and for `SAMPLE_SECRET_KEY` and
`PRESERVE_SECRET_KEY` use `secrets.token_urlsafe(24)` (32 characters).

**The TOTP key-encrypting key** is the one value with a shape requirement.
It must be base64 that decodes to **exactly 32 bytes**. This is the method
`release/install.sh` uses, and it checks the length for a reason. In this
deployment the boot check catches a bad one for you: `NOCTORNAL_ENV` is
`production`, so the API runs the envelope's own reader before it serves
anything and refuses to start, by name. Everywhere else the first thing to
notice is a second factor that cannot be sealed or opened, a different
program, long after anyone would connect the two.

```sh
python3 -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
```

Losing that key costs far more than the second factors. It seals every
column `apps/api/src/noctornal_api/security/sealed.py` lists: each
account's TOTP secret, each stored victim credential, the data key of every
sample (preserved samples included) and each configured integration's
credential. A collection persona's credential is sealed by a key of its
own, `NOCTORNAL_PERSONA_KEK`, in `collector.env` (see
[The collector](#the-collector-the-one-service-that-holds-the-persona-key)).
A database restored without the key that sealed it opens none of them: no
enrolled account can complete a sign-in (it answers 503), and no victim
credential or sample can be read again.
Nothing recovers them short of the key, so back it up with every backup of
the database, somewhere that is not this host. Rotating it loses nothing:
the envelope keeps a ring (`NOCTORNAL_TOTP_KEK_RETIRED`, see the
template), the readiness check `kek_ring_opens_stored_secrets` says
whether every stored secret still opens, and
`scripts/rewrap_secrets.py --apply` moves them under the new key.

**The mail stamp key** is optional, and without it uploaded mail records no
SPF, DKIM or DMARC verdict: every `Authentication-Results` header is kept as
the sender's claim, because nothing else in a message tells your mail
server's verdict from a forged one (`docs/19` section 2.1). Your border mail
server signs with it and the API verifies, so make it here and give the same
text to both. It is base64 of 32 bytes:

```sh
python3 -c "import base64,secrets;print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Put it in `NOCTORNAL_MAIL_STAMP_KEY` (the template has the id and the
rotation steps), set `NOCTORNAL_TRUSTED_MTA_HOSTS`, and install the signer on
your mail server ([`mail-stamp/README.md`](mail-stamp/README.md)). A ring
the API cannot read is refused at boot, by name. The sample origin has it
blanked in `compose.yml`, and the egress proxy refuses to start holding it;
the other services that read `secrets.env` hold it as they hold the TOTP
key. The readiness row `mail_stamp_key` says whether it is set.

Then lock the files down. Between them they hold every password in the
deployment, and the egress files below hold the proxy's keys and database
password. The subshell's `umask` above created `secrets.env` and `caddy.env`
private, and the installer step creates the files it writes mode 600, owned
by whoever ran it, which with `sudo` is root already; this makes all of them
root's:

```sh
sudo chown root:root infra/production/secrets.env infra/production/caddy.env infra/production/postgres-init.env infra/production/migrate.env infra/production/redis.env infra/production/minio.env
sudo chmod 600      infra/production/secrets.env infra/production/caddy.env infra/production/postgres-init.env infra/production/migrate.env infra/production/redis.env infra/production/minio.env
```

Every `.env` file in this directory is excluded from the image build
(`.dockerignore`) and from git (`.gitignore`), and a test holds both lists to
each other, so a file you add here is not baked into an image. They are still
plain files on this host.

Do not put a colon in `MINIO_ROOT_USER` or `MINIO_ROOT_PASSWORD`. The
`minio-init` service hands them to `mc` as a URL, where a colon ends the
access key, and it refuses a pair with one by name. A password from
`token_urlsafe` never has one.

> `docker compose config` prints these files' contents, resolved into each
> service's environment. Do not paste that output into a ticket.

Write three more files before the first `up`. `collector.env` holds the
persona key and is read by the collector service alone (see
[The collector](#the-collector-the-one-service-that-holds-the-persona-key)).
Without it the collector refuses to start and **nothing is polled**, feeds
no persona reads included. `egress-proxy.env` and `egress-client.env` hold
the egress keys ([Egress](#keys-and-files), which says how to make them).
Without them the API refuses to start, naming the client and fingerprint
keys, the egress proxy restarts in a loop, and cron, the collector, lab-cron
and embed-pass, which wait for the proxy, never start: `up` itself exits 1
with `dependency failed to start`. The keys are made by the application
image, so build it first. Make the certificate directory first too, as
yourself: the first `docker compose run` mounts `tls/public` from it, and
Docker creates a missing mount source as root with a mode of its choosing,
which step 3 then has to correct:

```sh
mkdir -p -m 755 infra/production/tls
sudo docker compose -p noctornal-prod -f infra/production/compose.yml build
```

---

## 2. Check the two passwords that are written twice

`POSTGRES_PASSWORD` (`postgres-init.env`) also appears inside
`NOCTORNAL_MIGRATION_DATABASE_URL` (`migrate.env`), and
`NOCTORNAL_APP_DB_PASSWORD` (`postgres-init.env`) also appears inside
`DATABASE_URL` (`secrets.env`). The
installer step compares the first pair and says so when they differ;
nothing compares the second. A mismatch surfaces on first boot as the
migration job failing to authenticate, which reads like a bug in the
migration.

There are two Postgres roles on purpose. `noctornal` owns the schema and is
the only thing that ever runs Alembic. `noctornal_app` is least privilege,
is not the owner, and cannot `ALTER TABLE ... DISABLE TRIGGER`, which is
precisely what a compromised API process would want in order to write
around the audit and custody chains. The app role is created by
`db/init/10-app-role.sh` **at initdb**, and initdb scripts run once against
an empty data directory: changing `NOCTORNAL_APP_DB_PASSWORD` later does
nothing to an existing cluster, and you have to `ALTER ROLE` by hand.

**A volume that was initialised without that password has no `noctornal_app`
at all.** There is then nothing for `DATABASE_URL` to name, and production
refuses to start on the owner or a superuser (the refusal names the
variable, never the role). Either start from a fresh volume with the password
set (`down -v` destroys the case file and the evidence, so only where there is
nothing in it), or repair the running cluster with the repository's own
script, which creates `noctornal_app` and `noctornal_worker` with no password
and grants them what the migrations grant:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml run --rm --no-deps migrate \
  sh -c 'DATABASE_URL="$NOCTORNAL_MIGRATION_DATABASE_URL" python scripts/runtime_roles.py ensure --production'
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec postgres psql -U noctornal -d noctornal
#   at the psql prompt:   \password noctornal_app     and      \password noctornal_worker
```

`\password` asks for the new password at a prompt and hashes it in `psql`, so it
is on no command line and in no log. Put the same passwords in `DATABASE_URL`
and `NOCTORNAL_WORKER_DATABASE_URL`, then `up -d`.

---

## 3. Issue the internal certificates

The API refuses to start unless `MINIO_SECURE` and `SAMPLE_SECURE` are both
`true` (`apps/api/src/noctornal_api/config.py`). The argument is not about
the password (under SigV4 the secret key never crosses the wire) it is
that every exhibit's bytes do, and each request carries a signature
anything on the path can lift and replay against the evidence bucket until
it expires.

The deployment has a certificate authority of its own, which signs one
certificate for each server inside the compose network that speaks TLS:

```sh
sudo python3 scripts/internal_tls.py init
sudo python3 scripts/internal_tls.py check
```

`init` lays them out under `infra/production/tls/` so that a private key is
mounted into the server that uses it and into nothing else:

| Under `tls/` | Holds | Mounted into |
|---|---|---|
| `public/` | `ca.crt`, the CA every client trusts | every service that connects to one of the servers, at `/certs` |
| `minio/` | `public.crt` and `private.key`, the names MinIO looks for | `minio` alone |
| `postgres/` | `server.crt` and `server.key` | `postgres` alone |
| `redis/` | `server.crt` and `server.key` | `redis` alone |
| `ca/` | the CA's key and certificate | nothing |

It runs with `sudo` because every file it writes is root's, and it states
every mode rather than trusting your `umask`: `tls/` and `public/` 755,
`ca.crt` 644, every other directory 700 and every key 600. That is not
decoration. Every container drops all Linux capabilities, so root inside
one is an ordinary user to the files it is given: it reads only what it
owns or what `other` may read. The application containers (uid 10001) read
`ca.crt` because anybody may, and MinIO (root, without `DAC_OVERRIDE`) reads
its key because root owns it. Run as yourself, `init` says that MinIO will
not be able to read its key, and `check` fails a key that is not root's.

Postgres speaks TLS 1.3 to the network and nothing else. `pg_hba.conf`,
beside `compose.yml`, admits a connection from the network over `hostssl`
alone, so a client that leaves `sslmode` out is refused by the server, and
every DSN asks for `sslmode=verify-full` against `/certs/ca.crt`, which also
checks the server's name; production refuses to start on one that does not,
naming the variable. The templates carry it, and on an existing deployment
the installer step adds it (see [Upgrading](#upgrading)). Inside its own
container, over the socket and the loopback address, the database trusts as
the image's initdb does, so `docker compose exec postgres psql`, the backup
and the healthcheck need no certificate. Postgres refuses a key that is not
its own user's, so its entrypoint copies the pair onto a tmpfs it gives to
that user before the database starts; the key is never written to a disk.

Redis speaks TLS 1.3 and nothing else (`--port 0`): it starts on its
certificate or refuses to start, never on a plain port. Clients sign in with
the limiter's ACL password, not a certificate (see
[The limiter's Redis](#the-limiters-redis)), and `REDIS_URL` is
`rediss://` naming the same CA.

`check` changes nothing. It verifies every certificate against `ca.crt`,
checks that each names its own server and is the certificate of the key
beside it, that `public/` holds no key and that the modes are as above, and
it fails a certificate within 30 days of its end. Run it again whenever
something under `tls/` changes.

Each certificate names exactly its compose service in its subjectAltName,
`DNS:minio` for MinIO, and that is load-bearing: `minio` is what
`MINIO_ENDPOINT` and `SAMPLE_ENDPOINT` address, and it is the name each
client checks the handshake against. The CA itself carries name constraints:
it can vouch for `minio`, `postgres` and `redis` and for no other name and no
address, so its key cannot make a certificate that a container would accept
for anything else it reaches through the egress proxy.

**Keep `ca/ca.key` off this host.** It is needed only to issue a
certificate, so once the stack runs, copy it somewhere safe and delete it
here; `check` notes when it is still present. The CA lasts ten years and
each server certificate 1095 days, and nothing renews them by itself: a
certificate past its end stops every client that verifies it. To renew one,
put the key back (root's, mode 600), then:

```sh
sudo python3 scripts/internal_tls.py renew minio       # or postgres, redis; none names all three
sudo docker compose -p noctornal-prod -f infra/production/compose.yml restart minio
sudo python3 scripts/internal_tls.py check
```

The application containers are told to trust the CA: each one concatenates
the system CA bundle with `ca.crt` at start and points `SSL_CERT_FILE` at
the result.

It is a concatenation rather than the CA alone because the clients
in this build do not read that variable the same way. The MinIO client
hands it to urllib3 as `ca_certs`, which makes that file the *entire* set of
roots the evidence, raw and sample clients will trust. Everything else,
RSS collection, the webhook channel, SMTP, the readiness probe, goes
through OpenSSL's default verify paths, which are `SSL_CERT_FILE` **and**
`SSL_CERT_DIR`; the directory still points at `/etc/ssl/certs` and the image
ships the hashed symlinks, so those clients keep the public roots either
way. Pointing the variable straight at `ca.crt` would therefore not
break them, whatever the certificate count suggests. The concatenation is
kept because it costs one `cat` and removes the dependency on a base image
that ships those symlinks.

A server of the agency's own that the services must trust (an object store
or a mail relay with a private CA) joins the same file:
`sudo python3 scripts/internal_tls.py add-ca FILE` appends the certificates
in `FILE` and refuses one that carries a private key or anything that is not
a certificate. Restart the services to read it.

That file is also the only trust anchor every DSN and `REDIS_URL` names, and
the CA's name constraints bind its own signatures and no other CA's, so
`add-ca` refuses a certificate that could vouch for `minio`, `postgres` or
`redis`: a CA must carry name constraints that leave all three out, and a
certificate that is not a CA must not name one. Ask the CA's owner for one
permitted only your own names (`permitted;DNS:.agency.example`), or with the
three excluded (`excluded;DNS:postgres`, `excluded;DNS:redis`,
`excluded;DNS:minio`). A CA nobody will constrain does not go in this file:
the services that need it would need a bundle of their own, which this
release does not build (`docs/17`). `check` fails a bundle that already holds
such a certificate, from an `add-ca` before this release; take it out.

`infra/production/tls/` is gitignored and left out of the image's build
context.

---

## 4. Start it

First check the modes of the files the containers read from this checkout.
A clone or a `git pull` made under a restrictive `umask` (some hardened hosts
default to `077`) leaves them `0600`, and the containers cannot read what they
do not own: Caddy reads `Caddyfile` and `minio-filter.Caddyfile`, `minio-init` reads `mc-alias.sh`, the
application reads `tls/public`, and Postgres reads `db/init` and `pg_hba.conf`.
This prints nothing when they are right (the key directories under `tls/` are
left out on purpose: they are root's and 700, and `internal_tls.py check`
reads them):

```sh
find infra/production/Caddyfile infra/production/minio-filter.Caddyfile \
  infra/production/mc-alias.sh infra/production/pg_hba.conf \
  infra/production/tls/public db/init \
  \( -type f ! -perm -o=r -o -type d ! -perm -o=rx \) -print
```

Whatever it names, open up with `chmod go+rX <path>` (a directory needs `x` as
well as `r`), and run it again after every `git pull`. The image itself does
not depend on this: the Dockerfile makes everything it copies readable, so a
checkout made under `077` cannot produce an image the application cannot read.

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

`--build` matters. Compose reuses an existing local image tag, so after any
code change an `up -d` without it redeploys the old image and you see no
change.

The order is enforced by the file, not by you: Postgres reaches a real TCP
healthcheck, the migration job runs `alembic upgrade head` as the owner and
must succeed, MinIO's buckets are created, and only then do the API, the
sample origin and the cron loop start. A migration that will not apply
means an API that never starts, which is the correct outcome, code ahead
of its schema fails on the first query touching a new column and reports
that as a bug in whatever endpoint happened to run first.

Watch it come up:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml ps
sudo docker compose -p noctornal-prod -f infra/production/compose.yml logs -f migrate api
```

`caddy-init`, `migrate` and `minio-init` are one-shot and are expected to sit
in `exited (0)`. Everything else should be `running`, and `api`, `sample-origin` and
`analysis-worker` should reach `healthy`.

`caddy-init` runs again at every `up`, over volumes Caddy has by then filled
with directories only uid 10002 may open, and Caddy does not start unless it
succeeds. Once Caddy has started, confirm a second run
succeeds too:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml run --rm caddy-init; echo $?
# 0
```

### If the API refuses to start

It will print every reason at once, each naming a variable and what it
costs. That list is the whole fix. There is no second problem waiting
behind the first. It never quotes a value, so the output is safe to read
over someone's shoulder.

### If `up` fails creating the network

`Pool overlaps with other one on this address space` means another Docker
network on this host already holds one of this file's subnets:

| Network | Subnet | Who is on it |
|---|---|---|
| `noctornal` | `172.31.243.0/24` | every application service, the database, Redis, MinIO and the egress proxy; internal |
| `edge` | `172.31.244.0/24` | the egress proxy (and Caddy under `compose.acme.yml`); the one route out |
| `frontend` | `172.31.247.0/24` | Caddy, api and sample-origin; internal |
| `ingress` | `172.31.248.0/24` | Caddy alone, for its published ports; no masquerade |
| `exits` | `172.31.245.0/24` | the egress proxy and its Tor or VPN sidecars |
| `models` | `172.31.246.0/24` | the egress proxy and a local model server; internal |

`noctornal`, `edge`, `frontend` and `ingress` can move. Pick a free /24 and
change every place that names the old one, all of them in the same edit:

* the `subnet` in the `networks:` block at the bottom of `compose.yml` and,
  for `noctornal` and `frontend`, the `ip_range` and `gateway` beside it: the
  range is the upper half of the /24 (`.128/25`), the gateway is `.1`, and the
  fixed addresses below must stay outside the range (see
  [After a host reboot](#after-a-host-reboot));
* for `noctornal`, the `x-egress-ip` address at the top,
  `NOCTORNAL_EGRESS_PROXY_URL` on api, cron, collector, lab-cron and
  embed-pass, and `NOCTORNAL_EGRESS_LISTEN` on the egress proxy, each of
  which repeats the egress address because a YAML alias cannot be spliced
  into a string;
* for `frontend`, the `x-caddy-ip` address at the top (the address uvicorn is
  told to trust for `X-Forwarded-For`), and the `ipv4_address` in
  `compose.acme.yml`, which repeats it because an alias cannot reach across
  files;
* for any of the four, `NOCTORNAL_EGRESS_INTERNAL_CIDRS` on those six
  services. It names the deployment's own networks, which no route may reach.
  Left naming the old subnet, it would guard a network that is no longer
  there and leave the new one open to a route. The code's default for a
  process without the variable, `egress_policy.DEFAULT_INTERNAL_NETWORKS`,
  is these four as shipped.

`grep -n '172\.31\.24[3478]\.' infra/production/compose.yml infra/production/compose.acme.yml`
lists them; after the edit it should find nothing outside comments. A Compose
override file of your own can carry the same changes instead, with `!override`
on the `ports`, `networks` and `ipam` keys it replaces (Compose 2.24 or later).

`exits` (`172.31.245.0/24`) and `models` (`172.31.246.0/24`) cannot be moved
by editing this file: the code holds both (`egress_routes.EXITS_NETWORK` and
`MODELS_NETWORK`), so a sidecar or a model server on a moved network is
refused. Free those two on the host instead.

### After a host reboot

Nothing to do. Every service restarts with Docker (`restart: unless-stopped`),
Docker is enabled at boot by the packages from docs.docker.com, and the console
answers about half a minute after the host is up. Caddy (`172.31.247.10`, on
`frontend`) and the egress proxy (`172.31.243.11`, on `noctornal`) hold fixed
addresses; every other container is dealt one from the upper half of each
subnet only (`ip_range`), so however the services start, none of them can take
those two.

A deployment started before Beta 1.3 had no such range. A reboot starts every
service at once, two containers without a fixed address could be dealt the
addresses Caddy and the proxy own, and those two then failed with `Address
already in use` and stayed down: the console did not answer, and `up -d` alone
could not bring it back, because the two that had taken the addresses were still
running. `down`, then `up -d`, does (the data volumes are kept), and
[Upgrading](#upgrading) puts the range in place.

---

## 5. Create the first account

While `iam.app_user` is empty (and only then) one route creates the first
administrator. It hands out `SYS_ADMIN`, `SECURITY_OFFICER`, `CASE_OWNER`
and `ANALYST`, which is right for a single-operator install and clears the
two account-shaped readiness items in one call, `security_officer_present`,
which is blocking, and `sys_admin_present`, which is not. It answers 409
forever afterwards, and it counts every row, active or not.

**It needs a secret only you hold.** Caddy publishes 80 and 443 as soon as
the API is up, the hostname is in certificate-transparency logs within
seconds of the certificate being issued, and the route's path is public in
this repository, so whoever called it first on an open address would own
the deployment's administration and the officer role that reviews
break-glass. Two ways to do step 5, and the first is the default:

- **From the server, no web door at all.** Leave `NOCTORNAL_SETUP_TOKEN`
  unset in `secrets.env` (it ships commented out). In production the route
  then does not exist (404, as an unknown path answers) and the console never
  offers the first-run card. Create the account with the command in the
  second block below.
- **Through the web, with a one-time setup token.** Before `up`, put a
  token of at least 32 characters in `secrets.env`, for example the output
  of `openssl rand -hex 32`, as `NOCTORNAL_SETUP_TOKEN=...`. The API
  refuses to start with a shorter one. The route then answers only a request
  that carries it in an `X-Setup-Token` header, or typed into the console's
  first-run card, which asks for it when the server says it is needed. A
  missing or wrong token is a 403, compared in constant time and counted
  against the sign-in failure limit.

`$NOCTORNAL_SETUP_TOKEN` below is a variable in your own shell, not a file
the command reads, so set it first to the value you put in `secrets.env`
(`export NOCTORNAL_SETUP_TOKEN=...`) and `unset NOCTORNAL_SETUP_TOKEN` when
you are done. An unset one sends no usable token, and the route answers 403.

```sh
curl -sS -X POST https://YOUR-CONSOLE-HOSTNAME/api/v1/setup/first-admin \
  -H 'content-type: application/json' \
  -H "x-setup-token: $NOCTORNAL_SETUP_TOKEN" \
  -d '{"email":"you@example.org","display_name":"Your Name"}'
```

Add `-k` while `NOCTORNAL_TLS_MODE=internal`: those certificates come from
Caddy's own CA and nothing public trusts them.

The token is one-time in the way that matters: it opens the door only while
the table is empty, and once the first account exists the route answers 409
whatever is sent. Then delete the line from `secrets.env` and run `up -d`
again, so the secret does not stay in the environment of every service.

**The credentials come back once and are not retrievable.** Save them, then
sign in at `https://YOUR-CONSOLE-HOSTNAME/ui` and enrol your authenticator.

To make the first account from the server instead (and this is the only way
when no token is set), run it from a container:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps api python scripts/bootstrap.py create-user \
  --email you@example.org --name "Your Name" \
  --roles SYS_ADMIN,SECURITY_OFFICER,CASE_OWNER,ANALYST
```

Note the explicit `--roles`: the script's own default is
`CASE_OWNER,SYS_ADMIN` and leaves you with no `SECURITY_OFFICER`, which
means break-glass refuses every request because nobody can review one.

---

## 6. The readiness register

```
GET /api/v1/admin/readiness
```

Fifty-one checks, each with the evidence behind it and, when it fails, the
action that fixes it. It needs `user.manage`, which is a step-up
permission, so re-enter your second factor first.

`ready: true` means the code-side preconditions hold. It does **not** mean
the deployment is lawful, and `readiness.py` is explicit that it never did:
several entries in `docs/16` are decisions only a human can take, and the
software records declarations it cannot verify.

The sample origin runs its own copy of the register at the same path on its
own hostname, and that is the only way to confirm the split from the
outside: the process there should report `sample_origin_configured` as
"this process is the sample origin", while the console's reports "this
process is configured as the application origin and refuses every
download". Both are correct. That pair of answers is the origin split
working.

Nobody can sign in at the sample hostname (its login route 404s, and the
console's cookie belongs to the console's host), so ask it with a session as
a bearer, `Authorization: Bearer <session>`, which `scripts/bootstrap.py
session` mints from the server. Read only `sample_origin_configured` there.
That process holds no system database role (S1), so every row that counts
across the deployment, `security_officer_present` and `migrations_at_head`
among them, fails with "this process has no system database connection",
and `ready` is false. That is the role split working too; the console's
register is the one that answers for the deployment.

> The sample-origin process serves only the sample download, its preflight,
> `/healthz` and that readiness endpoint. Everything else 404s there, on
> purpose: the console, the login form and every case route must not exist
> at the hostname that serves hostile bytes.

### What stays red, and what a red check refuses

Four of the fifty-one are **blocking** (`readiness.BLOCKING_CHECKS`):
`prohibited_content_policy`, `sample_origin_configured`,
`retention_rules_confirmed` and `security_officer_present`. "Blocking" is
not a synonym for important, everything in the register is important. It
means a caller refuses on it: `POST /api/v1/collection/sources/{id}/run`
answers 409 and names the failing checks while any of the four is open, so
a covert poll against a real target cannot run before somebody has settled
them.

`sample_origin_configured` is on that list and should be green by the time
you get here: step 1 sets `NOCTORNAL_SAMPLE_ORIGIN`, and this compose file
runs the second process that satisfies it. The other three are the ones a
correctly configured stack still comes up red on, because two of them are
decisions nobody but a human can take and the third needs an account that
does not exist yet.

`sys_admin_present` is also red on a fresh stack and is deliberately **not**
blocking, `readiness.py` says why at length: it is an operability failure
rather than a decision taken too late, and refusing on it would land on
somebody who cannot act on the refusal, because the register that explains
it needs `user.manage` and `SYS_ADMIN` is the only role that holds it.

Two more are green on a correctly written secrets file and worth knowing
by name. `evidence_size_cap_declared` is red until
`NOCTORNAL_MAX_EVIDENCE_BYTES` is declared (the boot refuses without it,
so in this deployment you cannot reach the register with it unset) and
goes red again if the variable is edited without a restart, because the
cap is read once at start. `kek_ring_opens_stored_secrets` opens stored
secrets with the key ring and is the check that catches a KEK that
changed under its id; it is green on a fresh stack and stays so through a
rotation done as the template describes.

Two report on what the boot check and `docs/16` C8 ask of the secrets file
and of Redis. `credentials_not_published` names every credential that still
carries a value this repository, its CI or MinIO publishes (a `replace-me`
placeholder, the development password, a key of one repeated byte, a Redis
URL with no password); in this deployment the API refuses to start on any
of them, so it is green whenever you can read it. `redis_limiter_isolated`
reads the limiter's Redis ACL over the limiter's own connection, and
counts keys in that Redis that are not under its `rl:` prefix, and keys in
that instance's other databases, without reading a value. In production it
fails when the ACL does not confine the limiter (see
[The limiter's Redis](#the-limiters-redis)); it is green on this compose
file's Redis, which nothing else uses.

`proxy_hops_declared` reads `NOCTORNAL_TRUSTED_PROXY_HOPS`, the number of
proxies in front of the API, which is what the rate limiter, the sign-in audit
and session binding take the client's address from. It is green at 1, which is
this compose file's one proxy and what `secrets.env.example` sets, and in
production it is red when the count is unset or 0: the client's address is
then whatever the server reports as the peer. This compose file starts uvicorn
with `--forwarded-allow-ips` for Caddy, so there it is the client's own; a
deployment started any other way would see the proxy for every client in all
three. It is not blocking, and a count above the real one is not caught by any
check, because it lets a client choose its own address.

`conversations_minimisable` (decision 231) is green on a fresh stack and red
while a closed case still holds a conversation that nobody assigned to it is
cleared to minimise. It says whether, never which case or how many, because
every holder of `user.manage` reads it: the Security officer's Oversight,
Minimisation gaps, names the cases, and the remedy is the case's Lead
investigator assigning one who is cleared. It is not blocking, and a case not
yet closed with such a conversation is a caveat on the green row.

`internal_hops_encrypted` reads how this process reaches Postgres and the
limiter's Redis: the register's own database session from `pg_stat_ssl`, the
sslmode each DSN asks for, and the protocol, cipher and certificate end date of
the limiter's own Redis connection. In production it is red when either hop is
not TLS 1.3, when a DSN does not ask for `sslmode=verify-full`, or when
`REDIS_URL` is not `rediss://` or switches off the check of the server, and it
names the hop; a unix socket stays on the host and passes. Outside production
it is green and says what it read, since the development stack is plain text
on purpose. It is not blocking. The Redis certificate's end date in its
evidence is the one to watch: `internal_tls.py check` fails within 30 days of
it.

**1. `prohibited_content_policy`**, `docs/16` L1. Sample ingest is refused
until `NOCTORNAL_PROHIBITED_CONTENT_POLICY` and
`NOCTORNAL_DESIGNATED_PERSON` are set, and setting them is a declaration,
not a control: a false one produces a working system and an unlawful
deployment. Counsel has to write the policy first, and it has to settle who
is notified when screening trips, what the `REJECTED` path does with the
bytes (this build **preserves** them by default: moved into the
object-locked `PRESERVE_BUCKET` under a legal hold, still encrypted, and
retrievable only by a lead investigator a Security Officer has authorised.
Set `NOCTORNAL_REJECTED_SAMPLE_DISPOSITION=destroy` only where the policy
requires destruction, and destruction is still refused under a legal
hold), the reporting obligations in both
operating jurisdictions, and whether you are authorised to hold known-
material hash sets at all. Then point the variable at something an auditor
can follow and restart the API.

**2. `retention_rules_confirmed`**, `docs/16` D3. Six retention rules ship
as placeholders. The periods are jurisdictional and this build cannot
choose them, so each one waits for a named human to attach a rationale:

```
GET  /api/v1/retention/rules            (lists which are still placeholders)
POST /api/v1/retention/rules/{category} {"retain_days": N, "rationale": "..."}
```

`retention.manage` is step-up gated. The point of the confirmation is not
the number. It is that somebody's id is attached to it, and that the
rationale answers "why does this category expire when it does" to somebody
who was not in the room.

**3. `security_officer_present`** (blocking) and **`sys_admin_present`**
(not), both are cleared by step 5, which is why that step grants both
roles. `audit.read` and break-glass review are held by `SECURITY_OFFICER`
alone, and `user.manage` by `SYS_ADMIN` alone: with neither, the only
repair path is a database shell.

`smtp_configured` will also be red until `SMTP_HOST` names a relay that
speaks TLS. That one is configuration rather than a decision, and
`SMTP_ALLOW_PLAINTEXT` must stay unset. It exists for a development
Mailpit, and a production deployment carrying it sends case summaries in
the clear on the day STARTTLS fails.

Three more are red on a fresh stack that is configured correctly (six red in
all: these three, `smtp_configured` and blocking items 1 and 2). None of them
is blocking, and each row's action says the same:

* **`egress_routes_cover_sources`** and `smtp_configured` again: `SMTP_HOST`
  is set and no `smtp` route admits it, so mail is held. Create the route
  (Administration, Egress, or `scripts/egress_setup.py`) with the relay's host
  and port. Both rows go green together.
* **`dual_control_policy_changeable`**: changing which operations need two
  people needs a proposer and a different countersigner, and an account
  holding `SYS_ADMIN` never countersigns. The account step 5 makes holds
  both, so until a second person holds `SECURITY_OFFICER` without
  `SYS_ADMIN`, nobody can change that policy. That is the safe direction:
  every operation keeps the requirement it has. Grant the role (Admin,
  Accounts) when there is a second person.
* **`pgp_verifier`**: the image's gnupg is Debian's `2.4.7-21+deb13u1`, the
  version the Dockerfile pins, whose
  version number is below the floor the verifier enforces, so every signature
  check records `NO_VERIFIER`. Debian carries the fixes under the older number.
  Once you have checked the package changelog, attest it with
  `NOCTORNAL_GPG_PATCHED_AS=2.4.9` in `secrets.env` and restart. The row
  shows the attestation, and every verification records it.

---

## Health and readiness endpoints

Two unauthenticated paths answer a probe, on the API and on the sample origin
alike, and neither is rate limited:

| Path | Answers | Use it as |
|---|---|---|
| `GET /healthz` | 200 `{"status":"ok"}` while the process is up; it asks nothing | liveness: restart the process when it stops answering |
| `GET /readyz` | 200 `{"status":"ok"}` when a connection with the process's own `DATABASE_URL` answers within 2 seconds and `public.alembic_version` holds exactly the heads of `db/migrations`; otherwise 503 `{"status":"unavailable"}` | readiness: send traffic only when it is 200 |

`/readyz` is the question compose answers with `depends_on` the migrate
service completing, for a deployment that has no such thing (a cluster's
Pod starts when it is scheduled). It names no version, no revision and no
reason; the reason goes to the process's log by name
(`schema_not_at_head`, `database_unreachable`, `schema_absent`,
`database_url_unusable`, `migrations_unreadable`). It does not look at Redis,
the object store, the egress proxy or the worker, so the console is served
while those are down and the register says which. The verdict is held for
5 seconds and asked by one caller at a time, so a flood of probes costs the
database one connection a window per process. A probe that arrives while that
question is open is not made to wait for it: it is told the last verdict, or
503 before there has been one, so a database that accepts and never answers
holds one of the server's threads and not the ones `/healthz` needs. This compose file uses
`/healthz` only, and nothing here changes unless you point a probe at
`/readyz`.

A process that serves no HTTP (the collector, the cron loop, the Lab's
workers) asks the same question with `python scripts/wait_for_schema.py
--wait 120`: exit 0 once the schema is at head, 1 when the wait ran out, 2 when
the environment is refused as every job refuses it (it connects with
`DATABASE_URL`, never the schema owner's credential). It prints one line that
names a class of failure and never a revision, a host or a credential.

---

## The limiter's Redis

Redis holds the rate limiter's meters and nothing else, and that is a
property of the server rather than a hope. The `redis` service builds an ACL
file at every start from `REDIS_PASSWORD`
(stored as its SHA-256, never the password) in which:

* the **default user is off**: no password, no command, no key. A client
  that does not sign in is refused, not signed in as anybody;
* **`noctornal_limiter`** is the only user. It may read and write keys
  under `rl:` and no other, use no pub/sub channel, and run exactly the
  commands the limiter and its readiness rows send
  (`ratelimit_redis.LIMITER_ACL_COMMANDS` lists each with the reason it is
  there). It cannot `FLUSHALL`, `CONFIG SET`, `KEYS`, `DEL` or read or
  write a key outside `rl:`.

What that does not confine, so nobody reads more into it: three of those
commands reach past the limiter's own keys without reading or writing one.
`SCAN` lists every key **name** in its database (the readiness census
counts the ones outside `rl:`), `INFO` reports the server's statistics,
and `ACL GETUSER` reads any user's rules and password hashes, which here
means its own and the disabled default's, neither of which has a hash
anybody else could use.

`REDIS_URL` must sign in as that user with that password, over TLS:
`rediss://noctornal_limiter:PASSWORD@redis:6379/0?ssl_ca_certs=/certs/ca.crt`.
While `REDIS_URL` names this service (host `redis`), the `redis` service
compares the two as text and refuses to start when they disagree, because a
URL with no user name signs in as the disabled default user and every limit
that fails closed, the login among them, would then refuse everyone; it
refuses a `redis://` URL too, since it has no plain port to answer one. The
installer step writes both. Changing the password costs the installer step
(it copies the new value into `redis.env`) and a restart, and nothing else:
no data is stored with it. In production the API refuses a
`REDIS_URL` that is not `rediss://` (or `unix://`), and one that switches
off the check of the server (`ssl_cert_reqs` other than `required`,
`ssl_check_hostname` false), whichever Redis it names.

`redis_limiter_isolated` reads this ACL back over the limiter's own
connection (`ACL WHOAMI`, `ACL GETUSER`) and, under
`NOCTORNAL_ENV=production`, fails when the limiter signs in as `default`,
when the default user is enabled (open with no password, or behind one),
or when the limiter's user holds a key outside `rl:`, a channel, a
selector, a category or a command it does not send. What it cannot see,
it says: another user the ACL defines would show only in its key census.

### A Redis of your own instead

Point `REDIS_URL` at it, on any host but `redis`. Give it the same shape:
a user for the limiter with the rules above
(`ratelimit_redis.limiter_acl_rules()` returns them), `default` disabled,
`noeviction`, and that user named in `REDIS_URL`. `redis_limiter_isolated` holds it to that
in production, and `redis_limiter_store` to the eviction policy.

Nothing here checks that Redis for you before it is used: the installer
step leaves a `REDIS_URL` naming another host alone and says so, and the
bundled `redis` service, seeing it, starts with its own ACL and no client
and says that on its log. It still starts because api, cron, lab-cron and
the sample origin wait for it to be healthy, and an idle Redis costs one
container. To leave it out, add `--scale redis=0` to every `up`; services
that wait on a service scaled to nothing do not wait for it:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build --scale redis=0
```

An `up` without the flag starts it again, idle, and nothing else changes.

---

## Your own object store

The bundled MinIO is optional. To keep evidence on an S3 store of your own,
read [`docs/22`](../../docs/22-object-store-requirements.md) first: what the
store must do, the two profiles (`NOCTORNAL_OBJECT_STORE`), the three
accounts' policies, and the custody questions a store somebody else operates
raises. Then make the buckets with an administrator's credential and start the
stack with the override, which leaves MinIO and `minio-init` out and waits on a
check of the buckets instead. The administrator's pair goes in
`infra/production/object-store-admin.env` (`OBJECT_STORE_ADMIN_ACCESS_KEY`,
`OBJECT_STORE_ADMIN_SECRET_KEY`, mode 0600, read by that one service and
ignored by git and the image build), never in `secrets.env`:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  -f infra/production/compose.external-store.yml run --rm object-store-init \
  /bin/sh -c 'cat /etc/ssl/certs/ca-certificates.crt /certs/ca.crt > /tmp/ca-bundle.crt &&
    SSL_CERT_FILE=/tmp/ca-bundle.crt exec python scripts/object_store_provision.py --apply'
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  -f infra/production/compose.external-store.yml up -d
```

Name both files on every command. `MINIO_ENDPOINT` and the other `MINIO_*`
names stay accepted as the endpoint and credentials of whatever store you
use, but `secrets.env.example` sets them, and `SAMPLE_ENDPOINT` and
`SAMPLE_SECURE`, for the bundled MinIO: remove those lines or change them to
the new store, or production refuses to start (`MINIO_ENDPOINT` against
`OBJECT_STORE_ENDPOINT`) and the samples bucket points at a service that is
not there. Two limits: the store must be attached to the stack's internal network,
because a store on another host has no route (docs/17 F41), and the `mc
mirror` backups under Day-to-day are MinIO's, so use your store's replication.
`evidence_bucket_object_lock` and `preservation_bucket_object_lock` must both
say "write-once PROVEN" before an exhibit is written there.

---

## Egress: the only way out

In this deployment the `noctornal` network is internal. The API, the cron
loop and the sample origin have no route to the internet. One service does:
the **egress proxy**, which is how everything else leaves (and Caddy, under
the ACME override alone; by default it publishes 80 and 443 and has no route
out). The API and cron reach it at
`NOCTORNAL_EGRESS_PROXY_URL` (`http://172.31.243.11:3128`). It speaks HTTP
CONNECT and SOCKS5 on that one address. No port of it is published. It
decides every connection by route, records each one in
`collect.egress_connection`, and refuses private address space unless an
administrator's route names it. There is one proxy and no failover. When it
is down nothing leaves, which is the safe direction.

There are two kinds of route:

* **persona routes**: an egress profile per persona (a residential pool, a
  VPN, a Tor sidecar), plus one **passive default** that feeds read through
  from this host's own address. A persona connection is let out only for a
  running collection, a live two-person collection authority, or a logout,
  and only to the site of the source it serves.
* **integration routes**: `smtp`, `webhook` and the others the build
  registers, each allowed exactly the host and port entries an
  administrator added. There is no wildcard.

Both are configured under **Administration, Egress** (or with
`python scripts/egress_setup.py`, which signs you in with your password and
a current authenticator code). A fresh install has no route, so nothing
leaves until you create them.

### Keys and files

The egress keys are **not** in `secrets.env`, which every application
service receives. They are in three files beside it:

| File | Read by | Holds |
|---|---|---|
| `egress-proxy.env` | the egress proxy alone | its database URL, the client key, the seal key, the fingerprint key |
| `egress-client.env` | api, cron, the collector, lab-cron and embed-pass | the client key, the fingerprint key, the seal key's public half |
| `postgres-init.env` | postgres alone | `NOCTORNAL_EGRESS_DB_PASSWORD`, for `db/init/20-egress-role.sh`, beside the owner's and the system role's passwords (step 1) |

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps -T api python scripts/egress_setup.py keygen     # prints every key, once
( umask 077                               # a subshell: the umask must not outlive these two lines
  cp infra/production/egress-proxy.env.example infra/production/egress-proxy.env
  cp infra/production/egress-client.env.example infra/production/egress-client.env )
sudo chown root:root infra/production/egress-proxy.env infra/production/egress-client.env
sudo chmod 600       infra/production/egress-proxy.env infra/production/egress-client.env
# postgres-init.env exists since step 1 (root's, mode 600): set
# NOCTORNAL_EGRESS_DB_PASSWORD in it with sudoedit, and do not copy its
# template over it, which would put a placeholder where the owner's password is.
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps -T --user 0 -v "$PWD/infra/production:/prod:ro" api \
  python scripts/egress_setup.py preflight --dir /prod \
  --compose-version "$(docker compose version --short)"    # checks all three before you start
```

Both run in the application image, which `docker compose build` makes (step
1), because the script needs the application's own libraries and a host
`python3` has none of them. Preflight reads the three files through a
read-only mount as root, which owns them (the container holds no
capability, so root there reads only what it owns), and is told the host's
Compose version because there is no `docker` inside the image to ask.

Preflight also refuses a value still carrying a `replace-me` placeholder,
the database password lines included: the proxy's role password is public in
this repository until you change it, and agreeing in both files does not make
it private.

Nothing in this directory is copied into the image except the `.example`
templates and the compose file: the Dockerfile copies the whole checkout
into the one image every service runs, so `.dockerignore` leaves out all of
`infra/production/` and lets back in only those two kinds of tracked file,
whatever a file in it is called. A `collector.env.old` or a `secrets.env.bak`
(each holds what the file held) is covered as well as the files named above.
The same file keeps an `.env`, a key, a certificate, a dump, a backup and an
editor copy out wherever they land in the tree, at every depth. `test_dockerignore_secrets.py`
fails when a path `.gitignore` keeps out of a commit reaches the image, so a
file you add here is covered without anyone editing either list.

The client key and the fingerprint key must be the same in both env files;
preflight says so when they are not. **Losing the seal key loses every
sealed exit**: each must be sealed again. Losing or changing the
fingerprint key stops every chained exit until each is sealed again, and
every reseal counts as a widening that voids the collection authorities
recorded before it. Back all three files up with `secrets.env`.

The three files are optional to compose so that an upgraded tree still
starts. That needs **Docker Compose 2.24 or later**; an older one refuses
the whole file. A process that is missing a key then refuses to start and
names it.

### What a human still has to confirm

The readiness row `egress_boundary` probes the proxy with this process's
own key and reads this process's routing table. It cannot see the host.
Confirm once, and after every Docker or firewall change, that an internal
network really has no route out:

```sh
docker network inspect noctornal-prod_noctornal --format '{{.Internal}}'   # true
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec api \
  python -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"
# must FAIL (network unreachable or a timeout); this command connects to
# 1.1.1.1 and nothing else, and only when you run it.
```

Docker's embedded resolver answers the containers' DNS queries and forwards
the ones it cannot answer to the host's resolvers, so a name can still leave
the host as a lookup even though no connection can. The readiness row says
so as a standing caveat and sends no query itself.

Caddy, the one container the internet reaches, is on `frontend` (internal)
and `ingress`, which exists to carry the published ports and does not give
what leaves it the host's address. Confirm once, and after every Docker or
firewall change, that it runs unprivileged, has no route out and cannot reach
the database:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec caddy id
# uid=10002 gid=10002
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec caddy \
  wget -T 5 -q -O /dev/null http://1.1.1.1
# must FAIL (a timeout): it connects to 1.1.1.1 and nothing else, and only when you run it
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec caddy \
  nc -z -w 3 postgres 5432
# must FAIL (bad address): Caddy shares no network with the database
```

A connection Caddy starts still leaves the host's interface, with a private
source address nothing routes back, unless the host drops it first. A rule in
Docker's `DOCKER-USER` chain does that, and blocks only connections that start
inside `ingress`, never replies to the ones that reach Caddy:

```sh
sudo iptables -I DOCKER-USER -s 172.31.248.0/24 -m conntrack --ctstate NEW -j DROP
```

It is described here and not installed by anything in this repository: the
host's firewall is the operator's, and a rule added by a compose file would
outlive the stack that added it. It does not survive a reboot unless your
firewall's own persistence saves it. Leave it out under `compose.acme.yml`,
where Caddy leaves through `edge` instead.

Then sign in through the console's hostname and check, under Administration,
that the sign-in audit row names your own address and not `172.31.247.10`,
Caddy's: an address that has drifted from `x-caddy-ip` makes every request
meter and audit as Caddy.

### Sidecars and local model servers

A Tor or VPN sidecar goes on the `exits` network, and its address in
`NOCTORNAL_EGRESS_UPSTREAM_ALLOW` (inside `172.31.245.0/24` and nowhere
else). Only the proxy joins that network, and the proxy hands a sidecar that
is not Tor a checked address rather than a name, so a site answering with a
private address cannot reach this host through it. No integration entry
can name the `exits` network, so no integration can leave through a
persona's exit. A model server for embeddings goes on the separate `models`
network (internal, joined by the proxy and the model alone) and is named by
an `embeddings` route entry with that network, for example
`model@172.31.246.0/24:8080` where `model` is the service's name. A model on
the host itself is reached by adding
`extra_hosts: ["host.docker.internal:host-gateway"]` to `egress-proxy` and
an entry naming `host.docker.internal` with its network.

### Under Kubernetes: a NetworkPolicy is the boundary

This stack ships no manifest, and compose is unchanged unless you set the
variables below. For an agency that runs the same images on a cluster, the
boundary cannot be what it is here. A compose application container has no
route out, and the register proves it by reading its route table. A pod has a
default route whatever its NetworkPolicy says, because a policy drops packets
at the node and removes no route, so the same rule would fail in every pod, and
a network plugin that ignores NetworkPolicy could not be told from one that
enforces it. Two settings move the proof to a connection:

| Variable | On | Meaning |
|---|---|---|
| `NOCTORNAL_EGRESS_BOUNDARY` | `api` | unset: the route-table rule above. `network_policy`: judge the boundary by the canary. Refused at start unless `KUBERNETES_SERVICE_HOST` is set (this mode is for a pod) and unless the canary is set |
| `NOCTORNAL_EGRESS_CANARY` | `api`, and every pod that runs the analysis self-test | `HOST:PORT` of a service inside the cluster that no application pod may reach |
| `NOCTORNAL_EGRESS_INTERNAL_CIDRS` | the api, the proxy and every job that routes a connection | the cluster's pod, service and node networks, a comma list. In production it defaults to the compose subnets, which guard nothing in a cluster, so a pod refuses to start with it blank or without the cluster's service address in it |

With the mode set, `egress_boundary` still asks the proxy first, and then makes
one bare connection to the canary (nothing is sent). It passes only when the
connection goes unanswered for 3 seconds. A connection that is answered fails the
row as "NetworkPolicy is not enforced for this pod": use a network plugin that
enforces it. A refusal, an unreachable address, a name that does not resolve and
an address outside `NOCTORNAL_EGRESS_INTERNAL_CIDRS` each fail as "cannot tell",
because a plugin that rejects instead of dropping, or a canary that is not
running, looks like them, and the row will not report a boundary it cannot
prove. The probe never dials outside the declared networks.

What you provide, and what the row cannot see:

* a NetworkPolicy for every application pod that allows egress to the egress
  proxy and to the cluster's DNS only, and none to the canary. The policy is the
  boundary; the row only checks that it holds;
* the canary: a pod, with a service in front of it if you name it, listening on
  the port you gave. An unanswered connection is also what a canary that is
  not running looks like, so once, from a pod the policy does allow, confirm
  that it answers. Nothing here can do that for you;
* the proxy is reached by its service name in `NOCTORNAL_EGRESS_PROXY_URL`
  (`http://egress-proxy:3128`): the client resolves it once and refuses only a
  metadata, link-local, multicast or unspecified answer;
* the cluster's own networks are listed in `NOCTORNAL_EGRESS_INTERNAL_CIDRS`.
  Every route refuses an answer inside them, so a hostile forum name that
  resolves into the service network is not admitted, and a probe or the
  analysis worker's channel dials only addresses inside them. The check that
  your list holds the service address is a floor and not a proof: the pod and
  node networks are yours to list;
* names are not closed. The cluster's DNS forwards names outside the cluster to
  its upstream, so a name can leave as a lookup although no connection can, and
  the row's caveat says so. Closing it is the cluster's DNS configuration.

### Upgrading an existing deployment

`release/egress-upgrade/README.md` has the order: keys, the three files,
the role for an existing volume (`python scripts/egress_setup.py role-sql`),
preflight, `up`, then `python scripts/egress_setup.py adopt`, which proposes
the passive default and the smtp and webhook routes from your current
settings. Until adopt has run, feeds and deliveries are refused for want of a
route, and the readiness row `egress_routes_cover_sources` says so.

---

## Analysis worker

Static triage and forum parsing read bytes written by the people under
investigation. Each read runs in a bounded child process, and a child
started beside the application can, on Linux, read the environment of
every process of the same user (all of `secrets.env`) and reach the
database over the shared network (`docs/17` F42). So in this deployment
no such child runs in `api`, `cron`, `collector` or `lab-triage`. They hand each read
to the **analysis worker**, a container with no secrets and no network,
over a Unix socket, and it starts the same child with the same limits.

It is not a task worker: there is no queue, nothing is scheduled, and each
request is one connection and one child. What `compose.yml` gives it:

* no `env_file` and no variable but its own three settings (the table
  below) and what Docker and the base image set, and, under Kubernetes, the
  nine names a kubelet adds to every container once the pod sets
  `enableServiceLinks: false` (`KUBERNETES_SERVICE_HOST`,
  `KUBERNETES_SERVICE_PORT`, `KUBERNETES_SERVICE_PORT_HTTPS`, `KUBERNETES_PORT`,
  `KUBERNETES_PORT_443_TCP`, its `_ADDR`, `_PORT` and `_PROTO`, and `POD_IP`),
  allowed by exact name and none a secret. With the Kubernetes default
  (`enableServiceLinks` true) the kubelet adds a set of names for every
  Service of the namespace as well (`POSTGRES_SERVICE_HOST`, `API_SERVICE_PORT`
  and the rest), which are not the worker's own, so the worker's pod must turn
  service links off. The worker refuses to
  start holding any other variable, and readiness asks it what it holds;
* `network_mode: none`, so loopback only: no route, no DNS, no database;
* a read-only root, a `/tmp` that only root can write, `no-new-privileges`,
  a pids limit of 128 (a number from what its slots need up to four times
  that) and a memory limit of 6 GiB;
* `ipc: none` and four sysctls (`kernel.shmmax` 0, `kernel.msgmni` 0,
  `kernel.sem` `0 0 0 0`, `fs.mqueue.queues_max` 0), so a child can create
  no shared memory, message queue or semaphore set that outlives it (see
  below);
* `init: true`, so the processes the worker kills are reaped;
* user `0:10001` with `cap_drop: [ALL]` and only `KILL`, `SETGID` and
  `SETUID` added. It is root because it gives every child a user of its
  own (next section) and must be able to stop that user's processes. It
  parses nothing itself: it moves bytes, bounded, between the socket and
  a child's pipes. It refuses to start with any other capability, without
  `no-new-privileges`, as PID 1, with a pids limit that is absent, cannot
  hold its slots or is more than four times what they need, or in a
  container that lets a child leave state behind;
* one volume, `analysis-socket`: a tmpfs owned by root, group `10001`, mode
  `0750`. `api`, `collector` and `lab-triage` (user `10001`, the
  group) mount it read-only and can pass through it to the socket, which is
  mode `0660`.
  No child's user can even enter it.

### The worker over TCP, for a pod of its own

A worker that cannot share a volume with its callers (a pod of its own under
Kubernetes) is reached over TCP with mutual TLS 1.3 instead of a socket, and
nothing else about it changes: the same frames, the same children, the same
refusals. It is selected by `NOCTORNAL_ANALYSIS_LISTEN` on the worker and
`NOCTORNAL_ANALYSIS_ADDR` on each caller, with the three
`NOCTORNAL_ANALYSIS_TLS_*` paths on both, and there is no plaintext form: an
address without the paths is refused at start by name, and so are the socket
and an address set together.

The channel carries decrypted sample bytes, so it is fenced:

* a caller resolves the host once and dials only an answer that is loopback
  or inside `NOCTORNAL_EGRESS_INTERNAL_CIDRS`, and every answer must be, or
  nothing is dialled. In a cluster that list names the pod and service
  networks, or the service address of a worker is "outside" and refused;
* a caller trusts the channel's own CA and never the system's roots, checks
  that the worker's certificate names the host it was given, and requires TLS
  1.3 and presents its own certificate;
* the worker requires a client certificate from that CA, finishes the
  handshake in its connection's own thread within 5 seconds, and reads no
  frame before it. It refuses to start on a wildcard address, on a key that a
  group or another user can read (its children are other users), or on a
  file it cannot read;
* any certificate the CA issued may call the worker, whatever name it
  carries. Keep that CA for this channel and issue nothing else from it; the
  internal CA of this stack is constrained to `minio`, `postgres` and
  `redis` and is not it. The worker's certificate needs both server and
  client authentication, since `python -m noctornal_api.analysis_worker
  --check` presents it as the client's.

`scripts/internal_tls.py` does not issue these: its CA is held to the three
names above, on purpose, so that a stolen CA key cannot mint anything else.
The channel's certificates come from the cluster's own tooling (a certificate
manager with a CA issuer kept for this channel, for one), and they need:

| Certificate | Held by | Key usage | Name |
|---|---|---|---|
| the worker's | the worker pod alone, key mode `0600` | server and client authentication | the name callers dial in `NOCTORNAL_ANALYSIS_ADDR` (its Service name), as a DNS name in the subject alternative names, or the IP address they dial |
| a caller's | each of `api`, `collector` and `lab-triage` | client authentication | not read: the worker takes any certificate its CA issued |
| the CA's | every pod on the channel, as a file | | `NOCTORNAL_ANALYSIS_TLS_CA` holds this certificate and nothing else, never the system roots |

The worker's own `--check` dials the pod's own address, which no certificate
names, so it does not check the name; a caller always does.

The worker reads its certificate, key and CA once, when it starts, so a
rotated one (a certificate manager's renewal) takes effect when the pod
restarts. Roll the worker after a renewal and before the old certificate
expires, or its callers read the worker as unavailable. A caller reads its own
files on every connection, so a rotated caller certificate needs no restart.

**The port needs an ingress policy.** A Unix socket is reached only by the
containers that mount its volume. A TCP port is reached by whatever the
network lets in, so the worker's pod needs a NetworkPolicy with an ingress
rule that admits only the `api`, `collector` and `lab-triage` pods on the
listen port, on a plugin that enforces one. The worker does not stand in for
that policy: a peer with no certificate is refused at the handshake and reads
nothing, but it can open a connection. What the worker does about it is bound
the damage. No more than eight connections are in their handshake at once; a
newer one ends the oldest, and a connection that has finished its handshake is
never ended for it, so a peer with no certificate cannot hold the slots the
callers need and a caller is still served while the port is being flooded. The
handshake itself ends at 5 seconds. A flood is logged as one line in ten
seconds with a count of the rest.

What this does not give you is `network_mode: none`. A pod has an interface
and a route, so the worker's isolation from the network is the cluster's
NetworkPolicy, and the register does not judge it by the interface list. For a
worker reached over TCP the row `sample_static_analysis` allows one interface
beside loopback and fails on two, and then proves the isolation itself: the
analysis child, inside the worker, tries a connection to the database host and
to the canary (`NOCTORNAL_EGRESS_CANARY`, a host and port the policy must not
let it reach), and either being answered fails the row as "not isolated". The
child is handed the addresses this process resolves those names to, because a
worker with no egress has no DNS either and a name it cannot look up proves
nothing; a name that resolves to nothing here, or a canary the child was not
given, fails the row and names what was not tried. The worker's pod therefore
needs a NetworkPolicy that allows it no egress at all, on a network plugin
that enforces one; a plugin that ignores the policy shows
as this row going red, not as a quiet pass.

Nor does a pod give the worker a pids limit it can read. Kubernetes applies
the limit (the kubelet's `podPidsLimit`) to the pod's cgroup, a container
reads its own as `max`, and a worker that cannot read a limit refuses to start.
So in a pod, and only there (the worker looks for the `KUBERNETES_SERVICE_HOST`
the kubelet sets), the limit may be declared in
`NOCTORNAL_ANALYSIS_PIDS_LIMIT`. It is held to the same window as a limit the
worker reads, it is used only where the cgroup gives no number and never in
place of one, and the worker refuses to start with it set anywhere else. The
register passes a declared limit and says it was declared and not read: it
cannot show that the cluster applies it, so set `podPidsLimit` on the nodes
that run the worker to the number declared.

### YARA in the worker

The image carries yara-x, so the worker scans each sample with the rule
sets a Security Officer has activated (`docs/11`). `migrate`, the one
service that builds the image, passes the build argument
`NOCTORNAL_EXTRAS`, which is `yara` unless the shell that runs compose sets
it, and the Dockerfile installs yara-x from `requirements-yara.txt`, by the
sha256 of its wheel. It adds about 35 MiB to the image, which the API, cron
and the other services carry too without loading it.

Leave `NOCTORNAL_EXTRAS` unset. `NOCTORNAL_EXTRAS=telegram,yara` adds
Telethon; any value that leaves out `yara` builds an image that scans
nothing, and an empty value is the deliberate way to do that:

```bash
sudo NOCTORNAL_EXTRAS= docker compose -p noctornal-prod -f infra/production/compose.yml build
```

In the readiness register, `sample_static_analysis` names the engine
(`yara-x 1.20.0`) and `yara_rules_active` the build each active rule set
has for it. Without the engine both pass with a caveat that says it is not
installed. The worker's selftest child, which readiness starts each time
it runs, compiles a one-rule test with yara-x and scans with it under the
same limits as every step; when that fails, `sample_static_analysis` is red
and names the error's class, since every YARA step would fail the same way.
Look at `NOCTORNAL_SAMPLE_ANALYSIS_MEMORY` and the service's pids and
memory limits before anything else.

**Upgrading a deployment built before 2026-11-15**: its image has no
yara-x unless it was built with the argument, and the tag does not change,
so a plain `up -d` keeps it. Run `up -d --build` once;
`sample_static_analysis` then names `yara-x 1.20.0` and drops the caveat.

### What a compromised child can and cannot do

A parser exploit runs as a child of the worker. Slot N of the worker runs
its child as uid `10100 + N` (gid the same, no supplementary group, no
capability), so:

* it cannot unlink, bind or connect to the worker's socket, and it cannot
  signal, trace or read the memory of the worker or of another slot's
  child. That does not depend on the host's `kernel.yama.ptrace_scope`: the
  uids differ and the child holds no capability, so no setting lets it in.
  (Under `--shared-uid`, which is development only, every child shares the
  worker's uid, a scope of `0` would let one read a concurrent request's
  payload, and the readiness row fails);
* a task limit of 16 processes and threads is set on its uid before its
  program starts, so it cannot spend the container's pids and leave the
  worker without a thread for anybody else, and a child that forks until
  it is stopped is stopped at 16;
* it ranks first for the kernel's out-of-memory killer, so when the
  container's memory runs out the kernel kills a child and not the worker;
* before the request is answered every process of that uid is killed, so
  what it detached with `setsid` does not outlive its request, whether or
  not the helper kept the child's stdout. The kill comes before anything
  waits on the child's pipes, so a helper that keeps a pipe open cannot wedge
  the request or cost the slot. A slot whose uid cannot be emptied, or whose
  emptying fails, is retired, and with none left the worker exits so that
  Docker restarts it clean;
* it can create nothing that outlives its request. SysV shared memory
  survives every process of its uid, counts against the container's memory
  limit and is readable by a child of another slot, and POSIX shared memory
  (`/dev/shm`), POSIX message queues and files in `/tmp` do the same: a few
  requests would fill the limit and have the worker killed for it, and the
  worker, which holds no capability that overrides ownership, could remove
  none of it. So `ipc: none` leaves the container no `/dev/shm`, the sysctls
  leave a child unable to create a segment, a queue or a semaphore set, and
  `/tmp` is a tmpfs of root's with mode `0755`, so no child's user can write
  in it (nothing a child runs writes there). The worker reads each of these
  from its own process, refuses to start unless they hold, and the readiness
  row fails when its hello says one is open.

What remains:

* The uids `10100` to `10115` must own nothing else on the host, a second
  analysis worker included. The task limit counts a uid's processes over the
  whole host, not per container, so a second worker would spend the first
  one's 16.
* The container's settings are what keep a child from leaving state behind,
  and the worker can only read that they are set, not that the runtime
  honours them. A kernel keyring is the one other object a plain user can
  leave; Docker's default seccomp profile refuses it, and a container
  started with no seccomp profile is outside this claim.
* Where there is no uid to empty, the local runner (development, and
  `NOCTORNAL_ANALYSIS_LOCAL=1`) stops the child's process group, but a
  helper that left the child's session keeps the child's pipes and lives on.
  The run does not wait for it (it is answered after five seconds at most)
  and nothing it writes afterwards reaches the answer, but the process stays
  until it exits or is killed.
* A kernel or container-runtime escape from the worker's container is not
  addressed, and a compromised child can still return false findings,
  which the application validates by shape only.

| Variable | Set on | What it does |
|---|---|---|
| `NOCTORNAL_ANALYSIS_SOCKET` | the worker, `api`, `collector`, `lab-triage` | the socket the worker listens on and the others connect to |
| `NOCTORNAL_ANALYSIS_WORKER_CONCURRENCY` | the worker | requests run at once, 1 to 16 (default 2); others wait up to 30 seconds for a slot. The service's `pids_limit` must hold 40 plus 20 a slot and be at most four times that, and the worker refuses to start when it is not |
| `NOCTORNAL_ANALYSIS_WORKER_MAX_BYTES` | the worker | the largest request it reads (default `1GiB`); it must hold a sample at the analysis maximum plus a compiled YARA build, and readiness says when it cannot |
| `NOCTORNAL_ANALYSIS_LOCAL` | nowhere, by default | `1` runs analysis in a local child instead, beside this deployment's secrets |
| `NOCTORNAL_ANALYSIS_ADDR` | `api`, `collector`, `lab-triage`, only where the worker is reached over TCP | the worker's `HOST:PORT` (an IPv6 address in square brackets); in place of `NOCTORNAL_ANALYSIS_SOCKET`, never beside it |
| `NOCTORNAL_ANALYSIS_LISTEN` | the worker, only over TCP | the one `ADDRESS:PORT` it listens on, an IP address and never a wildcard (a pod's own is `$(POD_IP):9443`); in place of `NOCTORNAL_ANALYSIS_SOCKET` |
| `NOCTORNAL_ANALYSIS_TLS_CERT`, `_KEY`, `_CA` | the worker and every caller over TCP | absolute paths to this side's certificate and key and to the CA both trust |
| `NOCTORNAL_ANALYSIS_PIDS_LIMIT` | the worker, only in a pod | the pids limit the pod runs under, a whole number inside the same window as `pids_limit` (40 plus 20 a slot, at most four times that); used only where the cgroup gives the worker no number |

Nothing in this stack sets the last four rows: they are the second transport,
for a worker that cannot share a volume with its callers, below. The compose
file is unchanged and reaches the worker over its socket.

**When it is down, nothing falls back.** A triage pass prints `refused:`
and exits 1, leaving the queue as it was; an analyst's "run it now" waits
for the next pass; a forum poll is refused before its first request, with
the reason on the run. A worker that fails in the middle of a pass is the
sandbox's state and not the sample's or the forum's: the run goes back to
the queue at the same attempt, a compile keeps its attempts, and a poll
ends BLOCKED with no failure counted and no parser drift, keeping its
cursor so the next poll reads the same pages again (the pages it fetched
are not stored). The pass stops and exits 1 saying `interrupted=1`. A
worker that answers but refuses every request, for example because
`NOCTORNAL_ANALYSIS_WORKER_MAX_BYTES` is below a sample, therefore costs
one failed run row a pass, saying the worker refused it, and the same
request is queued again at the same attempt: nothing is lost and no
attempt is spent, and the readiness row says why.

The readiness row `sample_static_analysis` goes red and says why. A
production deployment with no `NOCTORNAL_ANALYSIS_SOCKET` behaves the same
way: the console starts, and analysis is refused until the socket is set. A
setting that is set and unusable (a relative path, or both variables at
once) is refused at start, by name. Asking the worker is remembered for
five seconds and asked by one caller at a time, so a worker that accepts
and never answers costs one wait of at most ten seconds, not one per forum
source in a list.

`NOCTORNAL_ANALYSIS_LOCAL=1` is the explicit way out, for a host that cannot
run the worker: analysis runs in local children again, and the readiness
row stays red, saying so. It is a decision about where hostile bytes are
parsed, so write down who took it.

**Memory.** Each running request holds its payload once while it arrives
(a 256 MiB request peaked the worker at 286 MiB), a
child bounded by `NOCTORNAL_SAMPLE_ANALYSIS_MEMORY` (2 GiB of address space
by default) and its output (8 MiB for a step, up to 256 MiB for a compile).
Two YARA scans at their worst, a 256 MiB sample plus a build of up to
256 MiB each, are 2 x (512 MiB + 2 GiB + 8 MiB), about 5.2 GiB, and 6 GiB
holds that. Two 512 MiB requests at once, as hash steps, peaked the worker
at 1.03 GiB and the container at 2.6 GiB. With a 160 MiB limit a child that
outgrew it was killed twice, both requests were answered as crashed steps,
and the worker kept serving. The limit stops holding where the
application's own are raised: `NOCTORNAL_ANALYSIS_WORKER_MAX_BYTES` above
its default, a larger sample cap or a higher concurrency. Raise the
service's `mem_limit` with them.

Confirm it after every change to Docker or to this file:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec analysis-worker \
  python -m noctornal_api.analysis_worker --check        # exit 0: it answers
docker inspect noctornal-prod-analysis-worker-1 --format \
  '{{.HostConfig.NetworkMode}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.CapAdd}} {{.Config.User}} {{.HostConfig.Init}}'
# none true [ALL] [CAP_KILL CAP_SETGID CAP_SETUID] 0:10001 true
# (an older Docker prints the three without the CAP_ prefix)
docker inspect noctornal-prod-analysis-worker-1 --format \
  '{{.HostConfig.IpcMode}} {{.HostConfig.Sysctls}} {{.HostConfig.PidsLimit}}'
# none map[fs.mqueue.queues_max:0 kernel.msgmni:0 kernel.sem:0 0 0 0 kernel.shmmax:0] 128
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec -u 10100:10100 analysis-worker \
  python -c "open('/tmp/x', 'w')"
# must FAIL with "Permission denied": a child's user can write nothing there
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec analysis-worker \
  python -c "import socket; socket.create_connection(('192.0.2.1', 443), 3)"
# must FAIL with "Network is unreachable": 192.0.2.1 is a documentation
# address nothing routes, so this sends nothing anywhere
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec -u 10100:10100 analysis-worker \
  python -c "import os; os.unlink('/run/noctornal-analysis/worker.sock')"
# must FAIL with "Permission denied": a child's user cannot touch the socket
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec analysis-worker env
# only PATH, HOME, HOSTNAME, the python image's own variables and
# NOCTORNAL_ANALYSIS_*
```

The readiness row asks the worker the same questions itself, and asks the
running process rather than reading this file: the names in its
environment, its network interfaces, its user and capabilities,
`no-new-privileges`, a read-only root, how it keeps its children apart and
the task limit it gives them, its pids limit (a number from what its slots
need up to four times that), the state a child could leave behind, any slot
it has retired (a worker that has lost one is running at reduced capacity),
its parser versions (they must be the API's, so rebuild both together) and
the largest request it takes. It runs the child's selftest through the
worker as well, which must not reach the database host. Every one of those
it does not report, or reports wrong, fails the row.

What has been shown with docker. The worker was started as
`compose.yml` starts it, with an earlier image of the application and this
tree's code mounted read-only. A child that exhausts the pids, one that forks
a hundred helpers and hangs, one that detaches processes into a new session
(with or without a helper that keeps the child's stdout), one that tries to
replace the worker's socket, and one slot's child reading another's memory
did not stop the worker, leave a process behind or replace the socket; a
request with such a helper is answered in 0.3 seconds. A child that tried to
create SysV shared memory (200 MiB), a semaphore set, a message queue, POSIX
shared memory, a POSIX queue and files in `/tmp` and `/dev/shm` failed at all
of them (`EINVAL`, `ENOSPC`, `ENOENT` and permission denied). The worker
refused to start, by name, with default IPC, with the sysctls missing, with a
`/tmp` every user could write, with no pids limit (the host's own, 38393, is
above the ceiling) and with a limit of 100000, and started with the settings
as they are, reporting a pids limit of 128 and nothing open. A selftest and a
PE step ran through it as uid `10100` with no capability, a task limit of 16
and the highest OOM score (the image has no `pefile`, so the step answered
with that gap). A base-image bump that adds a variable to the worker's
environment allow-list shows as a refused worker, by name, in its log. The
host's `ptrace_scope` at `0` is a host setting this deployment does not change.

---

## The collector: the one service that holds the persona key

The API cannot open a collection persona's credential. A persona credential
(a Telegram session, a forum login) is sealed under its own key,
`NOCTORNAL_PERSONA_KEK`, and the only service that holds it is `collector`: it
runs every persona act the console asks for (a Telegram chat looked up,
joined, checked, marked as a member chat or rebound, and a Poll now of a
source a persona reads) and the scheduled collection polls. The API queues an
act in the database and answers with its outcome, or with "queued" while the
collector has not finished it; the console follows it under Feeds, Persona
acts. The cron loop does not poll.

```sh
python3 -c "import base64, os; print(base64.b64encode(os.urandom(32)).decode())"
cp infra/production/collector.env.example infra/production/collector.env
sudo chown root:root infra/production/collector.env
sudo chmod 600      infra/production/collector.env
```

Put the key in `collector.env` and nowhere else, never in `secrets.env`. The
services that run the application's code (the API and the sample origin, the
cron loop, the Lab workers, the embedding pass) and the egress proxy refuse
to start if they find it, and so does the migration job, which reads
`migrate.env` alone. The database, the object store and Redis run none of
that code and check nothing: they read files of their own and never
`secrets.env`, and `compose.yml` holds the key blank on each of them, so it
reaches none of them. Caddy reads `caddy.env` alone. The collector
refuses to start without it, by name, **whether or not the deployment has a
persona**. The collector also runs every scheduled poll (the cron loop does
not poll), so a deployment without `collector.env` polls **nothing at all**,
the feeds no persona reads
(RSS, a plain site) included. That is red on the readiness register (below),
not silent. Enrolling a Telegram persona needs the key too, so it runs in the
collector:

```sh
sudo docker compose -f infra/production/compose.yml run --rm collector \
    python scripts/telegram_persona.py enrol --persona <persona id>
```

### Upgrading any existing deployment

1. Create `collector.env` as above **before** `docker compose up -d`, even
   if no persona has ever been enrolled. Without it the collector exits at
   once, names the missing key, and compose restarts it in a loop, and in
   the meantime nothing is polled.
2. If the deployment has personas: their credentials, enrolled before
   2026-10-02, are sealed under the TOTP key. Until they are moved the
   collector refuses them by name, their polls are BLOCKED with that
   sentence, and the readiness row `collector_split` counts them. Move them
   once, in the collector, which holds both keys:

```sh
sudo docker compose -f infra/production/compose.yml run --rm collector \
    python scripts/rewrap_secrets.py --persona            # report
sudo docker compose -f infra/production/compose.yml run --rm collector \
    python scripts/rewrap_secrets.py --persona --apply    # move
```

3. Rebuild the image (`up -d --build`) and remove the old one. An image
   built before 2026-10-03 carries whichever env files sat beside
   `compose.yml` when it was built (`secrets.env` aside, the egress files,
   `postgres-init.env`, and `collector.env` once it existed), in every layer.
   If such an image ever left this host, treat what those files hold as
   exposed and rotate it.

### What the register says about the collector

The collector writes a heartbeat to the database when it starts and every
30 seconds while it runs, with what its key ring made of the persona
credentials it sampled (counts and key ids, never a key). The readiness row
`collector_split` reads it, so it is red, with the action, when:

* no collector has ever started against this database (an upgrade without
  `collector.env`: an empty queue and nothing polled);
* no collector has been seen for ten minutes (a stopped or crash-looping
  service, which is also every scheduled poll stopped);
* the collector's persona key does not open the credentials it sampled when
  it started (a wrong or restored-from-the-wrong-backup `collector.env`; a
  persona whose key changed under its id fails each act by name until the key
  is restored, named in `NOCTORNAL_PERSONA_KEK_RETIRED` under its own id, or
  the persona is enrolled again);
* a persona act has waited more than two minutes in the queue;
* persona credentials are still sealed under the TOTP key;
* the API holds the persona key.

`docker compose stop collector` is safe at any time: it finishes the act in
hand and claims no other, within the 180 second `stop_grace_period`.

---

## On a cluster: the piping, and nothing else

This directory ships no Kubernetes manifest and the compose file above is
unchanged: every setting below does nothing until it is set. What exists is the
application's side of a cluster deployment, so that an agency that runs
something other than one Docker host can write the manifests without finding
that the application refuses to start or reports red in every pod. A later
step, the kustomize base in `kubernetes-manifests`, is written against this
table and is still a specification (docs/00, decision 239).

| What compose gives | What a cluster gives it | Where it is set and described |
|---|---|---|
| `depends_on` the migrate service completing | an init container running `python scripts/wait_for_schema.py --wait 120` for a pod that serves no HTTP, and a readiness probe on `GET /readyz` for the API and the sample origin; a liveness probe on `GET /healthz` | [Health and readiness endpoints](#health-and-readiness-endpoints) |
| the worker's Unix socket on a volume the application mounts | the worker as a pod of its own, reached over TCP with mutual TLS 1.3 under a CA of its own | [The worker over TCP](#the-worker-over-tcp-for-a-pod-of-its-own) |
| `network_mode: none` on the worker | a NetworkPolicy that allows the worker pod no egress at all, and an ingress rule that admits only the `api`, `collector` and `lab-triage` pods on its port; the register proves the first by the child's connections to the database host and the canary, and nothing proves the second | the same section |
| the worker's own environment, which holds nothing | `enableServiceLinks: false` on the worker pod, or the kubelet's per-Service variables (`POSTGRES_SERVICE_HOST` and the rest) are refused and the worker does not start; the nine names the kubelet adds even then are allowed | the same section |
| an internal network with no route out | a NetworkPolicy on every application pod that allows egress to the egress proxy and DNS only, and `NOCTORNAL_EGRESS_BOUNDARY=network_policy` with a canary | [Under Kubernetes: a NetworkPolicy is the boundary](#under-kubernetes-a-networkpolicy-is-the-boundary) |
| the four compose subnets as the deployment's own networks | `NOCTORNAL_EGRESS_INTERNAL_CIDRS` naming the pod, service and node networks, refused at start when blank or when it misses the service address | the same section |
| `pids_limit` on the worker | `podPidsLimit` on the nodes that run it, declared in `NOCTORNAL_ANALYSIS_PIDS_LIMIT` because a container cannot read it | the worker section |
| `env_file` and `environment:` with the owner's credential blanked | `envFrom` for the secrets and `env` for the blanking: an explicit `env` entry beats `envFrom`, so compose's blank `POSTGRES_PASSWORD` and `NOCTORNAL_MIGRATION_DATABASE_URL` map one to one | `compose.yml` |
| a service called `postgres`, `redis`, `egress-proxy`, `api` | a Service of the same name; `analysis-worker`, `collector` and `egress-canary` are reserved from integration rules as well, and a `.svc` name is never a public one | docs/20, section 2 |

The cluster is held to what compose is held to: the proxy is the only way out,
the worker holds no secret and no credential, and no connection leaves
except through the one client or the one fenced worker channel. What is NOT
here, and is not decided:

* **a manifest of any kind**, and a run on a cluster. The readiness rows
  `sample_static_analysis`, `egress_boundary` and `collector_split`, `/readyz`
  answering 503 until the migration Job has run, and the worker starting with
  the kubelet's variables present have each been tested only against stand-ins
  (docs/17, "no Kubernetes path");
* a way to read a secret from a file: a secret reaches a pod as an environment
  variable, as it reaches a compose container, and anyone who can exec into the
  pod or read the runtime's inspect output can read it. Revisit if an agency's
  policy forbids that;
* a sandboxed runtime (gVisor, Kata) for the worker: it judges itself from
  `/proc` and its cgroup and refuses to start on a runtime that hides them;
* a name check on the worker's certificate per caller (the api, the collector,
  the Lab's triage): any certificate its CA issued may call it;
* moving the `exits` and `models` networks: they are constants of the route
  provider, so a Tor or VPN sidecar or a model server is reached through an
  ordinary route, not a network of its own.

---

## Day-to-day

**Logs.** Everything logs to stdout.

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml logs -f api
sudo docker compose -p noctornal-prod -f infra/production/compose.yml logs -f cron
```

Docker keeps each container's log in a json-file, and `compose.yml` bounds
every one at five files of 10 MiB (`x-logging`), about 750 MiB for the whole
stack; Docker's own default has no limit and fills the disk of a host left
alone. A host that sends logs elsewhere changes the driver there.

The cron container prints a timestamped start and exit code for each pass.
`notify_drain` exits 1 when a delivery failed in that pass (information,
not a reason to stop draining), so a persistent non-zero every five minutes
is the thing to look at. The failed deliveries are in the ledger with their
reasons at `GET /api/v1/notifications/deliveries?refused_only=true`.

**Database connections.** Each `api` and `sample-origin` worker keeps a pool
of the request role's connections open between requests (`NOCTORNAL_DB_POOL`,
on in production) and resets and checks each one before the next request has
it, so nothing one request was bound to reaches the next (docs/00 decision
233). A worker holds at most `NOCTORNAL_DB_POOL_MAX` (10), so the four API
workers and two sample-origin workers hold at most 60 of the 200 connections
`postgres` allows, beside the ones still opened for each use: the system
role's, the live channel's and its sockets', the migration job, cron, the
collector and the other jobs. A request that waits `NOCTORNAL_DB_POOL_TIMEOUT`
(10 seconds) for a free one is answered 503 with `Retry-After: 1`, and the log
says `no request connection`; raise the maximum and `max_connections` in
`compose.yml` together. A pooled connection is replaced after 30 minutes, so
after the `noctornal_app` password is changed, connections signed in with the
old one can stay open that long: restarting `api` and `sample-origin` with the
new `DATABASE_URL` closes them at once. Behind
PgBouncer, use session pooling: the row-security binding is a session
setting, and transaction pooling would hand one request's binding to another.

**Updating.** Pull the code, bring the secrets files to the new release,
then rebuild and restart. The migration job runs again on every `up`, so a
release carrying migrations applies them before the API starts:

```sh
git pull
sudo bash release/install.sh --production-secrets
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

The middle step changes nothing when there is nothing to change. From a
release before 2026-10-02 it is required: see [Upgrading](#upgrading) and
[release/secrets-upgrade/README.md](../../release/secrets-upgrade/README.md).

On a host whose `umask` is `077`, a pull leaves the files it writes `0600`,
which a container that does not own them cannot read: run the mode check from
[step 4](#4-start-it) before the `up`. From a tree older than 2026-10-03, also
know that every container drops its capabilities, so `Caddyfile`,
`mc-alias.sh`, `tls/public` and `db/init` must be readable by `other` (the
check says so), and every key under `tls/` must be root's, mode 600
(`internal_tls.py check` says so).

Every image the stack pulls is pinned by digest (Hardening, below), so an
update that changes one arrives as a change in this repository, never from a
registry's idea of what a tag means today.

A restart waits for the passes in progress. The cron, lab-triage, lab-cron
and embed-pass services stop their loops on the stop signal, let the job that
is running finish (a persona poll, a sandbox send, an email), and start no
other; compose gives each up to 5 minutes 30 seconds before it kills one.
That is why an `up -d --build` can take a few minutes on a busy host.

**Backups, nothing here does this for you.** Three things must be copied
off this host, together: the database, the evidence, raw and collected-markup
buckets, and the env files beside the compose file (`secrets.env`, `caddy.env`,
`postgres-init.env`, `migrate.env` and the two egress files). Without the
buckets a restore gives you a case file whose exhibits are missing; without
`secrets.env` it gives you one whose sealed columns never open again
(step 1).

**Where a backup goes matters as much as having one.** A dump is the whole
case database in plaintext: every assertion, document, note and audit row and
every TLP:AMBER_STRICT and RED row, with only the sealed columns as
ciphertext, and `pg_dump` runs as the owner role, which row-level security
does not bind. The mirrored exhibits, raw captures and collected markup are
plaintext as well.
So a backup is the most sensitive file on this host, and three rules hold:

* **Outside the checkout.** The repository root is the Docker build context,
  so a dump written there is baked into every container by the next
  `up -d --build`, and `git add -A` would stage it. `.dockerignore` and
  `.gitignore` refuse the usual names (`*.sql`, `*.dump`, `noctornal-*`) as a
  net under this, and a test holds them; the net is not the plan.
* **Private from the first byte.** A directory only root can enter, and
  `umask 077` in a subshell that writes (and in the script inside the
  container that runs `mc`), so no file is ever created readable by anyone
  else. It is a subshell on purpose: a `umask 077` left in your own shell
  would make the next `git pull` or certificate you create unreadable to the
  containers (see step 4).
* **Encrypted before it reaches a disk.** The dump goes through `age` in the
  same pipe. With a public key this host holds only the recipient's public
  half and cannot decrypt its own backups; keep the private half, with the
  copy of `secrets.env`, somewhere that is not this host. `gpg --symmetric`
  with `--passphrase-file` (a file mode 0600, never `--passphrase`, which is
  a command-line argument) does the same job where `age` is not installed.
  The mirrored objects are not encrypted by anything here: keep that
  directory on an encrypted volume.

```sh
(   # a subshell, so the umask, -e and pipefail end with it and never reach the
    # shell you build, pull and edit files in afterwards
  set -e             # a failed dump stops here: the mirror below must not turn it into a zero exit
  set -o pipefail    # bash: a failed pg_dump or age must fail the pipe, not leave a short file
  umask 077
  install -d -m 0700 /srv/noctornal-backup

  # The database: custom format, encrypted in the pipe, never plaintext on disk.
  # BACKUP_RECIPIENT is the age public key (age1...) of whoever will restore.
  # It is written under a .partial name and renamed only once pg_dump and age
  # have both succeeded, so a file under its final name is a whole dump; a
  # failed run removes what it wrote.
  stamp=$(date -u +%Y%m%dT%H%M%SZ)
  trap 'rm -f /srv/noctornal-backup/noctornal-$stamp.dump.age.partial' EXIT
  sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec -T postgres \
    sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_dump -Fc -h 127.0.0.1 -U noctornal noctornal' \
    | age -r "$BACKUP_RECIPIENT" \
    > /srv/noctornal-backup/noctornal-$stamp.dump.age.partial
  mv /srv/noctornal-backup/noctornal-$stamp.dump.age.partial \
     /srv/noctornal-backup/noctornal-$stamp.dump.age

  # The object store. Evidence AND raw captures: an exhibit restored
  # without the capture it was derived from has lost half of what makes it
  # an exhibit. AND collected markup: the database keeps a collected
  # document's extracted text and the key of its markup, and the bytes are
  # in that bucket alone. Each name falls back as minio-init's does, since
  # an empty one would mirror local/, every bucket, the samples one included.
  # /srv/noctornal-backup is yours to choose, and must be the
  # 0700 directory made above, outside this checkout.
  sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
    run --rm --no-deps -v /srv/noctornal-backup:/backup \
    --entrypoint /bin/sh minio-init -c '
      set -e
      umask 077
      . /mc-alias.sh
      mc_setup
      mc mirror --overwrite "local/${EVIDENCE_BUCKET:-noctornal-evidence}" /backup/evidence
      mc mirror --overwrite "local/${INGEST_BUCKET:-noctornal-raw}" /backup/raw
      mc mirror --overwrite "local/${COLLECT_RAW_BUCKET:-noctornal-collect-raw}" /backup/collect-raw'
)
```

The dump is in custom format, so it is restored with `pg_restore`, not
`psql`. Nothing here verifies a backup: restore one on a scratch host before
you rely on it.

The retention sweep (below) deletes raw captures and collected markup from
the store, not from the mirror: `mc mirror --overwrite` copies and never
removes. Prune `/srv/noctornal-backup/raw` and `collect-raw` when a sweep or a
deletion order runs, or the mirror keeps what the sweep destroyed.

**Restoring.** A restore is a database restore and a bucket restore, and each
has a trap the commands above do not show.

*The three runtime roles must exist before `pg_restore` runs.* `noctornal_app`,
`noctornal_worker` and `noctornal_egress` belong to the cluster and not to the
database, so a dump does not carry them. When they are missing `pg_restore`
reports each failed GRANT and carries on, which leaves the runtime roles with
no privilege on anything, and nothing says so until a request fails. The
stack's own `postgres` creates them at initdb (`db/init/10-app-role.sh` and
`db/init/20-egress-role.sh`); a cluster of your own needs those scripts run
first. Then restore as the schema owner into an empty database, and verify:

```sh
# on the host that holds the age private key; /srv/noctornal-backup is the 0700
# directory made above, outside the checkout, so the plaintext file stays private
age -d -i "$BACKUP_IDENTITY" /srv/noctornal-backup/noctornal-STAMP.dump.age \
  > /srv/noctornal-backup/restore.dump
sudo docker compose -p noctornal-prod -f infra/production/compose.yml exec -T postgres \
  sh -c 'PGPASSWORD="$POSTGRES_PASSWORD" pg_restore -h 127.0.0.1 -U noctornal -d RESTORED_DATABASE' \
  < /srv/noctornal-backup/restore.dump
```

If it printed a `role ... does not exist`, run `scripts/runtime_roles.py ensure
--production` as step 2 shows, which replays every grant and revoke in chain
order. Then run `scripts/audit_verify.py`: both chains must be INTACT.

*The mirror does not carry object versions, so objects restored from it need the restore tool.* From
Alembic 0139 every exhibit lodged after that revision records the object-store version it was written as,
and every read asks for exactly that version; a preserved sample's row does the same for the held copy a
retrieval reads. `mc mirror` keeps bytes, not version ids, and an upload cannot choose its version id, so
objects restored into a new store from that mirror read as **missing**: every such exhibit raises an
integrity alarm and every such retrieval fails. `scripts/restore_object_versions.py` is the recovery
(decision 240, `docs/08`). It puts each object's mirrored bytes into the new store, proves they are the
object's, and records the version the store gave them as one new hash-chained row. It rewrites nothing:
the version an exhibit was lodged as stays on its row, every hash stays fixed, and a read follows the
newest `RESTORED` row to where the bytes live now, still checking SHA-256 and BLAKE3 against the bytes it
reads. An exhibit lodged before 0139 has no recorded version and is not affected. The owner step that this
section used to give, setting every `storage_version_id` to NULL under the anchor trigger, is withdrawn:
it made reads take whatever was newest under a key, which undoes the pin for good, and it recorded
nothing.

**What has to be true first.**

* The database is restored, the runtime roles exist, `migrate` has run (the tool needs 0198 and 0199) and
  `scripts/audit_verify.py` says both chains are INTACT.
* The new buckets exist, made with object lock and versioning on: the evidence bucket and, if samples are
  restored, the preservation bucket. `minio-init` makes them on the bundled MinIO and
  `scripts/object_store_provision.py --apply` on another store (Your own object store, above). A bucket
  made without object lock refuses the locked put, and the tool says which.
* The mirror is a directory the container can read, the one `mc mirror` wrote: `/srv/noctornal-backup/evidence`
  and, if counsel said to keep a copy of the preservation bucket, `/srv/noctornal-backup/preserved`. Mount
  it read-only.
* A person answers for the run: an active account that holds `retention.manage` through a global role
  (`SYS_ADMIN` and `CASE_OWNER` do), and an authority reference an auditor can follow, a restore ticket or
  an incident number. Both are recorded on every row the run writes.

**The restore account.** Do not run the tool with the API's credential. Make an account of its own on the
store, for this restore, with this policy (`EVIDENCE_BUCKET` and `PRESERVE_BUCKET` are the bucket names):

```json
{"Version": "2012-10-17", "Statement": [
  {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion",
    "s3:PutObjectRetention", "s3:GetObjectRetention"], "Resource": ["arn:aws:s3:::EVIDENCE_BUCKET/*"]},
  {"Effect": "Allow", "Action": ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion",
    "s3:GetObjectLegalHold"], "Resource": ["arn:aws:s3:::PRESERVE_BUCKET/*"]},
  {"Effect": "Allow", "Action": ["s3:PutObjectLegalHold"], "Resource": ["arn:aws:s3:::PRESERVE_BUCKET/*"],
    "Condition": {"StringEquals": {"s3:object-lock-legal-hold": ["ON"]}}},
  {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:ListBucketVersions", "s3:GetBucketLocation"],
    "Resource": ["arn:aws:s3:::EVIDENCE_BUCKET", "arn:aws:s3:::PRESERVE_BUCKET"]}]}
```

It lists versions, which the preservation account's policy does not allow and the tool needs to find an
object an interrupted run left, and it puts under a COMPLIANCE lock or a legal hold. It grants no delete of
any kind, sets a hold only ON so it cannot lift one, and never `s3:BypassGovernanceRetention`, so a mistake
with it cannot remove or unlock anything. Remove the account when the restore is done. Put its key pair in a file that only root can
read (`install -m 0600`), as `NAME='value'` lines for the names your `secrets.env` already sets for the
store (`MINIO_ACCESS_KEY` and `MINIO_SECRET_KEY`, or `OBJECT_STORE_ACCESS_KEY` and `OBJECT_STORE_SECRET_KEY`)
and, for samples, `PRESERVE_ACCESS_KEY` and `PRESERVE_SECRET_KEY`. The command reads the file inside the
container, so the secret is never an argument of any command: an argument is readable by every local
account for as long as its process lives. Name each variable only once under one set of names, because
production refuses a neutral name set against its alias with a different value.

**Look first.** A dry run is the default. It reads the store and the mirror, opens each sample's key and
writes nothing anywhere:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps --user 0:0 -v /srv/noctornal-backup:/backup:ro \
  -v /srv/noctornal-restore.env:/restore.env:ro cron /bin/sh -c '
    cat /etc/ssl/certs/ca-certificates.crt /certs/ca.crt | tee /tmp/ca-bundle.crt >/dev/null
    export SSL_CERT_FILE=/tmp/ca-bundle.crt
    set -a; . /restore.env; set +a
    python scripts/restore_object_versions.py \
      --evidence-mirror /backup/evidence --preserved-mirror /backup/preserved'
# restore dry run 6f1c...: restored=0 would_restore=212 already_present=0 refused=3 failed=0 purged=2 unpinned=0
# left: exhibit 9a41...: refused (mirror_missing)
```

It runs in the `cron` service's image and environment, because that is the job that holds the system
database role and the key ring, and it refuses, as every job does, to run where the schema owner's
credential or a published one is set. `--user 0:0` is there because the backup directory and the key file
are root's, mode 0700 and 0600, and the image's own user (10001) could not open them; the container keeps
no capability, and the mirror and the key file are mounted read-only. Leave `--preserved-mirror` out when there is no copy of the
preservation bucket, and `--evidence-mirror` for a restore of samples alone.

**Then restore.** The same command with `--apply`, the account and the authority; `--report` writes each
object's outcome as JSON, mode 0600, to a file that must not exist, in a directory you mount for it (`install -d -m 0700
/srv/noctornal-backup/reports`):

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps --user 0:0 -v /srv/noctornal-backup:/backup:ro \
  -v /srv/noctornal-backup/reports:/reports -v /srv/noctornal-restore.env:/restore.env:ro cron /bin/sh -c '
    cat /etc/ssl/certs/ca-certificates.crt /certs/ca.crt | tee /tmp/ca-bundle.crt >/dev/null
    export SSL_CERT_FILE=/tmp/ca-bundle.crt
    set -a; . /restore.env; set +a
    python scripts/restore_object_versions.py \
      --evidence-mirror /backup/evidence --preserved-mirror /backup/preserved \
      --apply --actor you@example.org --authority RESTORE-2026-014 \
      --report /reports/restore-2026-11-15.json'
```

A real run needs all three of `--apply`, `--actor` and `--authority`, and refuses with exit 2, writing
nothing, without any of them; the account has to be active and hold `retention.manage`, and the reference
cannot be a placeholder. The exit code is the channel back: `0`, the run did what it was asked; `1`,
something is left (a mirror file missing, a digest that differs, a store that refused), so read the
report and run again; `2`, it refused to run. `--case ID` (repeatable) and `--limit N` take up part of the
restore, in a stable order. `--limit N` counts the objects the run restores (a dry run, the ones it would
restore). An object already in place, one refused and one that failed do not use it up, so a restore taken in
parts goes on from where the last part ended, and one object that cannot be restored never holds the rest back.

What each object ends as:

* `RESTORED`: the bytes verified, were put (or an earlier run's copy was found and adopted), read back by
  their own version id and proved again, and the `RESTORED` row was written. `ALREADY_PRESENT`: the version
  reads ask for is in the store, verifies and carries the lock its custody rows owe, so nothing was written; a run that finished says this on the
  next run.
* `REFUSED`, with a reason, and nothing written to the store or the ledger for that object (the refusal is
  an audit row, outcome DENIED): `mirror_missing`; `size_mismatch`, `hash_mismatch` or `anchor_mismatch`
  (the file is not the exhibit the database and its hash-chained ACQUIRED row describe, or a sample's
  ciphertext does not open to its digests: restore that file from another copy of the backup, never from
  this one); `path_refused` (a link or a `..` in the mirror); `current_version_fails` (the version reads
  ask for is in the store and does not verify, which is an integrity alarm to investigate and not
  something a restore papers over); `bucket_differs` (a sample's row names another bucket than the one
  configured: moving a sample between buckets is a separate decision); `hold_missing` (a sample's copy is
  in place with no legal hold: place the hold at the store, which the tool does not do for an object it
  did not put); `custody_undeclared` (the store is outside the deployment and counsel has not declared it
  for AMBER_STRICT or RED); `store_refused` (the store answered no: the code is in the report, and a store
  that will not list versions needs `--no-adopt`, which risks a second locked version after an interrupted
  run); `lock_missing` or `lock_short` (an exhibit's version is in the store and verifies, and it has no
  COMPLIANCE lock, or one ending before the longest lock its custody rows still owe: the exhibit could be
  deleted early. The report names both instants. Lengthen the lock at the store, which the tool does not do
  for an object it did not put, and run again).
* `FAILED` with `data_key_unavailable`: the key ring in this container is not the one that sealed the
  sample's data key, so nothing could be proved and nothing was written; run where the key ring is the
  deployment's own.
* `FAILED`, any other reason: the object may exist in the store and the ledger does not name it, the one
  thing to look at before running again. The report names the bucket, the key and the version id. Run again: the tool adopts
  the version it finds and records it. Nothing is deleted to put it right, because a COMPLIANCE lock and a
  legal hold cannot be removed by anyone.
* `PURGED`: the exhibit was purged on purpose and is never restored, also when the purge finished while the
  run was reading it (the run takes the exhibit's object lock before it writes, as a purge does before it
  deletes, and puts nothing for a purged one). If the mirror still holds its bytes
  the run says so, and they are removed under the purge's authority. `UNPINNED`: recorded with no version,
  and the latest object under its key verifies, so reads take it and there is nothing to restore. An
  exhibit recorded with no version whose key holds nothing is restored from the mirror like any other,
  and one whose latest object does not verify is `REFUSED` as `current_version_fails`.

An exhibit is locked for at least as long as its custody rows say it was, and otherwise for what a
lodging would be given now (a recorded lock that had already ended is replaced by a fresh default period,
and the row says so); a preserved sample is protected by a legal hold set in the put, which has no end.
Each restored object gets one `RESTORED` row (a custody row for an exhibit, an access row for a sample)
naming the version it replaced, the version the store gave, the account, the authority and where the tool
ran, one `EVIDENCE_RESTORED` or `SAMPLE_PRESERVED_RESTORED` audit row, and the run one `RESTORE_RUN` row of
counts, also when nothing was restored. Afterwards run `scripts/audit_verify.py` (both chains INTACT), look
at an exhibit's custody card, which says it was lodged again, and remove the restore account and the file
with its key pair.

The second command of the backup script runs `mc` in a one-off container of the `minio-init`
service, because that service already has what `mc` needs: the compose
network (MinIO publishes no port), the root credentials and bucket names
from `minio.env`, the CA from step 3, and `mc-alias.sh`, which
gives `mc` the root credential through its environment and trusts that
CA. The credential is deliberately not an argument of any command,
because an argument is readable by every local account on the host for as long
as its process lives. The alias lives and dies with that container; nothing
on the host defines one.

**The samples bucket is left out on purpose.** It holds live malware,
encrypted, and a mirror of it escapes whatever
`NOCTORNAL_REJECTED_SAMPLE_DISPOSITION` decided. Under `destroy`, a
rejection deletes the bytes, and the mirror keeps them where the rejection
cannot reach. Under `preserve`, the default, a rejection moves the bytes
into the preservation bucket under a legal hold and deletes the working
copy, and the mirror keeps a copy outside that hold and outside the
two-person retrieval. Copy it only if counsel has said to, and to
somewhere the rejection procedure covers.

**Whether `noctornal-preserved` belongs in a backup is for counsel too.**
It holds rejected malware under a legal hold that nothing in the product
lifts, and the database keeps the data key that opens each object, so a
copy of that bucket beside the dump and `secrets.env` is a readable copy
of the malware, outside the hold. If counsel says to keep one, add a fourth
mirror to the quoted script, after the collected-markup one and before the
closing quote:

```sh
    mc mirror --overwrite "local/${PRESERVE_BUCKET:-noctornal-preserved}" /backup/preserved
```

Know what it does not carry. A mirror to disk keeps the bytes only: not
the legal hold, and not the object version each preserved sample's row
names, which is the version a retrieval reads. `scripts/restore_object_versions.py
--preserved-mirror` puts each file back as a new held version and records it
(Restoring, above), after proving that it opens to the sample it belongs to.

Copy the env files every time you copy the database, and keep them as
carefully as the dump: together they open every sealed column except a
collection persona's credential, and `migrate.env` holds the owner's DSN.
A persona's credential opens only with the persona key in `collector.env`,
which the dump and `secrets.env` do not carry: back it up with them,
somewhere that is not this host (a restore without it loses every persona,
which must then be enrolled again; nothing else is affected), and keep it
apart from them if you want the split to mean anything for a stolen backup.

**Stopping.**

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml down
```

Never add `-v` to that unless you mean it. It destroys `prod-pgdata` (the
case file), `prod-miniodata` (the evidence) and `caddy-data` (the ACME
account and every issued certificate, and issuance is rate-limited per
hostname per week). The evidence bucket's objects are written under a
COMPLIANCE object lock, which nobody can lift, including the root
credential: destroying the volume is the only way to remove them, which is
the property evidence is supposed to have.

---

## Upgrading

### From a release before 2026-11-15: the internal CA

`tls/` held MinIO's self-signed `public.crt` and `private.key`, and every
application container mounted the whole directory, the key with it. Now
every client mounts `tls/public`, which holds the CA alone, and MinIO's key
moves to `tls/minio`, which `minio-filter` alone mounts (it terminates TLS in
front of MinIO). `migrate` makes the move and
issues the rest:

```sh
git pull
sudo python3 scripts/internal_tls.py migrate
sudo python3 scripts/internal_tls.py check
sudo bash release/install.sh --production-secrets      # release\install.ps1 -ProductionSecrets on Windows
sudo docker compose -p noctornal-prod -f infra/production/compose.yml down
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

The installer step in those commands also moves `NOCTORNAL_APP_DB_PASSWORD`
from `secrets.env` into `postgres-init.env` and writes `redis.env` and
`minio.env` from `secrets.env`, because Postgres, Redis and MinIO no longer
read `secrets.env`. Skipped, `redis` refuses to start on an empty
`REDIS_PASSWORD`, and `minio` and `minio-init` on an empty root pair, each
naming the step, and everything that waits on them stays down; Postgres on an
existing volume needs none of it.

Under the ACME override, add `-f infra/production/compose.acme.yml` to both
compose commands. Do not skip the `down`: this release adds two networks and
moves Caddy's fixed address to one of them, and a plain `up -d --build`
recreates networks under containers that stay running, which leaves the stack
half started, as the Beta 1.3 change did (below). `down` keeps the data
volumes. The console is down for the length of the `up`.

It copies the old pair to `tls/legacy-minio/`, issues the CA and a
certificate for each server, MinIO's included, and only then removes the old
pair from the top of `tls/`; a failure part way leaves the old layout as it
was, and running it again starts from there. The old certificate is not
trusted afterwards: it was made by `openssl req -x509`, which marks it a CA
with no name constraint, so trusting it beside the new CA would let MinIO's
old key vouch for any name. MinIO serves its new certificate from its next
start, which `up -d` gives it. Nothing in the database or the object store
changes.

The installer step adds `?sslmode=verify-full&sslrootcert=/certs/ca.crt` to
every DSN naming the bundled `postgres` service, in `secrets.env`,
`migrate.env` and `egress-proxy.env`, keeping a backup of each file it
changes, and prints each change by name. A DSN naming another host is your
own database: it is left alone and named, and production refuses to start
on it until it asks for `sslmode=verify-full` against a CA the services
trust. `internal_tls.py add-ca` adds only a CA whose name constraints leave
out `minio`, `postgres` and `redis`, so ask the database's owner for one
that has them (docs/17 says what a CA nobody will constrain costs).
Postgres reads `pg_hba.conf` from this
checkout from its next start, whatever the data volume holds, so a client
still asking for plain text is refused from then on.

It also rewrites a `REDIS_URL` naming the bundled `redis` service as
`rediss://`, naming the CA. Redis listens on TLS alone from its next start
and refuses to start on a `redis://` URL naming it, with a sentence naming
the installer step.

Caddy runs as uid 10002 from this release. Its two volumes are root's on an
existing host, and `caddy-init` gives them to that uid before Caddy starts,
at every start, so there is nothing to run for it; the `chown` an earlier
Hardening section offered is no longer needed.

**The way back.** Put the old pair back at the top of `tls/`, then check the
previous release out:

```sh
sudo cp -p infra/production/tls/legacy-minio/public.crt infra/production/tls/legacy-minio/private.key infra/production/tls/
```

The directories `migrate` made stay root's and 700, so the previous
release's clients, which mount `tls/` whole, can read none of them. Once this
release runs, delete `tls/legacy-minio/`.

### From Beta 1.2 or earlier: the internal network's address range

Beta 1.3 gives the `noctornal` network an `ip_range` (see
[After a host reboot](#after-a-host-reboot)), and Docker cannot change the
address configuration of a network while containers are using it. Take the
stack down and up once; `down` keeps the data volumes:

```sh
git pull
sudo docker compose -p noctornal-prod -f infra/production/compose.yml down
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

The console is down for about twenty seconds. Nothing is migrated or
reconfigured, no env file changes, and the evidence and the case file are not
touched. Until it is done, a reboot can still leave Caddy and the egress proxy
down, as described above.

Do not skip the `down`. A plain `up -d --build` makes Compose recreate the
network under the containers that stay running, the containers it then starts
cannot resolve the database's name, `migrate` exits 1 (`failed to resolve host
'postgres'`) and the stack is left half started. `down`, then `up -d --build`,
puts that right, and the data volumes are kept.

### From a release before 2026-10-02: the owner's credential and Redis

[release/secrets-upgrade/README.md](../../release/secrets-upgrade/README.md)
is the whole procedure, with what stops and what it says. In short, two
things moved, and an existing deployment that is not brought along stops
at boot, on purpose and with a sentence saying how to fix it:

* `POSTGRES_PASSWORD` and `NOCTORNAL_MIGRATION_DATABASE_URL` left
  `secrets.env` (`docs/17` F52). The migrate job reads `migrate.env`
  alone and refuses without it. Every other service holds both blank
  whatever `secrets.env` says, and the API and the cron jobs refuse to run
  holding either.
* Redis runs an ACL with the default user disabled, so a `REDIS_URL`
  naming the bundled `redis` service must sign in as `noctornal_limiter`.
  The `redis` service refuses to start while it does not.

One command does both, before `up`, with `sudo` because the files are
root's, mode 600:

```sh
git pull
sudo bash release/install.sh --production-secrets      # release\install.ps1 -ProductionSecrets on Windows
sudo docker compose -p noctornal-prod -f infra/production/compose.yml up -d --build
```

It moves the two lines out of `secrets.env` into `postgres-init.env` and
`migrate.env`, and rewrites `REDIS_URL` to sign in as `noctornal_limiter`. It
prints what it did by name, never by value. What it refuses (a different
owner password already in a destination; a file it may not read, in which case
run it with `sudo`) and how it fails part way are in the upgrade guide above.

**The way back.** Before it changes a file it copies it to
`NAME.backup-UTCSTAMP` beside it, mode 600, gitignored and kept out of the
image. To return to the previous release, copy each backup over its file
and check that release out; the new compose file refuses the old layout
by design, so both have to go back together:

```sh
cd infra/production
for f in secrets.env postgres-init.env migrate.env; do
  [ -f "$f.backup-STAMP" ] && cp -p "$f.backup-STAMP" "$f"
done
```

A `migrate.env` the command created has no backup and is simply unused by
the older release. Nothing in the database changes in either direction.

---

## Retention sweep

Collected documents (a Telegram group's messages, a forum's posts), dead
letters (the fragments the ingest could not parse) and the ingest records
attached to no case carry a retention clock, and nothing in this stack
destroys them when it runs out unless somebody runs the sweep. The console's
purge is case-scoped and none of these belongs to a case, so it never reaches
them.

The sweep is `scripts/retention_sweep.py`, and it is **not in the cron loop**:
no compose service, installer or launcher runs it. It destroys third-party
personal data, so who runs it, how often and under which authority is the
owner's decision (`docs/16` L4), and a purge that runs itself on a timer
nobody watches is how data disappears on a Sunday. What keeps the gap from
going quiet is the readiness row `retention_sweep_current`: it turns red when
a document, a dead letter or an unattached ingest record that no hold keeps has
been past its clock for more than seven days, and it counts them without naming
one.

It destroys collected documents, dead letters and ingest records attached to no
case that are past their clock and that nothing holds, by the same purge the
other families use. A hold on the document or on any version of it, a case
under legal hold that cites any version, and a live assertion (neither retracted nor
replaced by a dated copy) that rests on it each keep a document, and a hold placed while a sweep runs wins.
Exhibits, lookups and every ingest record attached to a case are not touched:
they keep the case-scoped route in the console, with the case's clock and its
hold.

**Look first.** A dry run is the default. It changes nothing, writes nothing
and needs no declaration. The one line it prints counts the documents past
their clock, the ones a hold keeps and the ones a sweep would destroy, and the
dead letters and unattached ingest records a sweep would destroy:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps cron /bin/sh -c '
    cat /etc/ssl/certs/ca-certificates.crt /certs/ca.crt > /tmp/ca-bundle.crt
    export SSL_CERT_FILE=/tmp/ca-bundle.crt
    python scripts/retention_sweep.py'
# mode=dry-run past_clock=140 sweepable=120 held=20 dead_letters=3 unattached_records=17
```

**Then destroy.** The same command with `--apply`, an authority and an account:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  run --rm --no-deps -e NOCTORNAL_RETENTION_SWEEP_AUTHORITY='RETSCHED-2026-014' \
  cron /bin/sh -c '
    cat /etc/ssl/certs/ca-certificates.crt /certs/ca.crt > /tmp/ca-bundle.crt
    export SSL_CERT_FILE=/tmp/ca-bundle.crt
    python scripts/retention_sweep.py --apply --actor you@example.org'
# mode=apply passes=2 documents_purged=120 dead_letters_purged=3 records_purged=17 tombstones=3 held=20 remaining=0
```

A real run needs all three, and refuses with exit 2, destroying nothing,
without any of them:

* `--apply`.
* `NOCTORNAL_RETENTION_SWEEP_AUTHORITY`: a reference an auditor can follow to
  the retention schedule, counsel's instruction or ticket the destruction rests
  on. The software records it on every tombstone and in the audit event, and it
  cannot verify it, exactly as it cannot verify the L1 policy reference
  (`docs/16` L1): a blank, a `replace-me` placeholder, a word such as `true`
  and anything under five characters are refused, and a false reference
  produces a destruction nobody can defend. Pass it with `-e` for the one run
  rather than as a line of `secrets.env`, which every container reads.
* `--actor EMAIL`, or `NOCTORNAL_RETENTION_SWEEP_ACTOR`: an active account that
  holds `retention.purge` (`SYS_ADMIN` and `CASE_OWNER` do). It is recorded as
  who destroyed what on every tombstone. It is a declaration, not a sign-in:
  the script runs on this host with the system database role, where there is no
  session and no step-up, so name your own account, never a colleague's.

The exit code is the only channel a scheduler has back. `0`: the run did what
it was asked (a dry run always). `1`: a real run left something it could have
destroyed, because the object store refused to delete a document's markup (the
warnings say which key, never what it held) or the pass limit was reached; read
the warnings and run it again. `2`: it refused to run, for a missing or
placeholder authority, no named account, no store for collected markup (set
`MINIO_ENDPOINT`, `MINIO_ACCESS_KEY` and `MINIO_SECRET_KEY`, or the sweep
cannot delete the markup and will not record a destruction that did not happen)
or a credential in the environment that carries a published value (the check every unattended job makes in production).

What a real run writes: the purge's tombstone for each family in each pass of
up to 500 items (`core.purge_tombstone`, object type `document`, `dead_letter`
or `ingest_record`, authority `retention sweep under <your reference>`, no
case), the purge's `PURGE_EXECUTED` audit rows, and one `RETENTION_SWEEP` audit
event per run: counts (`documents_purged`, `dead_letters_purged`,
`records_purged`), the reference and where it ran, never a document, an id or
a key. It writes that event when nothing was due too, so the log shows that a
sweep ran. `passes` counts the last pass, the one that finds nothing left to
destroy. A backlog bigger than one pass is cleared in the one run, up to
`--max-passes` (100 by default, so 50,000 of each family).

Unlike the console's purge, the script does not ask for a preview digest of an
earlier dry run: the dry run is for you, and the declared authority and the
named account are the record. Place a legal hold before the sweep runs, not
after: a hold cannot bring back what has been destroyed.

**Scheduling it.** Use the host's scheduler, not the compose `cron` service,
whose loop runs every five minutes. A weekly run suits `retention_sweep_current`
(its seven days are that schedule); a deployment whose policy says otherwise
sets its own and accepts the row's wording. For example, from root's crontab
(`sweep.sh` holds the `docker compose run` above, with the reference chosen for
that schedule):

```
17 3 * * 0  cd /opt/noctornal && ./sweep.sh >> /var/log/noctornal/retention_sweep.log 2>&1
```

Whoever schedules it is deciding who destroys third-party data and under which
authority. Settle that with counsel first (`docs/16` L4, `docs/17` F30), and
write the reference so that the person reading a tombstone in a year can find
what it rested on.

---

## Hardening, and what is still open

What `compose.yml` does to every container, and what each one keeps:

| Service | Capabilities kept | Why |
|---|---|---|
| caddy | `NET_BIND_SERVICE` | the binary carries it as a file capability, so without it the container does not start; Caddy runs as uid 10002, which no-new-privileges keeps from being granted it, and binds 80 and 443 through the `net.ipv4.ip_unprivileged_port_start` sysctl |
| caddy-init | `CHOWN`, `DAC_READ_SEARCH` | gives `caddy-data` and `caddy-config` to uid 10002 at each start, then exits; it opens the mode 0700 directories Caddy has made there with `DAC_READ_SEARCH`, which reads and never writes |
| postgres | `CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID` | the image's entrypoint prepares the data directory as root and drops to the postgres user |
| redis | `DAC_OVERRIDE` | runs as root over a volume the redis user owns |
| minio, minio-init, and every application service | none | uid 10001 needs none, and MinIO and `mc` run as root without them |

Every container also has `no-new-privileges`, and Caddy's root filesystem is
read-only. Caddy shares a network with api and sample-origin alone, and has
no route out unless the ACME override below gives it one.

**The ACME override.** `NOCTORNAL_TLS_MODE` set to an e-mail address makes
Caddy obtain the two public hostnames' certificates from Let's Encrypt, which
it can reach only through a network with a route out. `compose.acme.yml` is
that, and nothing else: it replaces Caddy's `ingress` with `edge`, the bridge
the egress proxy leaves through, and keeps its address on `frontend`. Name it
on every compose command, after `compose.yml`:

```sh
sudo docker compose -p noctornal-prod -f infra/production/compose.yml \
  -f infra/production/compose.acme.yml up -d --build
```

A command without it puts Caddy back on `ingress`, where renewal fails and
the certificates in `caddy-data` run until they expire. Under the override
Compose no longer counts `ingress` as the project's, so a `down` leaves that
network behind, unused; `sudo docker network rm noctornal-prod_ingress`
removes it. Dropping `NET_RAW` from all of them takes the raw socket away from
a compromised container on the shared bridge.

The price is file modes. Without `DAC_OVERRIDE`, root in `caddy`, `minio` and
`minio-init` is an ordinary user to a bind-mounted file: it reads what it owns
or what `other` may read, and nothing else. That is why
`scripts/internal_tls.py` states every mode under `tls/`, and step 4 checks
the rest before `up`. A
checkout made as a non-root operator under a `umask` of `077` fails closed (Caddy
and `minio-init` cannot read their files and do not start), not open.

Caddy sends `Strict-Transport-Security` (a year, subdomains included, no
`preload`) on both hostnames, speaks TLS 1.3 only and does not advertise
HTTP/3, which is not published. The application leaves HSTS to this
terminator, so the Caddyfile is the only place it can come from; a test holds
it there. A client that cannot speak TLS 1.3 cannot reach the console. Under
`NOCTORNAL_TLS_MODE=internal` Caddy logs "failed to install root
certificate" once at start: it tries to add its local CA to the container's
own trust store, which is read-only and which nothing in the container uses.

Caddy compresses the console (`/ui`, 2.3 MiB of static text that goes out as
about 0.7 MiB) and nothing else: an API answer is what the caller may read with
what they sent in it, which is what a compression side channel needs. It takes
the `Server` header off every answer on both hostnames, the application's
`uvicorn` and its own `Caddy`.

### Upload sizes

The five routes that take a multipart file (an exhibit, a sample, an e-mail
exhibit, a YARA rule set version and a hash list) are the ones a request with
a junk credential could make the API write to disk: the body is read into a
temporary file before the route looks at who sent it, and telling a live
session from a junk one takes the database. Three settings bound that, and a
deployment that changes one changes the others:

| Setting | Where | Default | What it bounds |
|---|---|---|---|
| `NOCTORNAL_MAX_EVIDENCE_BYTES`, `NOCTORNAL_MAX_SAMPLE_BYTES` | `secrets.env` | 256 MiB each | the largest body the application accepts, and its refusal names the cap |
| `request_body` `max_size` | `Caddyfile`, the `@uploads` block | `256MiB` | the largest body the proxy passes to those five routes, refused with a 413 that names this setting |
| `tmpfs` for `/tmp` | `compose.yml`, services `api` and `sample-origin` | `1g` and `64m` | everything those bodies can occupy together, however many requests arrive |

The API's 1 GiB is four workers each holding one upload at the default cap of
256 MiB. The sample origin refuses every route but the two downloads before it
reads a body, and those take 2 KiB, so its 64 MiB holds the CA bundle and
nothing a request can grow. A full `/tmp` fails the upload that found it full
and nobody else's; it is memory, and Docker frees it with the container.

To accept larger bodies, raise all three before you restart: the caps in
`secrets.env`, the Caddyfile limit to at least the larger of the two, and
`/tmp` on the `api` service to one such body per worker. Write the Caddyfile
limit in `MiB`: Caddy reads `256MB` as 256,000,000 bytes, which is under the
application's 256 MiB, and a body between the two would be refused by the proxy
while the application would take it. A body over the proxy's limit is answered
with a `problem+json` 413 that names the Caddyfile setting, and one over the
application's cap with the application's own.

**Images are pinned by digest**, in `compose.yml`, in the development compose
file (`infra/docker-compose.yml`) and in the Dockerfile's `FROM`, because a tag
is whatever its registry says it is at pull time. To move one deliberately:

```sh
docker buildx imagetools inspect caddy:2-alpine        # the digest line is the pin
```

then put `name:tag@sha256:...` in `compose.yml` (the digest alone is what
Docker uses; the tag is for the reader) and rebuild. The pinned base image
does not pick up Debian security updates by itself: move its digest when you
take a new release, and rebuild with `--pull`. `ghcr.io/dboudreau00/minio` is
byte for byte the build `quay.io/minio/minio` served for the same release;
both names resolve to the same digest, which is how that is checked.

**What is still open.** Stated rather than hidden:

* **The ACME override gives Caddy a route out, by choice.** Under
  `compose.acme.yml` Caddy joins `edge` in place of `ingress`, because Let's
  Encrypt has to be reached; a compromised Caddy can then reach the internet,
  though still none of the database, Redis, MinIO or the egress proxy. The
  default, `NOCTORNAL_TLS_MODE=internal`, keeps it sealed.
* **`tls/ca/ca.key` is yours to keep off the host.** `internal_tls.py`
  writes it there to issue the certificates; while it stays, root on this host
  can mint a certificate for `minio`, `postgres` or `redis` that every service
  trusts.
* **No read-only root filesystem, and no memory or process limits, on the
  application services** (the analysis worker has both). The CA bundle and the Lab's child processes write to
  `/tmp`, and the limits need a sizing for your host. `/tmp` itself is a
  size-limited tmpfs on the API and the sample origin (Upload sizes, above), so
  what an upload can write there is bounded, and nothing else on the root
  filesystem is.
* **Two MinIO service-account secrets are still arguments** of
  `mc admin user svcacct add`, once, the first time each account is created
  (the `SAMPLE_` and `PRESERVE_` keys; the root credential and the database role
  passwords are not). Mount `/proc` with `hidepid=2` on the Docker host if it
  has other local accounts. The command's own output, which echoes the new
  secret key, is discarded, so the key is not in the `minio-init` container log.
* **The build context is the checkout, not an export of it.** `.dockerignore`
  and `.gitignore` keep out the secret files and their editor copies (Keys and
  files, above), but a file with a name no rule knows still reaches the image,
  except under `infra/production/`, which is left out whole apart from the
  templates and the compose file. Building from `git archive HEAD` removes
  that class, and needs the compose file's `context` pointed at the export,
  which this file does not do.
* **Images and tools that are not digest pinned.** The development stack
  (`infra/docker-compose.yml`) pins all six of its images by digest, as
  `compose.yml` does (2026-10-08), and so does the CI workflow, for its two
  service containers and every `docker run` step, each with the digest the
  compose files pin for that tag; its two actions (`actions/checkout`,
  `actions/setup-python`) are pinned to commits. The installers and CI install
  `pip` from `requirements-pip.txt`, by version and hash. The Dockerfile
  installs `gnupg` at one Debian version (`GNUPG_VERSION`), the version
  `docs/17` F34's attestation is about, and refuses a build whose gnupg or gpg
  is any other upload. Debian removes a superseded version from its archive,
  so a security update to gnupg fails the build, in CI's "Production image
  builds" job first, until the pin moves; move it with the base image's
  digest and build with `--pull`. The digest pinned for each
  tag, which CI's "Pinned images resolve" job asks its registry for on every
  push; the same job fails when the workflow pulls an image by tag, or when
  one tag carries two digests across the compose files, the Dockerfile and
  the workflow:

  | Image (tag) | Pinned in | Digest |
  |---|---|---|
  | `pgvector/pgvector:pg16` | development stack, `compose.yml`, CI | `sha256:ccc6e83d6e35e931dc7c5def2022729d5a6c370318d099181995567ff1fb4d6b` |
  | `redis:7-alpine` | development stack, `compose.yml`, CI | `sha256:858f009f9709ce576febc734aa78b8f6d624b82571f9ddb6bda4377c833b3499` |
  | `ghcr.io/dboudreau00/minio:RELEASE.2025-04-22T22-12-26Z` | development stack, `compose.yml`, CI | `sha256:3f97c5651cb6662b880c787a232b6b34fec8d8922e08d6617b25d241a21164bb` |
  | `ghcr.io/dboudreau00/mc:RELEASE.2025-08-13T08-35-41Z` | development stack, `compose.yml`, CI | `sha256:eb4ea9884b77704230e2423e9004d2fa738dc272876b9cc41a297d29443b8780` |
  | `axllent/mailpit:v1.31.0` | development stack, CI | `sha256:c96991d9bef73594c246d89ca81411d4e916f03e76a7d2d72fa2ab5dd3c9ce24` |
  | `caddy:2-alpine` | development stack, `compose.yml` | `sha256:5f5c8640aae01df9654968d946d8f1a56c497f1dd5c5cda4cf95ab7c14d58648` |

  A test holds this table to the three files, so moving a pin in the
  development file, in `compose.yml` or in the workflow without the table fails
  the suite. A tag moves on after it is pinned (`pg16` and `7-alpine` already
  name newer builds), and the pin stays on the build it was taken from until
  someone moves it in all three. Mailpit is a development mail sink and is not
  in the production stack.

---

## What you are NOT getting

* **No high availability.** One host. When it is down, the product is down,
  and there is no failover to anything.
* **No store other than MinIO shipped.** The bundled MinIO is optional
  (Your own object store), but no other store is shipped, tested in CI or
  supported beyond what docs/22 records as measured.
* **No backups.** The volumes are on one disk on this machine. The commands
  above are a manual procedure nothing runs for you, and nothing verifies a
  restore.
* **No audit of this deployment.** The application's own audit chain covers
  what analysts do inside it. Nothing here records who ran `docker compose`,
  edited `secrets.env` or read a volume.
* **No monitoring.** No metrics, no alerting, no log aggregation. The
  readiness register answers when you ask it and tells nobody otherwise,
  nothing anywhere reads its verdict on a schedule.
* **No secrets management.** `secrets.env` is a file on disk in plain text.
  There is no Vault, no KMS, and the TOTP key-encrypting key sits in it.
  Every container built from the application image, except the migrate job,
  the egress proxy and the analysis worker, receives the whole file.
  Postgres, Redis and MinIO do not: each reads a file of its own with what
  it needs (`postgres-init.env`, `redis.env`, `minio.env`). The analysis
  worker receives none of it.
  Caddy does not: it has `caddy.env`, with its three values. The schema
  owner's credential is the one thing kept out of it (`postgres-init.env`
  and `migrate.env`, each read by one service).
* **`docs/16` L1-L5 are unresolved.** Prohibited content in the sample
  store, stealer logs and third-party personal data at scale, persona
  operation and computer-misuse exposure, message content capture, and
  active capture of attacker infrastructure. Every one of them is a
  question for counsel, this file settles none of them, and a green
  readiness register does not either.
