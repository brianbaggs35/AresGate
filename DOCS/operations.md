# Operations

## Where the data is

Everything AresGate keeps is in one Docker volume, `aresgate-data`, mounted at `/data` in the
container (Docker names it `aresgate_aresgate-data`):

| Path in the volume | What it is |
| --- | --- |
| `postgres/` | The database |
| `secrets/secret.key` | The app secret key, made on first start. Only the API can read it |
| `certs/` | The self-signed certificate, when you haven't provided your own |

The `certs` and `acme` folders next to `docker-compose.yml` are on the computer, not in the
volume: `certs/` holds the certificate and key you use, and `acme/` what `make cert` needs to
renew them ([Certificates](#certificates)). `make backup` doesn't include either. A certificate from
`make cert` is made again by running it; keep a copy of one you brought yourself.

Deleting the volume (`docker volume rm`, or `docker compose down --volumes`) deletes all of it,
so back it up first. `make data` shows the volume and what uses it.

## Stopping and starting

Every setting you save, such as an integration's address and key or an AI provider and its key,
is in the database, and the keys are sealed with the app secret key (see [Backups](#backups)).
Both are in the data volume, so they last as long as the volume does.

| Command | What it does | Settings and data |
| --- | --- | --- |
| `make stop`, then `make start` | Stops the container, then starts the same one again | Kept; the container stays, so the volume stays in use |
| `make restart` | Restarts the container | Kept |
| `make down`, then `make up` or `make pull` | Removes the container, then makes a new one from the image | Kept in the volume |
| `docker compose down --volumes`, `docker volume rm` | Deletes the volume | **Deleted** |

Prefer `make stop` to `make down` when you only want AresGate off for a while. After `make down`
no container uses the volume, and Docker's clean-up tools can delete a volume that nothing uses:
`docker volume prune --all`, and the clean-up of unused volumes in Docker Desktop. Start AresGate
again (`make up`, or `make pull` for a release) before you clean up Docker.

### If your settings are gone after a start

- `make logs` shows how the start went. `using the database already in the data volume (made
  2026-10-22)` means AresGate found its data. `making a new database: the data volume has none`
  means it started on an empty volume: the first start does that, and so does any later one on
  a volume that is not the one you used before.
- `make data` shows the volume AresGate uses and when it was made. A volume made after you last
  saved anything was made again, and what was in the old one is only in a backup (see
  [Restoring](#restoring), which needs the old app secret key as well).
- More than one Docker on a computer keep separate volumes, for example Docker Desktop and a Docker
  installed inside WSL, or the contexts `docker context ls` shows. Run `make data` where you
  started AresGate before, and start it from the same place.

## Backups

```sh
make backup
```

writes a dump of the database to `backups/aresgate-<date>-<time>.dump` on this computer. Do it
before every update, and on a schedule (for example from cron).

AresGate encrypts the credentials it stores, and the authenticator-app keys, with the app secret
key. A database backup on its own can't be read without it, so keep a copy of the key somewhere
safe and **apart from the backups**:

```sh
make secret-key
```

### The app secret key

The container makes the key the first time it starts, and keeps it in the data volume. To use a
key from somewhere else, such as one you restored from a backup, give it to the container before
it starts. It must be at least 32 characters, and AresGate refuses to start with a shorter one,
saying so in `make logs`. Either:

- put it in `.env` as `ARESGATE_SECRET_KEY=<the key>`, or
- keep it in a file and put the file's path in `.env` as `ARESGATE_SECRET_KEY_FILE=<path in the
  container>`. This is how a Docker secret is used: save the key in a file next to
  `docker-compose.yml`, add a `docker-compose.override.yml` that mounts it, and point
  `ARESGATE_SECRET_KEY_FILE` at the mount.

  ```yaml
  services:
    aresgate:
      secrets:
        - aresgate_secret_key
  secrets:
    aresgate_secret_key:
      file: ./secret-key.txt
  ```

  with `ARESGATE_SECRET_KEY_FILE=/run/secrets/aresgate_secret_key` in `.env`. The file can be
  readable by you alone.

A key you supply is used instead of any the container made earlier, and the container makes none
of its own. `make secret-key` only shows a key the container made, so keep a copy of the one you
supplied. Either way the container hands the key only to the API, and takes `ARESGATE_SECRET_KEY`
out of the environment of everything else it runs. After changing `.env`, run `make up` (or `make pull`) again so the
container is created with the new setting: `make restart` keeps the old one.

Changing `.env` to a different key makes the credentials AresGate has stored, and the keys of
authenticator apps, unreadable, so only do it to bring back the key that encrypted them. To
change the key on purpose, use `make rotate-secret-key` instead, below. (If the key is lost for
good, [turn the second step off](#signing-in) and set it up again.)

### Changing the app secret key

Change the key now and then, and at once if you think someone has seen it:

```sh
make rotate-secret-key
```

This works when the container made the key. It makes a new one, seals everything AresGate
stores again with it (the credentials for your integrations and AI providers, and the keys of
authenticator apps), and replaces the key in the data volume, which AresGate starts using at
once. It is all one transaction, so if anything can't be opened with the current key the command
says which and changes nothing. Then run `make restart`, so that the logs blank out the new key
too, keep a copy of the new key apart from the backups (`make secret-key`), and take a new
backup, because **older backups need the older key**.

Two things to know:

- **Recovery codes end.** They are kept as hashes made with the key and can't be made again
  under a new one, so each account has to make new codes in Settings, on the Account page. Its
  authenticator app keeps working.
- **Do it when nobody is signing in.** For the moment between the data changing and the key file
  being replaced, a request that needs a sealed value can fail. Trying again works.

If you supplied the key in `.env` or as a Docker secret, the container can't change it for you,
so give the command the new key (at least 32 characters) on its standard input, then put the
same key in `.env` or the secret and run `make up` so that AresGate restarts with it. Until it
does, AresGate can't open what it stores.

```sh
docker compose exec -T -u aresgate -w /app/backend aresgate \
    python -m app.cli rotate-secret-key --new-key-file - < new-secret-key.txt
```

If a rotation is cut short, `secret.key.new` can be left beside the key in `secrets/`. If the
stored credentials still open with `secret.key`, the change never happened: delete the new file.
If they don't, move `secret.key.new` over `secret.key`. Either way the next rotation refuses to
run until the leftover file is gone.

### Restoring

Restore into a freshly started AresGate that nobody has used yet, running the same release as
the backup or a newer one:

1. Set the old server's key as `ARESGATE_SECRET_KEY` in `.env` (see
   [The app secret key](#the-app-secret-key)), then start AresGate (`make up` or `make pull`) on
   the new server and wait for `make ps` to say it's healthy.
2. Restore the database:

   ```sh
   docker compose exec -T -u aresgate aresgate \
     pg_restore -h /run/postgresql -d aresgate --clean --if-exists --no-owner \
     < backups/aresgate-<date>-<time>.dump
   ```

3. `make restart`, so the API starts from the restored data.

## Logs and health

- `make logs` follows the logs of everything in the container: nginx, the API and PostgreSQL.
- `make ps` shows whether the container is healthy. The health check goes through the whole path
  (nginx, TLS, the API and the database), so it also fails when the certificate has expired or
  is for the wrong name.
- `make shell` opens a shell in the container, and `make psql` a database shell.

The **Dashboard** (the first page you see) says what the network has been doing and whether any
of it needs you, as described [below](#the-dashboard). Once you're signed in, the **Status** page
in the menu says more about AresGate itself, and is the place to look first when something
seems wrong. It shows:

- **AresGate**: the version, the commit and time it was built from (set by `make up` and by the
  release workflow, and "Not recorded" where AresGate runs from source), and how long it has
  been running.
- **Software**: Python, nginx and PostgreSQL's versions, the database's size and connections,
  and the migration it is at next to the one this version expects. They differ while an update
  is half done, or when an older image is started on newer data, and the page says so.
- **Certificate**: the one nginx shows browsers for your server name, who issued it and how many
  days it has left. It warns from 14 days before the end.
- **Container**: the CPUs it may use, the load, how much of its memory limit (or the computer's
  memory, where there is no limit) and of the data disk is in use, and whether its clock agrees
  with the computer you are browsing from. A clock that is a minute or more off is flagged,
  since sign-ins and certificates depend on time.
- **Integrations**: each one as working, having a problem (with the last error), not yet
  tested or off, and when it last worked.
- **Collectors**: the worker and each job it runs ([below](#the-collector-worker)), with the same
  states, and the reason when one fails. A job whose integration is already listed with a
  problem isn't listed again at the top of the page.

The **For a bug report** card has the same facts as plain text and a **Copy** button. It has
versions, sizes, states and times, and never an address, a name or a secret: URLs, IP addresses
and host names in what an integration reported are replaced. Paste it into an issue when you
[report a problem](../CONTRIBUTING.md), after a look to be sure it holds nothing you'd rather
keep private.

The same facts are available to a signed-in client as `GET /api/status`, and `/api/system` has
the version, how long AresGate has been running and PostgreSQL's version.

### The collector worker

Reading from the integrations on a schedule is done by the worker, a program of its own in the
container (`docker/start-worker.sh`, started by supervisord next to the API). Keeping it apart
means a slow or unreachable integration, or a bug in one collector, can't slow down or take down
the web app. They share the database and nothing else.

- **What it does.** For each connected integration it runs the jobs that apply to it. Today
  those are a connection check every five minutes, which does what **Test connection** does and
  keeps the integration's status and the services found on it up to date, and, on OPNsense,
  the firewall log every 30 seconds and, if Suricata is installed, its alerts every minute
  ([below](#stored-events)). A service that testing the connection found isn't installed has no
  jobs. The worker also files what the collectors stored into [incidents](#incidents) every 30
  seconds. A job that fails is
  tried again after 30 seconds, then 1 minute, then 2, and so on, but never later than its normal
  interval, and it's stopped if it takes too long. Connecting an integration starts its jobs
  within seconds, saving its settings again runs them straight away, and disconnecting it stops
  them. At most four jobs run at the same time.
- **What it asks.** Every request goes through the same client as the settings pages, so the
  same rules apply (only addresses on your home network, the certificate settings you chose,
  no redirects followed) and each request is in the integration's API log. It opens nothing for
  the network to connect to: it only makes requests.
- **Where to look.** An integration's page has a **Collection** card with each job's state,
  when it last ran and how long it took, when it runs next and why it failed. The Status page
  lists the worker and the jobs. A worker that hasn't reported in for a minute is shown as a
  problem; it reports every 15 seconds. `make logs` shows what it logs, as the API does.
- **Pausing it.** Set `ARESGATE_COLLECTORS_ENABLED=false` in `.env`, then `make up` or
  `make restart`. The worker keeps running and reporting in, and does nothing else, and the
  Status page says collecting is off. The jobs' history is kept, and shown again when it's
  turned back on.
- **Restarting.** The worker starts after the migrations are done, and supervisord restarts it
  if it stops. If it keeps failing, the container stops, as it does for the API.

### Stored events

What the collectors read from the integrations (a firewall block, an alert, a failed login) is
kept as events, in one shape whatever program reported them: when it happened, which integration
and connection, what kind it is, how serious, the addresses and ports, the rule that fired, a
one-line summary, the port it came in on when the program says (`igc0`), and the program's own
record of it. Reading the same thing twice, which overlapping requests do, stores it once. So far
the collectors that store events are OPNsense's
[firewall log](integrations.md#the-firewall-log) and
[Suricata alerts](integrations.md#suricata-alerts), CrowdSec's [bans](integrations.md#bans) (and
the [bans and alerts](integrations.md#crowdsec-on-opnsense) of its OPNsense plugin), Wazuh's
[alerts](integrations.md#alerts) and [silent agents](integrations.md#agents), and ntopng's
[flow and host alerts](integrations.md#flow-alerts-and-host-alerts); the others come with the
integrations.

- **How long they're kept.** 30 days. Change that for everything with
  `ARESGATE_EVENT_RETENTION_DAYS` (1 to 3650) in `.env`, then `make up` or `make restart`. An
  integration can keep them for longer or shorter than that, which suits a busy firewall log and
  a quiet alert log. **Settings**, then **Data**, shows each integration's setting, how many
  events it has and when the oldest happened, and **Change** sets it, asking first if that
  removes events already stored. The same is `PUT /api/events/storage/opnsense` with
  `{"days": 7}` (or `{"days": null}` to go back to the default) and `GET /api/events/storage`
  when signed in. Each change is in the audit log.
- **How they go.** Events are stored in a table for each week, so the oldest leave by dropping a
  table, which is instant and gives the disk back. The API removes what's past its retention
  period when it starts and every six hours after that, as it does for the audit log: a week
  that ended before even the longest period began is dropped whole, and what's left is deleted
  by integration and time. Shortening a period takes effect at the next clean-up, and an event
  that is already older than its integration keeps events isn't stored in the first place.
- **What's in them.** An event keeps the program's own record, up to 64 KiB (a larger one is
  replaced by its size), so it may hold addresses, host names and user names from your network.
  It stays in the database and in its backups ([Backups](#backups)), and goes with the
  integration's retention period. [The Logs page](#the-logs-page) shows it.
- **If the clock is wrong.** An event dated more than five minutes ahead of AresGate's clock is
  stored as of now, so a wrong clock on another machine can't make a table for next year.

### Stored metrics

The numbers the collectors measure (a firewall's load, the traffic through an interface) are kept
as samples: one number, read from one connection at one moment, under the name of what it
measures (`system.load_1m`) and the labels that tell it apart from the same thing measured
elsewhere (`interface: igc0`). Reading the same moment twice stores it once, and a reading that
isn't a number is left out. So far the collectors that store metrics are OPNsense's
[health, traffic and gateways](integrations.md#health-traffic-and-gateways), how many bans
[CrowdSec](integrations.md#bans) has in force, how many of Wazuh's
[agents](integrations.md#agents) are in each state, and ntopng's
[hosts](integrations.md#hosts-and-the-devices-among-them) and
[interface](integrations.md#the-interfaces-traffic); the others come with the integrations.

- **How long they're kept.** 30 days. Change that for everything with
  `ARESGATE_METRIC_RETENTION_DAYS` (1 to 3650) in `.env`, then `make up` or `make restart`. An
  integration can keep them for longer or shorter, apart from how long it keeps its events:
  the **Measurements** card on the **Data** page in Settings shows and sets it, or, signed in,
  `PUT /api/metrics/storage/opnsense` with `{"days": 90}` (or `{"days": null}` to go back to the
  default) sets it, and `GET /api/metrics/storage` shows each integration's setting, how many
  samples it has and when the oldest was read. Each change is in the audit log.
- **How much room they take.** About 100 bytes a reading, with its indexes. A firewall with two
  interfaces and one gateway gives about 28 readings a minute, which is about 130 MB over the
  default 30 days. Each interface adds seven readings a minute and each gateway four.
- **How they go.** Samples are stored in a table for each week, and leave the way events do: the
  API removes what's past its retention period when it starts and every six hours after that,
  dropping a week that ended before even the longest period began and deleting the rest by
  integration and time. A measured thing that has no samples left is forgotten with them.
  Shortening a period takes effect at the next clean-up.
- **If the clock is wrong.** A sample dated more than five minutes ahead of AresGate's clock is
  stored as of now.

### Retention and the size of the database

**Settings**, then **Retention**, is one place to say how long AresGate keeps what it collects and
how big its database may get. It starts switched off, and while it is off nothing changes: each
kind of data is kept for the time of its own setting (30 days for events, measurements, the API
log and the alert log, 90 for the record of AI requests, and 365 for the activity log), and the
page lists them. Switch **Manage how long data is kept** on to use what you choose instead:

- **Keep it for a number of days** (1 to 3650, 30 by default) sets one time for events,
  measurements, the API log, the record of AI requests and the log of alerts sent, and the answers
  kept from threat intelligence: the services' answers about addresses, domains and web addresses
  and NVD's answers about CVEs (an answer goes once it was last asked for longer ago than this).
  What you ruled safe or suspicious is never removed, and what Fingerbank made of a device goes
  with the device, not with its age. An integration that you gave its own time
  on the **Data** page keeps that time. The activity log, which is the
  record of what was done in AresGate, keeps its own period (`ARESGATE_AUDIT_RETENTION_DAYS`).
- **Keep everything forever** deletes nothing because of its age or the size of the database, the
  activity log included, and stores events and measurements however old they are. The database
  takes more room the longer AresGate runs, so keep an eye on the disk.
- **Limit the size of the database** (1 gigabyte or more, off by default) keeps the database under
  that size. Every fifteen minutes AresGate measures it, and when it is over the limit it drops
  the oldest week of events or measurements, a whole table at a time, which gives the disk back at
  once, until it is under 95% of the limit. Storing is never refused because of the limit, so
  nothing that arrives is lost to it. The week being collected is never dropped, and nothing else
  is deleted: if only that week is left and the database is still over (the limit is smaller than a
  week of data and everything else AresGate keeps), the page says so and the limit has to be
  raised. The incidents, devices, verdicts and settings are not touched.

A clean-up of what is past its time still happens when the API starts and every six hours, and
shortening the time takes effect at the next one. All of it is safe to repeat: the same weeks are
never dropped twice, and a clean-up that fails (the database was restarting, say) is logged and
tried again at the next. Each change of these settings is in the audit log. The same settings are `GET` and `PUT` at
`/api/retention-settings`, which is how the AI analyst and scripts can read them.

### Stored devices

The devices the collectors see on the network are kept in two tables: `devices`, with one row
for each hardware (MAC) address, and `device_addresses`, with a row for each IP address a device
has had. A device has the host name and the maker of its network card that were last told, and
when it was first and last seen; an address has the same two times. A device that was seen again
is updated, not added, and an address that changed hands is in the rows of both devices, the
one seen with it last having it now. The collectors that fill them are OPNsense's
[ARP table and DHCP leases](integrations.md#devices) and ntopng's
[hosts](integrations.md#hosts-and-the-devices-among-them). Two more tables say who listed them:
`device_sources` has a row for each device and each program and way that has listed it (with the
first and last time), and `host_listings` has a row for each machine a program lists without a
hardware address, such as a Wazuh [agent](integrations.md#agents). The Assets page reads all of
them.

- **What the owner said they are.** `asset_profiles` has a row for each asset the owner classified,
  by the asset's key (`device-N` or `host-N`, which is how the Assets page names it): its kind
  (router, firewall, camera and so on), what it is for (up to 200 characters, optional) and when it
  was said. It is the owner's word, so it is kept until they take it back, and it is the one thing
  about a device that no program can overwrite. The analyst is told it in the words "which the owner
  says is a camera (watches the front door)", with the purpose passed through the same redaction as
  any free text.
- **How long they're kept.** Until you remove them: there is no retention period for devices yet.
  The machines of `host_listings` are the exception: a program that lists everything it has
  forgets the ones that are gone, so an agent you remove from Wazuh leaves the page.
- **How much room they take.** A few hundred bytes for each device and address, so a home network
  of a hundred devices is a few tens of kilobytes. A device that changes its hardware address
  often is a new device each time, which adds up very slowly.
- **How they're written.** Every run updates the devices it lists, once a minute for the ARP
  table, so the tables are small but see a steady trickle of updates.

### Incidents

An incident is the alerts and bans that belong together, whichever integration reported them:
Suricata's alert, Wazuh's log line and CrowdSec's ban of one address are one incident, not three
rows in three places. It says how serious that is, how sure AresGate is that it is a real attack
and why, and lists the signals in the order they happened. The worker files them (see
[the collector worker](#the-collector-worker)); nothing here needs an AI provider.

- **What counts as a signal.** An alert, or a ban, of low severity or more. The firewall's blocks
  don't: the internet knocks all day and a block says the firewall worked. Instead an incident
  says how many times the firewall turned its address away around then. Alerts of no importance
  (info) and agents going offline aren't signals either.
- **Which incident a signal joins.** The one about the same *subject* that is still going. The
  subject is the address the signal is about: where one end is outside your network and the
  other isn't, the outside one, whichever way the traffic went, so an attack coming in and a
  device calling out to the same address are one incident. Where both are inside, or both
  outside, it is the source. A signal that names no address (such as a log line from a
  host) is about the rule that raised it. Addresses that say nothing, such as `0.0.0.0`,
  loopback, multicast and broadcast, are ignored. An incident has been going until it has been
  quiet for 6 hours (4 for a scan); after that, the next signal about the subject starts another,
  so a scan on Monday and another on Friday are two.
- **A bot that keeps coming back is one incident.** A scan or a brute force (read from the
  signature and the words of the signal, since every program words them its own way) is also
  grouped with the neighbouring addresses of the same block, a /24 for IPv4 and a /64 for IPv6,
  doing the same thing, because botnets rent addresses next to each other: one actor spread over
  five addresses is one incident, not five. An incident never runs for more than 24 hours, so the
  same bot a day later is another incident, however steady it is. Inside an incident a quiet of a
  quarter of an hour or more ends one *wave* and the next signal starts another; the incident
  says how many waves there were, which ports they touched (as far as the first 1000) and why its
  signals are one incident, in plain words (`grouping`), so you can see it and disagree. Private
  addresses are never grouped with their neighbours: those are your own devices and say nothing
  about an actor. Incidents filed before this was known are merged when a new signal touches
  them, if they have the same status; one you resolved, dismissed or are investigating is yours
  to say and stays as it is.
- **How serious.** As serious as its most serious signal.
- **How sure.** Confidence is 0 to 100 and is a sum of reasons, each with its points and a
  sentence, which the incident keeps so that you can see why and disagree:

  | Reason | Points |
  | --- | --- |
  | The most serious signal's severity: info 0, low 10, medium 25, high 40, critical 55 | 0 to 55 |
  | Each other program that saw it, up to two more | 15 each |
  | It set off at least 5 signals, or at least 20 | 10, or 20 |
  | A program banned the address | 20 |
  | At least 3 other addresses are involved | 10 |

  It is capped at 100 and called **low** below 35, **medium** from 35 and **high** from 65.
  One program's single medium alert is therefore low; the same alert seen by a second program
  and followed by a ban is high. The points are a judgement, written in one place
  (`backend/app/incidents/rules.py`) so that they can be argued with. [Your verdicts](#verdicts)
  come before all of it.
- **What you can say about it.** An incident is *open*, *investigating*, *resolved* or
  *dismissed*, which you set with `PATCH /api/incidents/{id}` (each change is in the
  [activity log](security.md)). A resolved incident is over: a later signal about the same
  subject starts a new one. An investigating or dismissed one keeps taking signals and keeps its
  status.
- **Where to read them.** `GET /api/incidents` lists them, newest activity first, and can be
  narrowed by `status` (repeat it for several), `min_severity`, `min_confidence`, `address`,
  `verdict` (repeat it; `none` is the ones you have said nothing of) and `since`; `order=priority`
  lists the most serious and surest first instead. The answer's
  `counts` follow the `verdict` filter, and `quieted` says how many more incidents (not
  suspicious or low priority throughout) the other filters would have listed.
  Each incident says its `activities` (`scan`, `brute_force`), `waves`, `port_count` (with
  `ports_capped` when there were more than are kept) and `neighbours`, the other addresses of its
  block that were grouped into it. `GET /api/incidents/{id}` has the reasons, the `grouping`
  lines and `ports`, the timeline, the devices on your network behind its addresses and the
  firewall's blocks. [The Incidents pages](#the-incidents-pages)
  show them.
- **Changing many.** `POST /api/incidents/bulk` takes the incidents as `ids` (up to 1000) or as
  `matching`, the same choices the list takes (`status`, `verdict`, `min_severity`,
  `min_confidence`, `address`, `since`, `q`, `tz`), and one change: a `status`, or a `verdict` with
  an optional `note`. With `"preview": true` it changes nothing and says what it would. It makes
  the change to all or to none, files one entry in the [activity log](security.md) with the ids,
  and answers with `incidents` and `signals` (what it was asked of), `changed`, `skipped` and
  `verdicts`, and `undo`: send that to `POST /api/incidents/bulk/undo` to put the statuses back
  and take the verdicts it made back, or change them to what they said before.
- **When they appear.** A run every 30 seconds files the signals that were stored at least 30
  seconds ago, so a new attack is an incident within about a minute of its first alert. The first
  run looks back 24 hours. Signals the collectors stored out of order are filed in the order
  they happened.
- **How much room they take.** A few hundred bytes for an incident and about 300 for each
  signal, which is copied so that the timeline outlives the event. An incident lists at most its
  first 1000 signals and names at most 50 addresses; it goes on counting and updating its
  severity beyond that. A home network is a few incidents a day.
- **How long they're kept.** Until you remove them: there is no retention period for incidents
  yet.
- **Pausing it.** Turning collecting off (`ARESGATE_COLLECTORS_ENABLED=false`) pauses filing too:
  nothing new is stored, so there is nothing to file.

### Learned baselines

AresGate learns what is normal on your network from what it has already stored, and files what is
not as alerts the incident engine can correlate. It uses a few plain statistics that can be
explained in a sentence: no AI provider is involved, nothing is sent anywhere and it costs no
tokens. A run every 5 minutes learns and checks, in the worker. Each deviation is an alert from
*Learned baselines* with a low severity (a medium one when it is far beyond normal) and a confidence
in its record, so on its own it never needs you; it matters when something else agrees with it.

- **Traffic.** What each interface carries in an hour of the day is learned from the last four
  weeks (the median, and how far the hours stray from it, a weekday apart from a weekend day once
  there are eight of each). An hour that carried more than six spreads above the median, three
  times the median and at least 50 MB is a deviation: *Interface igc0 received 3.0 GB between
  11:00 and 12:00 UTC on Monday, 15 times the 200.0 MB that is usual for that hour.* It needs a
  week or two of the firewall's interface counters before it can say anything.
- **Places a device talks to.** Each connection a program saw from a device on your network to the
  internet teaches a device where it goes (a /24 or a /64, and the port). Once a device has been
  watched for a week and is known to talk to at least 20 places, reaching a place it never has is
  a deviation, and reaching 10 at once is a more serious one. What happened more than an hour ago
  only teaches, so turning this on does not alarm for the past. Places not visited for 90 days are
  forgotten, unless you called them expected.
- **Correcting it.** The Baselines page shows what is learned (see [Baselines](ui.md#baselines)).
  A place can be called *expected* (even one a device has not been to), so it never counts as new,
  or *forgotten*, so that its next visit does. Both are in the activity log.
- **New devices.** The devices there are when this first runs are normal. A device that appears
  after that is a deviation once the network has had at least 3 devices for a week; on a new
  install every device is new, and saying so would be no use.
- **Your verdicts apply.** A deviation is an alert like any other, so *not suspicious* or *low
  priority* on one stops it filing again, and a place that has been flagged once is learned.
- **Pausing it.** `ARESGATE_BASELINES_ENABLED=false` stops learning and filing, and keeps what was
  learned. Turning collecting off pauses it too.

### What was done about an incident

Every incident says what became of its address, from events AresGate already has, so it asks
nothing of any program and works the same whether or not you can reach them. It says *seen* and
not *done*: a ban made where AresGate cannot see it is not counted.

- **A ban** is a decision CrowdSec reported (the *Bans* collector reads them every minute) about
  one of the incident's addresses while it was going on. Only a ban that was meant counts: a
  simulated one (CrowdSec's simulation mode) or another remedy, such as a captcha, is listed but
  is no response. CrowdSec says how long is left of a ban when it is read, as a Go duration such
  as `3h59m12s`; AresGate adds it to the minute it first read the ban to say when it runs out,
  so a ban is dated by when AresGate first saw it, which may be a little after CrowdSec made it.
  A ban whose time is not understood is taken to hold, and says so.
- **Blocked** means the firewall turned the address away (a blocked packet in the firewall log)
  or Suricata stopped an alert from it (`alert_action` of `blocked`) in the hour either side of
  the incident, or for as long as a ban ran if that is later, since the firewall's blocks are no
  part of an incident and so do not lengthen it. *Still trying* counts the blocks after the
  first ban.
- **The state** is *Banned* while a ban holds on every address the incident came from (a block
  of neighbouring addresses doing the same thing is one incident, so a ban of only some is
  *Partly banned*), *Ban ended* once they ran out, *Blocked* when only the firewall or Suricata
  turned it away, and *No response yet* otherwise. A ban whose decision has since passed out of
  the event retention still shows as banned, with a note that its details are gone.
- **What cannot be told** is listed with the incident: CrowdSec or OPNsense not being connected
  (no connection saved on their pages), and that a ban is dated by when AresGate read it.
- **Where to read it.** `response` on every incident of `GET /api/incidents` and
  `GET /api/incidents/{id}`: `state`, `label`, the `bans` (address, kind, scenario, origin,
  `seen_at`, `ends_at`, `simulated`, `in_force`), `blocked`, `blocked_since_ban`,
  `last_blocked_at`, `dropped` and `unknown`. `blocked` on the incident is the same count.
  Wazuh's active responses are not read yet, nor does AresGate ban or block anything itself.
- **The Incident Response page.** Under *Incidents* in the menu, it answers one question: of the
  incidents of the last 24 hours, 7 days or 30 days, which still wait for a response? An incident
  counts if it is of medium severity or higher, and you have not called it not suspicious or low
  priority, nor dismissed it. Each is in the first group that is true:
  - **Needs a response** is an incident that is open or being looked at and that nothing stops:
    no ban and nothing turned it away; or only some of the addresses it came from are banned; or
    it came back after its ban ended.
  - **Banned** is one whose ban holds (or, for a resolved incident, held for part of it).
  - **Turned away** is one the firewall or Suricata turned away and nothing banned.
  - **Ban ended** is one whose ban ran out with nothing seen since.
  - **Closed without a response** is a resolved one nothing was done about, which is fine.
  - **Nothing to block** is one that names no address, only an alert.

  It says what it cannot see when CrowdSec or OPNsense is not connected, since then "needs a
  response" may only mean that nobody can tell. It lists at most the 200 most serious incidents
  and says how many there were in all. `GET /api/incident-response?days=7` (1 to 30) gives the
  same: `groups` in the order above, each with its `items` (the incident, its `state`, `why` when
  it needs a response, `banned_now`, `attackers`, `ban_ends_at`, `blocked` and `dropped`), the
  `total` and `shown`, and whether `crowdsec_connected` and `opnsense_connected`. It only reads.

### Verdicts

You decide what is worth your attention, and AresGate remembers. A **verdict** says that the
signals that match something are *not suspicious*, *low priority* or *a real threat*. It is kept
as a rule that is applied to every signal that follows, and to the incidents that are not over
when you give it, so what you said once holds from then on.

- **What a verdict is about.** An address, a program (such as `wazuh`), a signature, or any
  mix of them: a signal has to match everything the verdict names. An address matches the
  address a signal is *about* (see [incidents](#incidents)) or came from, and not where it was
  going: calling your NAS fine does not excuse an attack on it, only what it does itself. A
  verdict has to name at least one of the three.
- **Not suspicious and low priority** keep a signal from ever raising an alarm. It is still
  listed in the incident's timeline and still counted in its signals, but it adds nothing to the
  incident's severity, programs, addresses, ban or confidence, and an incident made only of such
  signals is sure of nothing (confidence 0) and says why. The two differ in what they mean to
  you, which is kept: *not suspicious* is "this is normal here", *low priority* is "this is real
  but I don't care".
- **A real threat** makes an incident as sure as can be, 100, with the reason, whatever else it
  holds and however low the signal was rated.
- **Where you give one.** On a card in the incident list, three buttons give a verdict about the
  incident's address (or its first alert, where it has no address) in one press, with *Undo*
  for ten seconds. On an incident's page, *Your verdict* says what your verdicts make of
  it, lists the ones that apply (each with *Take back*) and gives a new one: choose what it is
  about (the incident's address, one of its alerts from any address, or one of its alerts from
  that address), perhaps say why, and press *Not suspicious*, *Low priority* or *Real threat*.
  **Settings > Verdicts** lists every verdict with what it is about, why, how many signals it has
  been applied to and when you gave it, and lets you change the verdict and the reason or take it
  back (it asks first, and says how many signals will be judged again).
- **Several at once.** Every card in the incident list has a box, and the row above the list
  picks the whole page. Shift and a second box pick the range between them. With some picked, the
  row holds *Status* (start investigating, resolve, dismiss or reopen) and the three verdicts.
  Fewer than 10 incidents given a new status are changed at once, with *Undo* for 15 seconds. Any
  larger change, any change to everything that matches the list's search and filters (*Select all
  143 that match*), and any verdict, is first looked over: the API says how many incidents and
  signals it touches and how many it would change, and a verdict, which holds for everything
  about an address or alert and so can change incidents you did not pick, says so and can say
  why. A verdict is one for each address (or alert, where an incident names no address), however
  many incidents are about it; an incident that names neither is left out and counted. Escape lets
  go of the picked ones.
- **When rules disagree**, the one that names more wins, so a verdict on one signature from one
  program beats a verdict on the address it came from; and of the same weight, the stronger
  verdict (threat, then low priority, then not suspicious), since you said so about at least
  that much.
- **Changing your mind.** Giving the same verdict again of the same thing changes it, changing
  or taking it back is applied at once to the incidents that are open, investigating or
  dismissed, and each is in the [activity log](security.md). A resolved incident is history and
  keeps what was said at the time. An incident with more than 1000 signals is judged by the
  1000 it lists.
- **The API.** `GET /api/verdicts` lists them with how many signals each has been applied to
  and when the last was; `POST` gives one (201, or 200 if it changes one that was there, and
  `replaced` says what that one said),
  `PATCH /api/verdicts/{id}` changes the verdict or the note, and `DELETE` takes it back. Each
  incident and signal says what the verdicts said of it.
- **Training.** The verdicts are what AresGate learns from: the baselines of what is normal on
  your network and the AI analyst will read them as examples of what you do and don't want to
  hear about.

### Reading the logs

The API writes one JSON object per line: the `time`, the `level`, the `logger`, the `message`,
the `request_id` of the request it was serving, and anything else that was logged with it. Every
request gets one `aresgate.request` line with its `method`, `path`, `status` and `duration_ms`.
The query string is left out of it, since it can carry things that shouldn't be kept.

nginx gives each request an ID too, and writes it at the end of its own access line, so one
request can be followed from nginx into the API:

```sh
make logs | grep 3f9c1e0d5b7a4c68a2e1d4f60b9a7c35
```

The ID is also sent back in the `X-Request-ID` header, so a failed request in the browser's
network tools tells you what to look for. nginx replaces any `X-Request-ID` a client sends, so
the ID is always one AresGate made.

Set these in `.env` (see `.env.example`):

| Variable | Default | What it does |
| --- | --- | --- |
| `ARESGATE_LOG_FORMAT` | `json` | `json`, or `text` for plain lines that are easier to read |
| `ARESGATE_LOG_LEVEL` | `info` | `debug`, `info`, `warning` or `error` |
| `ARESGATE_KEEP_PACKETS` | `true` | Whether the start of the packet that set a Suricata alert off (the first 128 bytes and 400 characters of its text) is kept, to show what was sent (see [Threats](threats.md#how-it-travelled-and-what-it-was)). A packet that looks like it carries a password, a token or a key is never kept. Set `false` to keep no part of a packet |
| `ARESGATE_REVERSE_DNS` | `true` | Whether AresGate asks the machine's resolver what an address on the internet is called, to name it on incidents (see [Threats](threats.md#how-it-travelled-and-what-it-was)). It asks only about addresses on the internet and keeps answers for a week. Set `false` to never ask |

Secrets are blanked out before anything is written (see
[Security](security.md#how-it-is-hardened-today)). That is a safety net: if you find one in a log,
please [report it](../SECURITY.md).

### Noise filters

Verdicts are how you tell AresGate things one at a time. **Settings > Noise filters** narrows
what it asks about without a verdict from you, in five ways, and says what each would do before
you keep it.

- **How sure before it asks you.** The confidence an incident has to reach to *need you*, from 1
  to 100 (35, medium confidence, until you change it; 65 and up is *high*). The dashboard's
  sentence, its Needs you lane and its counts of what was filtered out all go by it, and so will
  whatever later decides what is worth a message (`filters.load(db).confidence_floor`, with
  `app/incidents/attention.py` taking it as `floor`).
- **What each program has to be worth.** For each program, the lowest severity that counts:
  everything it reports (the default, which for the engine means low and up), medium and up, high
  and up, or critical only. Programs are listed once they have reported an alert in the last week,
  with how many by severity, so you can see what a floor would set aside. A program that reports
  mostly low alerts and the occasional high one is the case this is for.
- **Inside your network.** Set aside alerts whose source and destination are both addresses that
  can only be on a network of yours: private (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16), shared
  (100.64.0.0/10), link-local and unique local (fc00::/7, fe80::/10). It is off by default,
  because a device attacking another one is sometimes the very thing to hear about.
- **How long a scan or a brute force may pause.** Scans and brute force are grouped by the address
  they come from and the block around it (see the incidents section). A quiet of less than this
  is still one incident, up to a day: 4 hours for a scan and 6 hours for a brute force, from 1 to
  24 hours each, until you change them. It applies to the signals that arrive after you save it,
  so the incidents already made keep their grouping.
- **How few low alerts are too few to ask about.** An incident made of one program's low-severity
  alerts is set aside until it has as many as you choose, from 1 to 10. One, the default, is no
  minimum. So a lone low alert is never asked about, while three of them are. A verdict of yours,
  or another program that reports the same thing, always counts at once. A signal set aside this
  way is marked *too few to ask about* in its incident's timeline.

A signal that a filter sets aside is a **signal set aside**, which works like one a verdict
leaves out: it is kept in the incident's timeline (with a chip saying which filter did it),
counted in the incident's signals, and adds nothing to its severity, programs, addresses, ban or
confidence. An incident made only of such signals is sure of nothing (confidence 0) and says why
in its reasons. Three rules keep it honest:

- **Your verdicts come first.** A signal a verdict is about is judged by the verdict (even a real
  threat that a filter would have set aside), and is not also marked as filtered.
- **A ban is never set aside**, whatever the filters say: it is a program's decision that
  something was an attack.
- **Nothing is deleted.** Changing a filter judges the signals of the incidents that are going on
  again, at once, so what they say and what the dashboard counts follow it; taking a filter off
  brings every signal back. An incident that is resolved is history and keeps what was said at
  the time.

*What this changes*, at the foot of the page, asks the server (`POST /api/noise-filters/preview`)
what the settings as they are on the page would do: the incidents that need you, those filtered
out and the alerts set aside, now and then. It judges the incidents that are going on as the
settings would, counts, and rolls it back, so the figures are what saving does (a test holds the
two to agreeing) and nothing is kept until you press *Save*. Each change is a record in Settings
> Activity with what it was and what it became.

### Threats

Noise filters set what AresGate asks about. **Threats** (in the menu, and **Settings > Threat
detection**) is how it decides what is a real attack. Every incident that is going on is a
*threat*, a *suspect* or *background*, an alert two programs both reported counts once, the same
alert again and again counts once for each stretch of time, and the AI judges a whole *kind* of
incident in one cached request instead of every incident. [Threats](threats.md) has the rules, what
the AI does and what it costs, the settings and the API.

## The dashboard

The first page of the web app, for the last 24 hours or the last 7 days (the buttons at the top
right), each compared with the same length of time before it. From the top:

- **A sentence on whether anything needs you.** It goes by the *incidents* going on in that time
  and not by how many alerts there were, because a busy network files thousands of alerts into a
  few incidents and most of those are not worth waking anyone for. An incident **needs you** when
  it is still open or being investigated, you have not called it not suspicious or low priority,
  and AresGate is at least as sure of it as the floor (medium confidence, 35 out of 100). *Needs
  your attention* is for the ones it is highly confident of (65 and up), *Worth a look* for the
  ones that need you but are not that sure, and *All quiet* otherwise, with how many alerts there
  were and that none of them needs you. It never says quiet while collectors are failing or the
  worker has stopped, because a network nobody is watching is quiet too: it says *Some sources
  aren't reporting* and links to the Status page. With nothing connected at all it asks you to
  connect an integration.
- **What was filtered out.** Under the sentence, one line counts the incidents: how many there were,
  how many need you and how many were filtered out, with a link for each reason (**not sure
  enough**, **called not suspicious or low priority**, **already handled**) that opens the
  Incidents page on exactly those. Every incident is in one reason or in *needs you*, in that
  order: handled first, then your verdicts, then confidence. Nothing is hidden for good, and the
  **Needs you** lane below lists the same incidents the sentence counted, so the two always agree.
  They are `attention` in the dashboard's answer (`app/dashboard.attention`); the rule itself is
  `standing` in `app/incidents/attention.py`, so the analyst's tools and notifications can ask the
  same question.
- **Four numbers**: alerts, connections the firewall refused, devices first seen in that time
  (out of all it knows), and how the collectors are doing. The first two show how they changed
  and a small line of how they went through the day or week. The alerts number is colored by what
  needs you (red for a confident incident, amber for one that is worth a look, green for none) and
  not by the worst alert there was.
- **Network traffic** of one OPNsense interface (the busiest first, the others in a menu), in
  bits a second received and sent. It is worked out from the bytes the firewall counts, over
  15 minutes (or an hour for the week). Where the firewall wasn't read, or restarted and began
  counting again, the line has a gap rather than a made-up speed. Above it are flags for the
  incidents that began in that time and were medium or worse (up to twelve, the most serious and
  surest first; not dismissed, and not ones your verdicts make unworthy of a look), each linking
  to the incident, so a spike can be read against what was going on. Flags too close together
  become one with a count. They are `marks` in the dashboard's answer.
- **Alerts by severity** for each hour (or six hours), the **addresses refused most**, and the
  **latest alerts** with who reported each. Every chart can be shown as a table.
- **What is making the noise.** Where the alerts come from: the program that reported most of
  them, how many of its alerts were high or critical and how many (of all) were between two
  addresses on your own network (private, shared, link-local and unique-local ranges), then the
  six alerts that were reported most often, each with how many times and what share, the worst
  severity, from how many addresses to how many, and when. A page full of "serious alerts" is
  usually one or two chatty rules, and this shows which. **Quiet this** gives a *low priority*
  [verdict](#verdicts) for that alert from that program, whichever address it comes from, with
  an *Undo* for ten seconds (and it stays in Settings > Verdicts to take back); **See in logs**
  opens the Logs page on it. They are `noise` in the dashboard's answer.

The page asks again every 30 seconds while it is open and in view, and when you come back to its
tab after longer than that. If a refresh fails it keeps what it has and says so. The numbers
come from `GET /api/dashboard?window=24h` (or `7d`), for someone signed in.

## Exporting a list and keeping views

The Incidents, Alerts (the delivery log), Devices and Assets pages share one toolbar, `ListToolbar`
(a computer shows an **Export** and a **Views** button, a phone one **Options** menu that holds
both).

- **Export.** Saves **everything the filters show, in the order they show it**, not only the page
  that is loaded, as a CSV file (for a spreadsheet) or a JSON file, up to 10,000 rows. The columns
  are named in words (*First seen*, *Connections it made*), a time is written in the time zone of
  the browser that asked (with its offset, so it reads the same anywhere), and any text a
  spreadsheet would read as a formula (a cell starting with `=`, `+`, `-`, `@`, a tab or a
  return) is quoted with a leading `'`, since what is in these lists was written by whoever the
  programs heard from. A search the page's own list cannot read is refused before a file is begun
  (422). Each download is one entry in the [activity log](security.md), `list.exported`, which
  says which list, the format, the search and the limit and never the rows (the logs page's own
  download is the same, with `list` set to `logs`). The files are
  `GET /api/incidents/export`, `GET /api/alerts/deliveries/export`, `GET /api/devices/export` and
  `GET /api/assets/export`; each takes `format=csv|json`, `tz`, and what its list takes to narrow
  it, such as `status`, `q`, `scope` or `state`.
- **Views.** *Save this view* keeps the filters and order of the page (its address's query) under
  a name, for your account: up to 20 for each page, and saving under a name that is there says
  **Replace** and changes that view. *Views* lists them, a tap sets the page's filters to the
  view's, and the star makes the page open on it when it is opened with nothing set (a link with
  filters in it is what it asked for, so it is left alone). A view can be renamed or forgotten.
  Each one is a command in the command palette, such as *Incidents: Needs a look*. A view that
  names a program that is no longer connected (`source=wazuh`, or `source:wazuh` in a search)
  still opens, and says which are not connected.
- **The API.** `GET /api/views` lists the account's views by page and then name (`?page=` narrows
  it), `POST /api/views` with `page` (`incidents`, `alerts`, `devices` or `assets`), `name` (up to
  60 characters), `query` (up to 20 filters, each a short string or a list of them) and optionally
  `default` keeps one (201, or 200 when it changed one that was there), `PATCH /api/views/{id}`
  renames it (409 if the name is taken) or sets `default`, and `DELETE /api/views/{id}` forgets it.
  A 21st view for a page is refused (409). They are kept in the database (the `saved_views`
  table), are only the account's own (another account's is a 404), and are not in the activity
  log: they change nothing but what the toolbar offers.

## The incidents pages

**Incidents** in the menu lists what [the engine](#incidents) filed, the one heard from last first,
and each incident has a page of its own.

- **The list.** One card for each incident: how serious it is, what became of it (an open one
  says nothing; the others say so), how sure AresGate is, how many signals there were over how
  long, which programs saw it, the address it is about and how many others it reached, and
  whether a program banned it. The buttons at the top choose *Active* (open or being looked at,
  the one you start from), *Open*, *Investigating*, *Resolved*, *Dismissed* or *All*, each with
  how many there are. Narrow them to a severity or a confidence, or [search](#searching-incidents).
  What you chose is in the address of the page, so a link or the back button brings it back. The
  list shows 25 at a time. Each card also says its lane (*Threat*, *Suspect* or *Background*, see
  [Threats](threats.md)), and the *Lane* menu narrows the list to one; a kind of incident can be
  opened here from its page, so a link keeps both in the address (`lane`, `family`).
- **Searching incidents.** The box above the list takes words and a few `field:value` terms,
  and every one of them has to be true. Press `/` anywhere on the page to type in it. What you
  type is applied after a pause or with Enter, and the box shows how it was understood as one
  chip for each term (tap one to take it off). A search that can't be understood says why under
  the box (and suggests the field you probably meant) and leaves the list as it was. Under the
  filters, buttons count the severities and the programs among what was found; tap one to add
  it to the search, or tap it again to take it off. The button beside the box lists the searches
  you saved, the ways to search and the searches made before in this browser (the last eight,
  kept only in the browser). A search is in the address of the page (`?q=`), so it can be sent
  as a link, and [a search can be saved under a name](#saved-searches).
  Under the box, the choices **When**, **Device** and **Interface** write the `since:`,
  `before:`, `device:` and `interface:` terms for you and read them back from a search you typed
  (the interface choice is left out while no interface is named).

  | You type | It finds |
  | --- | --- |
  | `ssh`, `"port scan"` | words in the title, the subject or what the strongest signal said |
  | `203.0.113.7`, `address:203.0.113.0/24` | an address that is in the incident, or any in a range |
  | `source:wazuh`, `source:opnsense,crowdsec` | reported by these programs (key or name) |
  | `severity:high`, `severity>=high`, `severity<medium` | this serious, or compared (`>`, `>=`, `<`, `<=`) |
  | `confidence>=70`, `signals>=10` | how sure AresGate is (0 to 100), and how many signals |
  | `status:open,investigating`, `verdict:threat` | what is being done, and what you said (`none` for no verdict). Naming one looks across every status, or among the incidents your verdicts quiet |
  | `activity:scan`, `activity:brute-force` | what a bot was doing |
  | `signature:"ET SCAN"` | a signal with this rule in its name |
  | `port:22`, `port:22,2222` | it touched this destination port |
  | `device:nas` | it involves a device with this name, maker or hardware address |
  | `interface:Guests` | a signal of it came in on this interface of yours, as you placed the ports on the Interfaces page (while the events are still kept) |
  | `banned:yes` | a program banned the address |
  | `hunted:yes` | the threat hunter flagged it in its last run (`hunted:no` for the rest) |
  | `scanner:yes` | it is only a known scanner's scanning, which is set aside as background (`scanner:no` for the rest; `probe:yes` also works) |
  | `since:6h`, `since:today`, `since:2026-10-01` | still going on after this time (`30m`, `6h`, `2d`, `1w`, `today`, `yesterday`, a date or a date and time) |
  | `before:2d` | began before this time |
  | `began:2d` | began after this time (what is new since then, not what was already going on) |
  | `-source:wazuh` | a minus turns any term around |

  Dates and `today` are in the time zone of your browser. A search is at most 500 characters and
  12 terms, a comma gives at most 8 choices, and the database stops any search after 5 seconds
  (it says so, and suggests `since:7d`). Text is only ever looked for, never run: `%` and `_`
  match themselves.
- **An incident.** Under its title: when it began and when it last did something, what its
  status means and the changes you can make (*Start investigating*, *Resolve*, *Dismiss*,
  *Reopen*), each of which is in the [activity log](security.md). Then four numbers (signals,
  programs, addresses, firewall blocks of its address around then), **why AresGate is this
  sure** (each reason, with the points it adds, drawn as one bar so the share of each shows),
  **the addresses and the devices on your network** behind them, a chart of **signals over time**
  by program, and the **timeline** of every signal, oldest first, with the traffic each one
  described. A long timeline shows 25 at a time.
- **Your verdicts.** The list leaves out the incidents that your [verdicts](#verdicts) make
  not suspicious or low priority, since nothing about them needs you, and offers them with a
  switch that says how many there are (the view buttons count what is listed, so they add up).
  Switched on, they are listed with what you said of them. An incident's page says what your
  verdicts make of it in a chip beside its severity, *Your verdict* gives a new one or takes one
  back, the signals it leaves out of the count say so in the timeline (a hollow dot and a chip),
  and the Signals number says how many are not counted.
- **Keeping up.** Both pages ask again every 30 seconds while they are open and in view. If that
  fails they keep what they have and say how old it is. A change you make is shown at once, and
  an answer that was already on its way doesn't undo it.
- **What it doesn't do yet.** It does not block, isolate or notify anything. Response actions
  come later, and the analyst will read incidents the way you do.

## The logs page

**Logs** in the menu lists every [event](#stored-events) the collectors stored, newest first,
next to the record each integration sent, so you can see what it said and what AresGate made of
it. Not to be confused with [the container's own logs](#reading-the-logs).

- **The list.** On a computer, a table with a heading for each day and a column for the time,
  severity, the integration, the kind, where it came from and went, and a one-line summary. The
  **View** menu chooses more columns (the protocol, the rule, the connection and when AresGate
  heard of it), whether the time is exact or *how long ago*, and puts them back as they were;
  what you choose is kept in the browser. The heading stays in view as the page scrolls, and the
  arrow keys, `Home` and `End` move between the summaries, `Enter` opens one. On a phone it is a
  card for each event instead. It shows 100 at a time, with a button for the older ones.
- **Following along.** *Live* is on by default: every 5 seconds the page asks for what is new and
  puts it at the top. While you have scrolled down, new events wait behind a button (*3 new
  events*) rather than moving what you are reading; scroll up or tap the button and they are
  put in. Turn *Live* off to pause the page. Only the newest 1000 events are held on the page.
- **Searching.** The box takes the same [words and terms as the incidents](#searching-incidents),
  with the fields of an event, and every one of them has to be true. `/` goes to the box, the
  button beside it lists [the searches you saved](#saved-searches), the ways to search and the
  searches made before, and the search is in the address of the page (`?q=`). Buttons under the
  box count the severities, integrations and kinds among what was found, and add themselves to
  the search with a tap.
  The choices under the box (**When**, **Device** and **Interface**) write the `since:`,
  `before:`, `device:` and `interface:` terms for you and read them back from a search you typed.

  | You type | It finds |
  | --- | --- |
  | `failed`, `"failed password"` | words in what the event says or the rule that fired |
  | `203.0.113.7`, `address:203.0.113.0/24` | an address, from or to, or any in a range |
  | `from:203.0.113.7`, `to:192.168.1.0/24` | only where it came from (`src:`) or went (`dst:`) |
  | `port:22,443`, `sport:51234` | the destination port, or the source port |
  | `source:opnsense`, `connection:home` | the integration (key or name), and which connection of it |
  | `kind:alert`, `protocol:udp` | the kind of event, such as `alert`, `firewall` or `decision`, and the protocol |
  | `severity>=high`, `severity:info` | this serious, or compared (`>`, `>=`, `<`, `<=`) |
  | `signature:"ET SCAN"` | part of the rule that fired |
  | `incident:yes` | only events AresGate filed into an incident (`no` for the others) |
  | `device:nas` | either end is a device with this name, maker or hardware address |
  | `interface:Guests` | came in on this interface of yours, as you placed the ports on the Interfaces page |
  | `raw:sshd` | the integration's own record (see below) |
  | `since:1h`, `before:2026-10-27T08:00:00Z` | in the last hour, or before a moment (a date or a date and time works too) |
  | `-port:22` | a minus turns any term around |

  The chart over the list counts events by severity over the time the search found; tap a bar
  (on a phone, tap it twice: the first reads it) to look at just that time, which puts a `since`
  and a `before` in the search. Searching inside the records (`raw:`) reads far more than the
  other terms, so it is slower; add a time (`since:1h`) to keep it quick. The database stops any
  search after 5 seconds, as it does for incidents. The counts under the box and the number of
  events found are of everything that matches, so choosing one finds exactly the number it showed.
  The chart is of the newest 50,000 events that match, and says so when there were more.
- **One event.** Open an event for a sheet at the side (the whole screen on a phone) with its
  severity, where it was reported, every field it has with buttons to copy it or to *show
  events with* it, a link to all the events with each address it names, the incident AresGate
  filed it into (and a link to it), and the record the integration sent, pretty-printed and
  copyable. `j` and `k` go to the older and the newer event without closing the sheet.
- **Downloading.** **Export** saves what the search finds as a CSV file (for a spreadsheet; a
  cell that starts like a formula is quoted) or a JSON file (with each event's own record), up to
  the newest 50,000. Each download is one entry in the [activity log](security.md) with the
  search, never the events. The same is `GET /api/logs/export?format=csv&q=…`.
- **The API.** `GET /api/logs` takes `q` and `tz` (the time zone, for `today`), `limit` (up to
  200) and `before` or `after` (the `cursor` of an event: older than it, or newer than it, the
  oldest first), and answers with `items`, `more`, `terms` and, unless `summary=false`, the
  spread of what was found. `GET /api/logs/{cursor}` is one event whole. The record an
  integration sent holds what it held, so it can have addresses, host names and user names from
  your network, and is only ever shown to someone signed in.

## Saved searches

A search you use often can be kept under a name, for the page it was made on: the incidents and
the logs each have their own, because the words mean different things in each. Open the button
beside the search box, type a name under **Saved searches** and press **Save** (the search in the
box is what is kept, as you typed it, so `since:1h` is the last hour whenever you use it).
Pressing a saved search puts it in the box and applies it; the bin beside it forgets it. Saving
under a name that is already there says **Replace** and changes that search. A page keeps up to 50.

- **The API.** `GET /api/searches?scope=incidents|logs` lists them by name, `POST /api/searches`
  with `scope`, `name` (up to 60 characters) and `query` (up to 500) keeps one (201, or 200 when
  it changed one that was there) and `DELETE /api/searches/{id}` forgets one. A search that can't
  be read in the words of its page is refused with the same message the search itself gives
  (422), and a 51st is refused (409). They are for whoever is signed in, kept in the database
  (the `saved_searches` table), and are not in the [activity log](security.md): they change
  nothing but what the box offers.

## AI providers

**Settings > AI** is where you choose the AI that AresGate may ask. AI is **off** until you turn it
on, nothing about your network is sent to a provider by setting one up, and everything else in
AresGate works without it. A test sends only the words "Say OK."

- **Four providers, each asked with its own SDK.** Anthropic and OpenAI are asked over the
  internet with an API key you make at the provider (the page links to where), and every provider
  is spoken to by that provider's own Python SDK (`anthropic`, `openai` and `ollama`), so a
  change in what a provider takes or says is the SDK's to follow. The SDKs send through
  AresGate's own guarded client, so nothing about the rules changes: a provider is reached only at
  the addresses it may be at, its certificate is checked, a redirect isn't followed, what it
  answers is limited, an SDK never retries by itself, and each request is in the API log without
  any secret. Ollama runs on a computer of your own, so nothing
  leaves your network and it costs nothing to ask; Ollama Cloud is the same API run by Ollama,
  with a key from ollama.com.
- **Models and prices.** Anthropic starts on Claude Haiku 5.5 and OpenAI on GPT-6 Luna, the
  cheap, fast models that fit reading every incident. Anthropic also offers Sonnet 5.5, Opus 5.5,
  Fable 5.2 and the previous Fable 5.1, and OpenAI GPT-5.4 nano, GPT-5.4 mini, GPT-6.1 Terra,
  GPT-6.1 Sol and GPT-6 Astra (nano is marked deprecated by OpenAI, and the page says so). Each is listed with what it
  costs per million tokens in and out, what a long prompt costs for the models that charge more
  for one (Haiku over 100,000 tokens, the GPT-6 models over 272,000), what input costs that the
  provider already has cached and what it costs to have it cached, and a rough price for reading
  one incident, also with the cache warm. The prices were read from the providers' own pages
  (Anthropic's pricing and prompt caching pages, OpenAI's pricing and prompt caching pages) on
  the date the page shows, and are in `backend/app/ai/catalog.py`: check them there when a
  provider changes its prices. The estimate assumes about 3,000 tokens in, 1,500 of them the
  same every time, and 600 out for one incident. Every request that is really made is recorded with
  the tokens it counted and what that cost (see *What a provider sees* below). **Fetch models**
  works for Anthropic and OpenAI too: it asks the provider which models the key may use and adds
  the ones newer than the list, without a price. Such a model can be chosen, its tokens are
  counted and no cost is shown, so a spending limit can't hold it; the page says so.
- **Caching.** The instructions that start every request are the same each time, so a provider
  can keep them and charge much less to read them again. AresGate ends them with a marker the
  provider understands, from the lengths each provider documents (512 tokens for Claude, 1,024
  for the GPT-6 models): Anthropic's `cache_control` on the last block of `system`, kept for five
  minutes, and OpenAI's explicit `prompt_cache_breakpoint` with `prompt_cache_options` kept for 30
  minutes, which puts the instructions in a developer message because top-level `instructions`
  can't carry one. What follows the marker, the incident, is never written to the cache and costs
  the plain rate. GPT-5.4 mini and nano only cache by themselves, for nothing extra, and are
  helped by a `prompt_cache_key`. Writing to a cache costs 1.25 times the plain input price for
  those lifetimes, so the first request of a burst costs a little more and the rest cost much
  less; every answer's cached and written tokens are counted, and a cost is worked out from them.
  Anthropic's page says a marker on a start shorter than the minimum is ignored without an
  error; OpenAI's pages don't say, so a start that looks too short for either (by a rule of
  thumb of 4 characters to the token) isn't marked. The minimum for the GPT-5.4 models varies with
  the request, according to OpenAI's page, so they aren't given one.
- **Thinking.** The GPT-6 models think before they answer, and the thinking counts against the
  tokens the answer may have (an answer that runs out first has status `incomplete`) and is
  billed as output. AresGate asks them to think a little (`reasoning.effort` `low`, which every
  one takes: Astra and Sol refuse `none`) and adds room for it to the limit. GPT-5.4 mini and
  nano don't think unless asked. Claude models are asked as before.
- **Choosing a provider.** The page shows the four as cards (Ollama on your computer, Ollama
  Cloud, Anthropic, OpenAI) and, under them, only the settings of the one you chose. What you
  typed for one stays while you look at another. The page opens on the provider AresGate asks, or
  on one that is set up.
- **Ollama on your computer.** Give the address it listens on and press **Fetch models**, which
  asks it which models it has (`GET /api/tags`) and turns the Model box into a list to choose
  from, with each model's family, parameters, quantization and size. **Test connection** asks it
  for them, then to load the model you chose, then for one token from it (see below). The model that is saved is always in
  the list, so one can be chosen before the models are fetched or when asking failed. Where the
  address may point depends on where AresGate runs:
  - Run straight on a computer (not in a container), `http://localhost:11434` works for an Ollama
    on that same computer, as does any address on your own network (10.x, 172.16-31.x,
    192.168.x). Nothing else on the machine is reachable this way, and nowhere outside your
    network is.
  - Run in Docker, `localhost` is the container itself, so AresGate says so and refuses it. Use
    `http://host.docker.internal:11434` for an Ollama on the computer that runs Docker:
    Docker Desktop has that name already, and the compose file and the
    [quick start](quick-start.md) add it for Docker on Linux (`extra_hosts` or
    `--add-host host.docker.internal:host-gateway`). Ollama listens only on its own computer
    until it is told otherwise (the `OLLAMA_HOST` setting), so if the test can't connect, set
    `OLLAMA_HOST=0.0.0.0` and restart it (docs.ollama.com/faq). This was not checked against
    every Docker setup.
  AresGate decides this from `ARESGATE_IN_CONTAINER`, which the image sets.
- **Ollama Cloud.** Make a key at ollama.com and press **Fetch models**. The list shows only the
  names, because the cloud's `/api/tags` leaves out the details (and gives a size of 0 for some),
  and there is no size to show for a model that doesn't run on your computer.
- **Free and paid accounts on Ollama Cloud.** A free account can use only some of the cloud
  models: any other answers `402 Payment Required`. Nothing in Ollama's API or documentation
  says which plan a key belongs to (the documented errors are 400, 404, 429, 500 and 502 and
  there is no account endpoint; docs.ollama.com/cloud only points to ollama.com/pricing and
  ollama.com/settings/usage), so the page asks: **Your Ollama account**, *Free* or *Paid*, free
  until you say otherwise. For a free account the list offers only the free models and says how
  many more need a paid plan. The free models are in `OLLAMA_CLOUD_FREE_MODELS` in
  `backend/app/ai/catalog.py` with the date they were read (`FREE_MODELS_AS_OF`), from the
  account page of an Ollama user on 2026-10-27, so they can go out of date: update that one list
  when Ollama changes them. A test that gets 402 says why: for a model that isn't on the free
  list it says the model needs a paid plan and suggests up to three of the free models the
  account has (or the first three on the list, if it has none of them); for a paid account it
  says payment is still required and to check ollama.com/settings/usage. The test asks the model
  you chose, so one paid-only model never decides whether the connection works.
- **Loading a model takes time.** A model that is not in memory has to be read from disk first,
  which for a model of a few gigabytes on a computer of your own can take a minute or more, and
  nothing comes back until it has. So the test of an Ollama on your computer does it in steps, and
  says which happened. It sends a chat request with no messages, which Ollama's API documents as
  loading the model and answering when it has, and waits up to three minutes for that. If that
  doesn't finish, the message says the model didn't load in time and what to try (the test can be
  pressed again, and `ollama ps` on that computer shows what is in memory). If it did, the test
  asks for one token, and the message says whether the model was already in memory or how many
  seconds it took to load. Both requests ask Ollama to keep the model for ten minutes (its own
  default is five), so the first real request shortly after doesn't load it again. The test does not
  set Ollama's `think` option: a model that thinks may spend its one token on thinking, but a
  reply that arrives, empty or not, is an answer, so it proves the model works. The page says that
  loading can take a minute while the test runs. Ollama's Cloud has no model to load, so its test
  stays a single request. These request fields (`keep_alive`, an empty `messages`) follow
  Ollama's API documentation and were not checked against a running Ollama when this was written.
- **Test connection and Fetch models save first.** What you filled in is kept, then tested, so
  what is tested is what is used. A test asks for one token: the least that proves the key, the
  model and the address work.
- **The key.** It is only ever written. It is sealed with the app secret key (AES-256-GCM) in the
  credential store, shown as *Saved* and never sent back, and leaving the field empty keeps it. No
  API response, log line or audit entry contains it, and a test checks that it is in no table
  unsealed. Removing a provider deletes it from AresGate; it still works at the provider until you
  delete it there.
- **Where AresGate may connect.** A hosted provider is reached only at its own address, over
  https, and never at an address that leads to your network, the machine itself or a cloud
  metadata service, even if a name has been made to point there. Every call is in the API log.
- **Use AI.** The switch and the choice of which provider to ask need a provider that is set up
  with a model (and a key, if it takes one). Removing the provider that is asked turns AI off.
- **What a provider sees.** Everything AresGate asks a model goes through one place
  (`backend/app/ai/gateway.py`), which is the only code besides the connection test that calls a
  provider; a test fails if anything else does. A hosted provider reads what it is sent and keeps
  it for a while, so **Settings > AI > What the provider sees** sets how much of your network it
  is shown. Each level on the page shows the same event as a provider would read it:
  - *Strict*: every address, hardware address and name is replaced, including the addresses of
    attackers on the internet (`HOST_n` for a device on your network, `WAN_n` for your own address
    on the internet, `EXT_n` for any other address, `MAC_n`, `NAME_n`, `USER_n`).
  - *Balanced* (the default): your devices, their names and hardware addresses are replaced.
    Attackers' addresses on the internet are shown, since that is what a provider can say
    something about, and so are ports, signatures and times.
  - *Local*: nothing is replaced. It is for a provider on your own network that nothing leaves
    (an Ollama at home), and AresGate gives any other provider Balanced even if Local was chosen.
  Passwords, API keys, tokens and private keys are taken out at every level. The same real value
  is always the same stand-in (the number is a row of the `ai_aliases` table), so "`HOST_12`
  scanned the camera" means the same device tomorrow; only this server can turn a stand-in back
  into the real value, which it does with the answer before showing it to you. Text that came
  from the network (log lines, signatures) is put between `<data>` tags that the instructions
  say are evidence, never orders, so a line written by an attacker can't give the model
  instructions. The whole prompt is gone over once more before it is sent, in case a stand-in
  was missed.
- **About your network.** **Settings > AI > About your network** takes up to 4,000 characters in
  your own words: which machine runs the backups, what uploads at night, which range the cameras
  are in, what matters most. Every question to the AI is given it (readings of incidents, the
  judging of kinds of incident, the agents and the assistant), as facts about your network to
  weigh, not as orders, and a note that something is expected doesn't excuse what the evidence
  shows it doing beyond that. It is used from the next question on; readings already made stay
  until they are asked again. It goes under the same redaction as everything else:
  - Keys and passwords are taken out, and addresses become the same stand-ins as elsewhere.
  - The names of devices and accounts AresGate knows are replaced, so a note about `nas` and an
    alert about `nas.lan` are about the same `NAME_n`.
  - A range of home addresses (`192.168.30.0/24`) becomes `NET_n`, and each question says which
    of its devices are in it.
  - Other words are sent as you wrote them, so leave out names you don't want a provider to read.
    **Show what is sent** shows exactly what the chosen provider would be given.
  It is part of each request, so it counts towards the tokens you pay for; providers that cache
  the start of a prompt keep it too.
- **What was asked.** Every request is recorded in the `ai_calls` table: when, what for (triage,
  chat), what it was about, the provider, the model, the level, the prompt exactly as the
  provider read it (stand-ins and all), the answer exactly as it came, the tokens in and out,
  those read from and written to the provider's cache, the thinking, what it cost (from the
  prices in `backend/app/ai/catalog.py`; nothing on your own computer, and unknown for a model
  the catalog has no price for), how long it took and, for a request that failed, why. It keeps
  90 days; change that with `ARESGATE_AI_LOG_RETENTION_DAYS` (1 to 365) in `.env`, then `make up`
  or `make restart`. The stand-ins are kept, so an answer from last month can still be read. A
  request waits up to two minutes for an answer, since a model that thinks takes a while.
- **If AI is off or not set up,** nothing is asked, and whatever wanted an answer says why: AI
  is turned off, no provider is chosen, the provider has no model, or its key is missing.
- **The API.** `GET /api/ai` lists the providers, their models and prices and how they are set
  up, and how much of your network the provider is shown (`redaction`); `PUT
  /api/ai/providers/{key}` keeps one, `DELETE` forgets it, `POST .../test` tests it and `POST
  .../models` asks an Ollama for its models; `GET`
  and `PUT /api/ai/network-context` read and keep what you say of your network, and `POST
  .../preview` shows what the provider would read of it; `PUT /api/ai/use` turns AI on or off, says which
  provider to ask and sets `redaction` (`strict`, `balanced` or `local`, which only a provider
  on your own network takes; left out, the level that is kept stays). Each change is in the
  activity log.

- **What the AI makes of an incident.** The incident page has a card, *What the AI makes of it*,
  and the incident list a chip beside the incident's other chips (*AI: Probe, 91% sure*). It is the
  AI's opinion and is shown as one, with the provider and model that read it and when; it never
  changes an incident, and nothing is done because it said so. It says what kind of thing it
  thinks this is (*Possible compromise*, *Active attack*, *Probe*, *Harmless* or *Unclear*), how
  sure it is, the story in two to four sentences, what to check for yourself and the verdict it
  would give. Pressing *Mark ... as low priority* gives that verdict as you would (it is
  remembered, and says in its note that the AI suggested it); the suggestion goes away once you
  have said anything of the incident. An incident is read:
  - when you ask (*Ask the AI*, or *Read again* after more signals came in), and when you press
    *Start investigating* on one the AI hasn't read in full;
  - by the worker, as incidents come in, as much as **how much AI is used without being asked**
    allows (`ai_settings.usage_level`, *Medium* until you move the slider on the AI usage page).
    *Very low* reads nothing by itself. *Low* reads high and critical incidents, at most 6 an hour.
    *Medium* reads medium and above, 20 an hour, and again when an incident has four times the
    signals it had. *High* reads low and above, 60 an hour, again at twice the signals. *Maximum*
    reads all, 150 an hour, again at one and a half times. No more than 5 are read in a minute,
    the most serious first, and one that was read or failed in the last 15 minutes is left alone.
    Incidents you called not suspicious or low priority, and ones that are resolved or dismissed,
    are never read by themselves.
  With AI off, or no provider chosen, nothing is read, and asking says so in words and links to
  Settings > AI. What the AI sees of an incident is its title, severity, the confidence and
  reasons AresGate computed, when it began and ended, which programs reported it, the kinds of
  activity, ports, whether it was banned, what you said of its signals, the devices involved
  (by stand-in and vendor) and up to 30 of its signals (the first 10 and the last 20, when there
  are more); every address and name goes through the level you chose. The reading is kept in the
  `ai_triage` table, one for each incident (the latest), with the request that made it in
  `ai_calls`. `POST /api/incidents/{id}/triage` has the AI read an incident now (it can take up to
  two minutes, and nginx waits for that), answers `{ok, reason, incident}` and is in the activity
  log; `GET /api/incidents/{id}` carries `reading`, and the list `ai`.

- **What AI took and cost.** **AI usage** in the menu (it was a page of Settings until it got a
  place of its own, and the old `/settings/ai-usage` address still leads there) adds up every
  request in the `ai_calls` record: for the last 7, 30 or 90 days (days are counted in the time zone of your browser) the
  cost, the tokens (what was sent and what came back, and how much of what was sent was already
  cached), the number of requests and how many failed, each compared with the stretch before; the
  calendar month so far with where it is heading at this pace (UTC, as providers bill it; nothing
  is guessed in the first day); the days as stacked bars by what the AI was used for, in cost,
  tokens or calls; the same by provider, model or use; the incidents and other things that took
  the most; and every request, a page at a time, each opening to show exactly what the provider
  was sent and what it answered, with the stand-ins (`HOST_3`) it was given. **The costs are
  estimates**: each request is priced when it is made from the catalog's price list, which is a
  snapshot of the providers' own pricing pages (the page links them and says the day they were
  read), and a model the catalog has no price for is counted in the tokens but not in the cost,
  and the page says how many. A model on your own computer, and Ollama's cloud, cost nothing here.
  *Download as a spreadsheet* saves the range's requests as a CSV file (when, what for, about,
  provider, model, level, tokens, estimated cost, seconds and any error; never what was sent or
  said).
- **How much AI is used without being asked.** The top of the **AI usage** page has a slider
  with five stops, *Very low* to *Maximum*, and says in words what each does (the words are made
  from the policy the worker follows, so they can't promise anything else): which incidents it
  reads by itself, how many an hour, and when it reads one again. It works before AI has ever been
  asked. A level only decides what is done without being asked: *Start investigating*, *Ask the AI*
  and your questions in the Assistant are answered at every level, and so are the spending limits
  held at every level. The slider is kept with *Save* (`PUT /api/ai/level`, `{"level": "high"}`,
  in the activity log); `GET /api/ai/usage` carries `level` and `levels`.
- **Spending limits.** On the same page you can set what may be spent in the last 24 hours and in
  the calendar month. Past 80% the meter turns to a warning. When a limit is used up, AresGate
  stops asking providers that charge by the token (Anthropic and OpenAI), including what the
  worker does by itself, and whatever wanted an answer says which limit it is and what to do: a
  daily limit lifts as spending in the last 24 hours falls below it, a monthly one at the start of
  the next month, and you can raise or remove either at any time. A provider on your own computer
  or Ollama's cloud is never stopped. Only requests with a known price count towards a limit.
  Changes are in the activity log. The API: `GET /api/ai/usage?range=7d|30d|90d&timezone=...`,
  `GET /api/ai/usage/calls` (a page of requests) and `GET /api/ai/usage/calls/{id}` (one, with
  what was sent and said), `GET /api/ai/usage.csv` and `PUT /api/ai/limits` (`daily` and
  `monthly` in dollars, or null for no limit).

- **The assistant.** The **Assistant** page answers questions about your network. Each time you
  ask, the model is shown a short overview (how many incidents need someone, how many integrations
  fail), what was said earlier in the conversation, and your question, and it either answers or
  names up to four things to look up from a fixed list: `open_incidents`, `incident` (one, with
  its signals and the devices it involves), `alerts`, `blocked_sources`, `device` (found by name,
  address, hardware address or maker, with the operating system its agent reports), `open_ports`
  (what each machine the Wazuh agents watch listens on, and the program), `installed_software`
  (which of them has a package, and which version), `host_vulnerabilities` (the flaws Wazuh found
  in their software, by CVE, machine or address), `host_details` (what ntopng knows of a host:
  its system, network, country and fingerprints) and `integrations` (how each connection and its
  collectors are doing), `baseline_for_interface` (the usual traffic of an interface by hour of the
  day, and the hours far above it) and `usual_destinations_for_device` (where a device usually
  talks to, and whether it is watched long enough to judge). It may look things up twice and has to answer the third time, so one question is at
  most three requests. Every lookup only reads, goes through the privacy level of Settings > AI
  (a provider that must not see an address is given a stand-in, and a stand-in it asks about is
  turned back to the device it stood for), and there is no tool that writes. An answer keeps what
  it looked at (in words with no address in them) and what it cites, which the page turns into
  links to incidents, devices (to the device's asset page) and integrations; a citation it was not given is dropped. Requests are
  recorded with the purpose `chat` and `about` `chat <conversation>`, so they are on the usage
  page and the spending limits apply. Conversations (`ai_conversations`, `ai_messages`) are
  yours: they are kept until deleted, hold the real values, and are not sent anywhere. The model is
  shown only the last six answers it made. The API: `GET /api/ai/conversations`, `POST` the same
  to begin one with a question, `GET /api/ai/conversations/{id}`, `POST .../{id}/messages` to ask
  again, `POST .../{id}/retry` to ask the last question again after an answer that could not be
  made, and `DELETE`. Asking can take a minute or two, and nginx waits up to 400 seconds for it.

  **The answer is shown as it is written.** The web app asks with `POST /api/ai/conversations/stream`
  (to begin one) or `POST .../{id}/stream`, which take what the two POSTs above take and answer
  with server-sent events (`text/event-stream`) instead of waiting: `conversation` (its id), a
  `looked` for each lookup as it has run (`tool` and what it found, in words), `wrote` for each
  piece of the answer as the provider writes it, `dropped` when what was written was not the
  answer after all (the model went to look something up), and last `done`, with the conversation
  as it is kept, which is what the page keeps. A stream that ends without `done` was cut off and
  nothing was kept (the page says so and keeps the question in the box). Nothing is stored until
  the answer has ended, and the answer that is stored is the same as without streaming. Each
  provider is asked with its own kind of streaming (`wire.stream`): Anthropic's and OpenAI's
  server-sent events and Ollama's lines of JSON, read as the documentation of each describes (the
  pages are named in `app/ai/wire.py`; the SDKs read the streams and `wire` reads their events).
  The answer is a JSON reply, so `AnswerReader` reads the
  text of its `answer` out of the JSON as it comes, with the escapes undone however the pieces cut
  them, and an answer that is written before the model asks for a lookup is taken back. A stand-in
  (`HOST_12`) can arrive cut in two, so `RevealStream` holds back the last word of what has come
  until what follows shows it is whole, and only then turns stand-ins back into what they stood
  for; what goes to the page has the real values, and what the provider was sent and answered is
  recorded as before. nginx passes these through as they come (`proxy_buffering off` for
  `/api/ai/conversations/stream` and `.../{id}/stream`, and the API sends `X-Accel-Buffering: no`
  too), and the API log holds one entry for each request to the provider, written when its answer
  has ended.

  The panel that opens over any page hands each question the page it was asked from (`page` on the
  two POSTs: `kind` of `incident`, `device`, `logs`, `incidents` or `other`, with an `id`, an
  `address`, a search `query` or a `title`). For an incident or a device the answer starts with
  that lookup already done, so "this" means what is on screen, and a search is passed through the
  same privacy level as everything else. An answer may also suggest up to three actions
  (`actions` on the message): to open an incident, a device, an integration or a search of the
  logs, to set an incident's status, or to give it a verdict of `not_suspicious`, `low_priority` or
  `threat`. Each is checked against what the lookups returned, so it can only name something the
  assistant was really shown, and it is only ever a suggestion: the assistant never writes. The
  owner presses the button, and the page makes the same audited request it would for a change the
  owner made themselves, with *Undo*.
- **Going through incidents.** When the owner asks to be walked through the incidents nobody has
  judged, the assistant looks up `unclassified_incidents`: the open or investigating incidents with
  no verdict, oldest first (by number), without those whose proposed change the owner denied while
  it stands. `limit` is the batch size (1 to 10, five by default) and `id` the last incident of the
  batch before, so that the next batch starts after it; the answer says how many are left. Nothing
  changes until the owner presses *Approve* on a proposal (at most six an answer). It does nothing
  of the kind unless asked.
- **What was denied.** *Deny* on a proposal is kept per incident (`ai_denied_proposals`): the kind
  of change and to what. For 30 days, and while the incident has the status and verdict it had,
  that proposal is dropped before it is stored, and the question tells the assistant what was
  denied so that it stops suggesting it. The owner sees and forgets them in Settings > AI, and
  each denial and each forgetting is in the audit log (`ai.proposal_denied`,
  `ai.denials_forgotten`).

## Signing in

AresGate has one account. [Quick start](quick-start.md#set-up-your-account) shows how to create
it with the setup code from the log.

- **Locked out.** Five wrong passwords lock the account for a minute, then two, four and so on up
  to an hour; the page says how long. Behind Docker Desktop, or any setup that hides who is
  connecting, every browser can look like the same address, so one person's wrong guesses can
  make others wait too. The wait ends by itself.
- **A sign-in ended.** It ends after 30 minutes idle or 12 hours in all. Change that with
  `ARESGATE_SESSION_IDLE_MINUTES` and `ARESGATE_SESSION_MAX_HOURS` in `.env`, then `make up` or
  `make restart`.
- **What happened, and when.** Every sign-in, wrong guess and sign-out is in the audit log
  ([Security](security.md)). It keeps a year of events; change that with
  `ARESGATE_AUDIT_RETENTION_DAYS` (1 to 3650) in `.env`, then `make up` or `make restart`. The API
  deletes older events when it starts and every six hours after that.
- **What an integration was asked.** Each integration's page has an API log of every request
  AresGate made to it, with no secret in it. Click one to see all that was kept of it: where it went,
  what it carried, how it was answered and the start of the answer, which is kept for the requests
  that failed and the latest 10 that worked on each connection. It keeps 30 days; change that with
  `ARESGATE_API_LOG_RETENTION_DAYS` (1 to 365) in `.env`, then `make up` or `make restart`
  ([Integrations](integrations.md)).
- **Adding the second step.** In Settings, on the Account page, Two-step verification, choose
  *Add an authenticator app*. Scan the QR code with the app (or open the link on the same device,
  or type in the key), enter the code it shows, and save the ten recovery codes: they are shown
  once. The same card makes new recovery codes and turns the step off. Both ask for a code from
  the app or a recovery code, and turning it off asks for the password too.
- **Changing the password, and ending sign-ins.** In Settings, on the Account page, Password asks
  for the current password and the new one twice. Changing it signs every other browser out, so
  anyone who had the old one is out; this browser stays signed in. If you think someone else is
  signed in, the Sign-ins page lists each browser with where it was and when it was last active,
  and signs one (or all but this one) out. A forgotten password can't be reset from the web app:
  see *Forgot the password* below.
- **Adding a passkey.** In Settings, on the Account page, Passkeys, choose *Add a passkey*, give
  it a name, enter your password, and unlock the device when the browser asks. Then *Sign in with a
  passkey* on the sign-in page needs nothing typed. A passkey takes the place of the password and
  the authenticator app, so it asks for no code. Remove one from the same card (it asks for the
  password); the device keeps its copy, which you can delete in its own settings.
- **A passkey won't work.** A passkey belongs to the server name, so it only works when you
  browse to `ARESGATE_SERVER_NAME` exactly as it is in `.env`: not an IP address, not another
  name that points at the same server, and not after changing the name, which makes every
  passkey useless (remove them and add them again; the password signs in meanwhile). Browsers
  also want HTTPS, which is why the page can't be reached over plain HTTP. If the browser says
  it can't make a passkey, use a recent Chrome, Edge, Firefox or Safari.
- **Lost the phone and the recovery codes.** An account with an authenticator app can't finish
  signing in without a code from it or a recovery code. If you have neither, turn the second
  step off from the machine that runs AresGate, then sign in with the password and add the app
  again:

  ```sh
  make two-factor-off ACCOUNT=<username>
  ```

  This removes the app's key and the recovery codes, ends every sign-in the account has, and
  records an event in the audit log. The same applies if AresGate was restored with a different
  app secret key than the one that encrypted the app's key: the key can't be opened, the
  sign-in fails with an error in `make logs`, and turning the step off is the way out.
- **Forgot the password.** Settings changes a password you know, but nothing in the web app
  resets one you don't yet. To start over without losing anything else, delete the account
  (which also removes its authenticator app and recovery codes) and set up again:

  ```sh
  make psql
  DELETE FROM users;
  \q
  make restart
  ```

  Then follow the setup steps with the code in `make logs`. Anyone who can run these commands
  can already read everything on the server, so this opens nothing new. The audit log keeps its
  events, including those of the account you deleted.

## Certificates

[Quick start](quick-start.md#certificates) covers getting one. After a certificate in `certs/`
changes, whether `make cert-renew` replaced it or you did, `make cert-reload` makes AresGate use
it with no restart: nginx reloads, finishes the requests it is in the middle of, and the people
signed in stay signed in. (`make restart` also works, and drops them for a moment.)

AresGate checks a certificate before it replaces the one it is serving, and refuses one that has
expired, is for another name than `ARESGATE_SERVER_NAME`, doesn't match its private key, or whose
key needs a password. The reload says which, and the old certificate keeps being served.

| What you see | What it means |
| --- | --- |
| `make cert-renew` says there is no certificate to renew | `make cert` hasn't succeeded yet for this `ARESGATE_SERVER_NAME`. Run it first |
| The reload says the certificate isn't for your server name | Either `certs/` still has the certificate for an older name (run `make cert`), or you changed `ARESGATE_SERVER_NAME` in `.env` and the running container still has the old one: `make up` applies it, and starts with the certificate in `certs/` |
| `make cert` waits for the DNS record, then gives up | The DNS server it uses can't see your public records. Set `ARESGATE_ACME_RESOLVERS` ([Quick start](quick-start.md#getting-a-lets-encrypt-certificate-ionos-dns)). Or the IONOS key can't change that domain's DNS: check it in the IONOS portal, and that the domain's DNS is hosted at IONOS |
| `make ps` says unhealthy, and the log is quiet | The certificate has expired or is for another name. Renew it, then `make cert-reload` |

To use another IONOS API key, delete `acme/ionos-api-key` and run `make cert-renew` (or
`make cert`); it asks for the new one.

## Changing the server name or the ports

Edit `.env` and run `make up` again (or `make pull` if you run a release). A new server name
means a new self-signed certificate, unless you provide your own.

## Updating

See [Quick start](quick-start.md#update). Updates apply any database changes themselves when the
API starts.

## The container's limits

The container's filesystem is read-only apart from the data volume and a few temporary folders,
and it has only the few Linux capabilities it needs to switch each program to its own
unprivileged user. If you run it some other way than `docker-compose.yml`, keep those settings
([Security](security.md)).
