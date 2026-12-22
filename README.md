<p align="center">
  <img src="DOCS/images/aresgate-logo.png" alt="AresGate" width="360">
</p>

<p align="center">
  <a href="https://github.com/brianbaggs35/AresGate/actions/workflows/ci.yml"><img src="https://github.com/brianbaggs35/AresGate/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/brianbaggs35/AresGate/actions/workflows/codeql.yml"><img src="https://github.com/brianbaggs35/AresGate/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://sonarcloud.io/summary/new_code?id=brianbaggs35_AresGate"><img src="https://sonarcloud.io/api/project_badges/measure?project=brianbaggs35_AresGate&metric=alert_status" alt="Quality gate"></a>
</p>

# AresGate

AresGate watches your home network the way a security analyst would. It reads what your
firewall and monitoring tools see, works out which of it matters, and tells you in plain
language, so you look at a handful of real problems instead of thousands of log lines.

It is self-hosted: one container that you run on your own hardware. The plan is that nothing
leaves your network unless you choose a hosted AI provider, and then addresses and host names are
replaced first.

## Status

**AresGate is in early development.** The foundation is in place and the features below are
being built in this order. Nothing here is ready to protect a network yet.

| | |
| --- | --- |
| **Built** | The single hardened container (nginx with TLS 1.3, the API, PostgreSQL and the web app), the status page, light and dark themes, the test, scanning and release pipeline, first-run setup and sign-in (API and pages), an audit log, a second step with an authenticator app, passkeys, an encrypted store for credentials, and the integration pages (OPNsense, ntopng, Wazuh, CrowdSec) with an API log |
| **Next** | The dashboard, threat pages and the collectors that feed them |
| **Then** | Connecting OPNsense, ntopng and Wazuh, and an overview dashboard (Suricata and CrowdSec are planned after those) |
| **Goal** | An AI analyst that reads that data around the clock, explains what it finds, and suggests what to do. It starts read-only: it never changes your firewall |

## Quick start

You can run a published release with Docker alone; no source checkout or image build is needed.
The [quick-start guide](DOCS/quick-start.md#run-a-published-image-without-source-code) has the
`docker run` command. To build from source instead, you need [Docker](https://docs.docker.com/get-docker/)
with Compose and `make`.

```sh
git clone https://github.com/brianbaggs35/AresGate.git
cd AresGate
cp .env.example .env     # set ARESGATE_SERVER_NAME to the name you will browse to
make up
```

Then open `https://<your server name>`. Without a certificate AresGate makes a self-signed one,
so your browser will warn you the first time. `make cert` gets a Let's Encrypt one instead,
through IONOS DNS, and `make cert-renew` keeps it fresh.

[DOCS/quick-start.md](DOCS/quick-start.md) has the details: certificates, ports, running a
published release instead of building it, and updating.

## Documentation

| | |
| --- | --- |
| [Quick start](DOCS/quick-start.md) | Install, configure and update AresGate |
| [Operations](DOCS/operations.md) | Where the data is, backups and restores, logs, certificates |
| [Design rules](DOCS/ui.md) | The parts every page of the web app is built from, and the rules for new ones |
| [The look](DOCS/design.md) | What the web app should feel like, where the ideas come from, and the rules for motion |
| [Integrations](DOCS/integrations.md) | Connecting OPNsense (with Suricata, CrowdSec, OpenVPN, Zenarmor and more), ntopng, Wazuh, CrowdSec and VirusTotal |
| [Autopilot](DOCS/autopilot.md) | One switch that has AresGate review, classify and tidy up by itself, what it never does, and taking things back |
| [Threats](DOCS/threats.md) | How reports become a few threats: counted once, grouped, told from background, and tuned to your network |
| [Trust](DOCS/trust.md) | Telling AresGate that something is fine, from where you see it, for every program at once |
| [Alerts](DOCS/alerts.md) | Sending alerts to a Discord channel or an email address, and how the webhook's address and the mail password are kept safe |
| [Security](DOCS/security.md) | How AresGate is hardened and how it is checked |
| [Development](DOCS/development.md) | Working on the code, running the tests, how changes are made |
| [Releasing](DOCS/releasing.md) | How releases and images are published, and how to verify one |
| [Changelog](CHANGELOG.md) | What changed in each release |

## Built with

Python 3.14 and FastAPI, Vue 3 with Vuetify and TypeScript, PostgreSQL 18, and nginx, all in one
container built on [Chainguard's Wolfi](https://www.chainguard.dev/chainguard-images) so security
fixes arrive with a rebuild. Every change is checked by pytest, Vitest and Playwright, pyright
and ESLint, CodeQL, SonarQube Cloud, Trivy and Dependabot.

## Contributing and security

Read [CONTRIBUTING.md](CONTRIBUTING.md) before you open a pull request. To report a
vulnerability, follow [SECURITY.md](SECURITY.md) and please don't open a public issue.
