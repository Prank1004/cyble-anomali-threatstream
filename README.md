<p align="center">
  <a href="https://cyble.com/"><img src="https://cyble.com/wp-content/uploads/2021/11/cropped-Cyble-Black-Logo-1-2127859258-1637602085949-300x300.png" alt="Cyble logo" width="72" height="72"></a>
  &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;
  <a href="https://www.anomali.com/"><img src="https://cdn.prod.website-files.com/68228a4fdbfec3b02c9c5186/68228a4fdbfec3b02c9c5804_Anomali-webclip-256x256-2024.png" alt="Anomali logo" width="72" height="72"></a>
</p>

<h1 align="center">Cyble Vision → Anomali ThreatStream</h1>

<p align="center">Continuous alert ingestion through the Anomali Feed SDK.</p>

<p align="center">
  <a href="https://github.com/Prank1004/cyble-anomali-threatstream/actions/workflows/ci.yml"><img src="https://github.com/Prank1004/cyble-anomali-threatstream/actions/workflows/ci.yml/badge.svg" alt="CI status"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/Python-3.10%20%7C%203.11-blue" alt="Python 3.10 and 3.11">
  <img src="https://img.shields.io/badge/Feed%20SDK-2.8.1-6f42c1" alt="Anomali Feed SDK 2.8.1">
  <img src="https://img.shields.io/badge/status-integration%20preview-orange" alt="Integration preview">
</p>

<p align="center">
  <a href="docs/deployment.md">Deploy</a> ·
  <a href="docs/api-mapping.md">Field mapping</a> ·
  <a href="docs/operations.md">Operate</a> ·
  <a href="docs/validation.md">Validation</a> ·
  <a href="docs/anomali-handoff.md">Anomali review</a> ·
  <a href="CHANGELOG.md">Change log</a> ·
  <a href="SECURITY.md">Security</a> ·
  <a href="NOTICE.md">Notice</a> ·
  <a href="CONTRIBUTING.md">Contribute</a>
</p>

---

This connector polls **Cyble Vision Alerts API v2** and sends private alert bulletins and validated indicators to **Anomali ThreatStream**. Run it as a continuous poller (`--daemon`) for near-real-time ingestion, or schedule single cycles. Cyble's JSON API is the source; a STIX/TAXII subscription is not required.

> [!WARNING]
> **Version 0.6.0 — integration preview; it has not yet ingested a live alert.** Local and CI checks cover the implementation; live Cyble and ThreatStream acceptance remain pending. Only `iocs` and `new_vulnerability` detail schemas have been inspected against live Cyble responses. The SDK pins dependencies with published advisories; see the [Anomali handoff](docs/anomali-handoff.md) for vendor decisions and the [validation record](docs/validation.md) for measured coverage. This is an independent community project, with no Cyble or Anomali endorsement.

## Contents

- [What it does](#what-it-does)
- [How data moves](#how-data-moves)
- [Quick start](#quick-start)
- [Where every Cyble field goes](#where-every-cyble-field-goes)
- [Repository guide](#repository-guide)
- [License and trademarks](#license-and-trademarks)

## What it does

| Area | Behavior |
|---|---|
| Polling cadence | Polls continuously (default every 60 seconds), so a new alert typically reaches ThreatStream one to two minutes after it becomes searchable in Cyble. |
| Service discovery | Discovers alert-capable services with `CYBLE_SERVICES=all`, or polls an explicit service list. |
| Bulletins | Creates one private ThreatStream bulletin per alert, retaining every source field and value in its JSON body by default, including raw text, exposed credentials, and personal data. |
| Change tracking | Collects creation and update changes, then re-reads settled history a day later to catch alerts that arrived late. |
| Native Indicators | Attaches IPs, domains, URLs, and hashes from IOC services (`iocs` by default) as native Indicators; leak and exposure alerts keep the customer's own assets in the bulletin instead of labelling them malicious. |
| IOC feed (optional) | With `CYBLE_IOCS_ENABLED=true`, also sends every IOC from Cyble's IOC API as a standalone observable, with Cyble's risk score as its confidence. See [IOC feed](#ioc-feed). |
| Resilience | Quarantines an unusable alert instead of stalling its service, and shortens oversized source JSON instead of dropping the bulletin. |
| False positives | Keeps false-positive alert status in the bulletin without creating new indicators for that alert. |
| Safety | Uses verified TLS, bounded polling, guarded checkpoints, and logs that exclude source payloads and credentials. |

## How data moves

```mermaid
flowchart LR
    A[Continuous poller or scheduled run] --> B[Discover / select Cyble services]
    B --> C[Alerts API v2: created, updated, delayed re-read windows]
    C --> D[Preserve complete source alert JSON]
    D --> E[Private bulletin body]
    C --> F[Sanitize and validate recognized observables]
    E --> G[Anomali Feed SDK 2.8.1]
    F --> G
    G --> H[ThreatStream]
    G --> I[Persist completed service window]
    I --> C
```

> [!NOTE]
> **Latency.** The Alerts API only answers queries, so this is near real time, not push. Latency is roughly the poll interval plus `CYBLE_SETTLE_SECONDS` (15 seconds) plus processing. Each poll sends at least one Cyble request per service for each active stream: with 52 services and both creation and update polling, that is about 104 requests a minute at the default interval. Confirm that quota with Cyble before lowering the interval.

`--daemon` needs a host you control (VM, container, or systemd service). If the connector runs inside a runner that only schedules single invocations, latency is bounded by that schedule instead. See [deployment](docs/deployment.md#run-continuously).

## Quick start

You need Python 3.10 or 3.11, a Cyble Alerts API v2 token and company UUID, a provisioned ThreatStream feed, and Anomali Feed SDK **2.8.1** obtained through Anomali. The proprietary SDK is not distributed here.

```bash
git clone https://github.com/Prank1004/cyble-anomali-threatstream.git
cd cyble-anomali-threatstream
python3.11 -m venv .venv
.venv/bin/python -m pip install /secure/path/anomali_feedsdk-2.8.1-py3-none-any.whl
.venv/bin/python -m pip install -r requirements.txt
```

Configure the following through the feed runner's secret and environment store. The table covers 12 of the 33 variables in [`.env.example`](.env.example), which documents every name and its default where one exists; the connector does not automatically load `.env` files.

| Variable | Value |
|---|---|
| `CYBLE_API_TOKEN` | Cyble API Bearer token |
| `CYBLE_COMPANY_UUID` | Company scope for alert queries |
| `CYBLE_SERVICES` | `all`, or a comma-separated list such as `iocs,new_vulnerability` |
| `CYBLE_CONTENT_MODE` | `full` by default; `redacted` is optional |
| `CYBLE_INDICATOR_SERVICES` | `iocs` by default; services scanned for generic IOC values |
| `CYBLE_WITH_DATA_MESSAGE` | `true`; required for full-content ingestion |
| `CYBLE_IOCS_ENABLED` | `false` by default; `true` adds the [IOC feed](#ioc-feed) |
| `TS_USERNAME`, `TS_API_KEY` | ThreatStream API credentials |
| `TS_API_URL` | Your ThreatStream API base URL |
| `TS_FEED_ID`, `TS_FEED_NAME` | Your provisioned feed identity |

Inspect the version and Cyble catalogue, preview mapping, then start ingestion:

```bash
.venv/bin/python source/cyble_anomali_feed.py --version

# Read-only service discovery; no ThreatStream write.
.venv/bin/python source/cyble_anomali_feed.py --list-services

# Fetch at most one alert per service and validate SDK models locally.
# No ThreatStream ingestion or checkpoint write.
.venv/bin/python source/cyble_anomali_feed.py --dry-run

# Continuous near-real-time ingestion until SIGTERM/SIGINT.
.venv/bin/python source/cyble_anomali_feed.py --daemon

# Or run one bounded cycle from an external scheduler.
.venv/bin/python source/cyble_anomali_feed.py
```

| Invocation | Effect | Writes to ThreatStream |
|---|---|---|
| `--version` | Prints the connector version and exits | No |
| `--list-services` | Lists the Cyble alert services available to the API token, then exits | No |
| `--dry-run` | Maps at most one recent alert per configured service and validates SDK models locally; no checkpoint write | No |
| `--daemon` | Runs continuously, polling every `CYBLE_POLL_INTERVAL_SECONDS` until SIGTERM/SIGINT | Yes |
| no flag | Runs one bounded cycle for an external scheduler | Yes |

`--daemon`, `--list-services`, and `--dry-run` are mutually exclusive.

> [!NOTE]
> `all` selects catalogue entries with `allowAlerts=true`. It covers accessible services exposed by Alerts API v2; it does not add other Cyble product APIs or retrieve fields the API does not return. Discovery does not prove subscription entitlement or a working payload for every service. A service that returns permission or schema errors is retried with backoff; the others keep flowing. Start with the [deployment guide](docs/deployment.md) for feed permissions, rollout, configuration, and content-mode migration.

## IOC feed

Alerts become bulletins. Cyble's threat-intelligence IOCs come from a separate API (`POST https://api.cyble.ai/engine/api/v4/y/iocs`, same token) and become standalone observables in the same feed. Turn it on with `CYBLE_IOCS_ENABLED=true`; it runs as one more stream in the same cycle, with its own checkpoint (`cyble_ioc_state_v1`) and window (`CYBLE_IOC_WINDOW_MINUTES`, 10 by default).

| Cyble IOC field | ThreatStream observable |
|---|---|
| `ioc` | Value; the SDK derives the type. URLs listed without a scheme get `http://` |
| `risk_score` (0-100) | Confidence (`CYBLE_IOC_MAP_CONFIDENCE`), and severity: 80+ very-high, 60+ high, 40+ medium, else low |
| `first_seen`, `last_seen` | Source created / modified |
| `behaviour_tags`, `related_malware`, `related_threat_actors` | Tags, next to `cyble_vision` and `cyble_ioc` |
| `is_whitelisted: true`, private or reserved addresses | Not sent |

The API filters on `last_seen`, so an IOC Cyble sees again comes back in a later window and updates the same observable. That also makes page-number paging lose rows: an IOC that moves out of the window between two page requests shifts the rest up, and one row falls between pages. The connector never pages through a window. Each request reads the newest page below a bound that moves down, so a request is a snapshot. Only a second that holds more than a page of IOCs (Cyble writes IOCs in batches that share one timestamp) is read page by page, and it is re-read until a pass finds nothing new. Expect about 13,000 IOCs an hour and three times the requests plain paging would need: roughly 15 minutes of reading per hour of data.

## Where every Cyble field goes

| Cyble content | ThreatStream destination |
|---|---|
| Alert identity | Stable bulletin identity and `original_source_id` |
| Service, status, severity, timestamps | Bulletin summary and original fields in its JSON body |
| Every field, nested object, array, string, number, boolean, and null | Original keys, types, and values in the private bulletin JSON body in `full` mode |
| Recognized IP, domain, URL, and hash values in `CYBLE_INDICATOR_SERVICES` alerts | Native Indicators associated with the bulletin, after validation |
| The same values in other services (leaks, exposures, brand monitoring) | Retained in the bulletin body; native Indicators only through explicit per-service field-map rules |
| Service-specific IOC paths | Configurable extraction via the [field map](config/field-map.example.json) |
| Exposed credentials, tokens, emails, usernames, personal data, and internal IPs returned by Cyble | Retained in the private bulletin body in `full` mode; not promoted to malicious Indicators |
| Raw text and JSON-encoded strings | Retained as the original strings in `full` mode |
| Attachment metadata and URLs returned in the alert | Retained in the body; binary files and linked content are not downloaded |

> [!WARNING]
> Full mode intentionally stores source exposure data in the private bulletin body. Connector authentication credentials remain in the runtime secret store and are never added to report bodies. Logs, public issues, and fixtures must contain no real source payloads or secrets. Optional `redacted` mode retains the previous field redaction and raw-text omission policy.
>
> Previously associated or shared ThreatStream indicators are not automatically deleted or revoked when an alert changes status. Native IOC CSV ingestion remains asynchronous, and the hosted SDK cache can suppress refreshed attributes; verify final report and indicator state in your tenant. Changing content modes replays the configured lookback so recent bulletins can be updated; it does not automatically restore all older history.

Full details, supported response envelopes, custom paths, and data handling are in [field mapping](docs/api-mapping.md).

<details>
<summary><strong>Data-handling details</strong></summary>

**Preserving a field in bulletin JSON does not create a native ThreatStream field.** Arbitrary Cyble fields remain available as context; native observable mapping is limited to supported types. Cyble risk/confidence labels are retained without inventing an equivalent Anomali score. Native Indicators and summary fields use a sanitized derivative of the alert in both content modes.

False-positive records remain visible for context and status tracking. They produce no new Indicators.

Accepted report IDs are checked before progress is saved.

An alert larger than `CYBLE_MAX_REPORT_BYTES` still becomes a bulletin, with its source JSON shortened and tagged `cyble_source_truncated`. An alert with no usable ID or non-JSON values is quarantined (recorded without content under `cyble_quarantine_v1`) so its service keeps moving.

</details>

## Repository guide

| Path | Purpose |
|---|---|
| [`source/`](source/) | Cyble API client and Feed SDK ingestion entry point |
| [`tests/`](tests/) | 8 files with 135 test functions: 122 run offline in CI; the 13 real-SDK contract checks are skipped unless the licensed `anomali_feedsdk` wheel (2.8.1 expected) is installed |
| [`config/field-map.example.json`](config/field-map.example.json) | Common paths and per-service IOC/context rules |
| [`.env.example`](.env.example) | Configuration names and defaults |
| [`docs/deployment.md`](docs/deployment.md) | Installation, scheduling, and upgrade instructions |
| [`docs/api-mapping.md`](docs/api-mapping.md) | Field destinations, accepted response envelopes, custom extraction rules, and content modes |
| [`docs/operations.md`](docs/operations.md) | Checkpoints, recovery, and troubleshooting |
| [`docs/validation.md`](docs/validation.md) | Validation evidence and remaining integration checks |
| [`docs/anomali-handoff.md`](docs/anomali-handoff.md) | Vendor technical review: integration contract, dependency review, and decisions requested from Anomali |
| [`CHANGELOG.md`](CHANGELOG.md) | Release notes, 0.2.0 through 0.6.0 |
| [`SECURITY.md`](SECURITY.md) | Private vulnerability reporting and data handling |
| [`NOTICE.md`](NOTICE.md) | Community-project status, trademark notices, and the non-redistribution of vendor materials |
| [`CITATION.cff`](CITATION.cff) | Citation metadata for the connector |

Use the [Cyble API portal](https://cyble.ai/utilities/access-apis?tab=alerts-api-v2) for vendor API documentation. Report reproducible connector issues with synthetic data through the [issue templates](https://github.com/Prank1004/cyble-anomali-threatstream/issues/new/choose).

## License and trademarks

Connector code is licensed under [MIT](LICENSE). The Anomali SDK retains its separate proprietary license. Vendor logos are unmodified remote assets from the official websites, used to identify the connected products; they are not covered by this repository's MIT license. See [NOTICE](NOTICE.md) and [logo sources](assets/README.md).
