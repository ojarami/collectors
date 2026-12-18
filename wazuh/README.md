# OpenAEV Wazuh Collector

Validate OpenAEV detection expectations against [Wazuh](https://wazuh.com/).

After OpenAEV executes an assessment (injects simulating an attack), this
collector queries the **Wazuh indexer** (`wazuh-alerts-*`) for the alerts Wazuh
raised, correlates them with the executed injects, and grades each **detection**
expectation `Detected` / `Not Detected`, attaching a trace that links back to
Wazuh.

It is a standard OpenAEV collector built on `pyoaev`'s `CollectorDaemon`. It was
ported from the official [`elastic`](https://github.com/OpenAEV-Platform/collectors/tree/main/elastic)
collector: the Wazuh indexer is OpenSearch, so the Elasticsearch REST client,
authentication and the expectation/trace framework are reused, with the alert
**schema** adapted to Wazuh. See [`PORTING.md`](PORTING.md) for the full list of
Wazuh-specific changes and the items still to validate.

> **Status: validated end-to-end.** The common correlation path (IP + time +
> command-line implant marker) is implemented and was confirmed against a live
> OpenAEV + Wazuh lab (detection expectations graded `Detected` with traces).
> The one piece still Wazuh-specific is the advanced process-event drilldown
> (off by default, `WAZUH_EVENTS_INDEX` unset). See `PORTING.md` for the full
> status list.

## How it correlates

OpenAEV stamps each inject with an **implant marker** and known source/target
IPs. For every pending detection expectation the collector fetches candidate
alerts in the inject's time window and matches them by:

- **agent / source / target IP** — `agent.ip`, `data.srcip`, `data.dstip`,
  `data.win.eventdata.sourceIp` / `destinationIp`;
- **implant marker in the command line** — `data.win.eventdata.commandLine`,
  `data.win.eventdata.parentCommandLine`, `data.command`, `full_log`.

The actual signature matching is done by `pyoaev`'s detection helper against the
OAEV signatures the collector emits from each alert. Correlation by MITRE
technique is intentionally *not* used (the framework correlates on IP + marker).

### Implant-marker drilldown (`WAZUH_EVENTS_INDEX`)

By default, endpoint alerts are correlated on **agent IP + time + the
command-line marker**. On a host running several injects inside the same window
that can be ambiguous: any alert from the host in the window could match any of
the pending expectations for it.

Setting `WAZUH_EVENTS_INDEX` enables a **drilldown** that removes that ambiguity:
for each endpoint alert the collector looks up the matching Sysmon
process-creation event (`data.win.system.eventID: 1`) and walks the process
ancestry by `processGuid` / `parentProcessGuid` to recover the OAEV implant
marker (`oaev-implant-<inject>-agent-<agent>`) — the OAEV agent launches the
implant as `...\oaev-implant-<inject>-agent-<agent>.exe`, so the marker shows in
the event's `image`/`commandLine` or its child's `parentImage`/
`parentCommandLine`. An endpoint alert is then credited to an inject only when
its recovered marker matches that inject, so two injects on the same host are
never cross-attributed. When the marker cannot be recovered (the host's process
events are not indexed), matching degrades to IP + time rather than rejecting.

On a Wazuh + Sysmon deployment, point it at the **alerts index itself**
(`WAZUH_EVENTS_INDEX=wazuh-alerts-*`): Sysmon event 1 is indexed there. Richer
ancestry lives in the archives (`wazuh-archives-*`, requires `logall_json` and
the filebeat archives module), usable here too when enabled.

## Requirements

- OpenAEV with API access and a token (see "OpenAEV identity" below).
- Wazuh 4.x with the **indexer** (OpenSearch) reachable on `:9200`.
- A read-only indexer user restricted to the alerts index.
- The indexer CA certificate (Wazuh ships a self-signed CA) to verify TLS.

### Wazuh read-only user

Create an internal user in the Wazuh indexer with read access to
`wazuh-alerts-*` only, and use it as `WAZUH_USERNAME` / `WAZUH_PASSWORD`. Never
use `admin`.

### OpenAEV identity

Registering a collector requires a token with the capability to create a
collector (`POST /api/collectors`). Use a dedicated service account with the
required permission rather than a personal admin token.

## Configuration

Settings are read, in order of precedence, from `src/.env`, then `src/config.yml`,
then environment variables. Copy a sample and fill it in:

```bash
cp src/config.yml.sample src/config.yml   # or: cp src/.env.sample src/.env
```

| Setting (env) | Required | Default | Description |
|---|---|---|---|
| `OPENAEV_URL` | yes | — | OpenAEV base URL (routable from the container) |
| `OPENAEV_TOKEN` | yes | — | OpenAEV API token (service account) |
| `OPENAEV_TENANT_ID` | no | — | Tenant UUID (EE multi-tenancy only) |
| `COLLECTOR_ID` | yes | a fixed UUID | Unique UUIDv4 for this collector |
| `COLLECTOR_NAME` | no | `Wazuh` | Display name |
| `COLLECTOR_PERIOD` | no | `PT1M` | Run interval (ISO 8601) |
| `WAZUH_BASE_URL` | yes | `https://localhost:9200` | Wazuh indexer REST endpoint |
| `WAZUH_USERNAME` / `WAZUH_PASSWORD` | yes* | — | Indexer basic-auth read-only user |
| `WAZUH_ALERTS_INDEX` | no | `wazuh-alerts-*` | Alerts index pattern |
| `WAZUH_CA_CERT` | no | — | CA bundle to verify the indexer TLS cert |
| `WAZUH_VERIFY_SSL` | no | `true` | Lab only: set `false` to skip TLS verify |
| `WAZUH_DASHBOARD_URL` | no | derived | Dashboard base URL for trace links |
| `WAZUH_QUERY_TEMPLATE` | no | built-in | Override the Lucene correlation query |
| `WAZUH_EVENTS_INDEX` | no | — (off) | Implant-marker drilldown; set to `wazuh-alerts-*` to enable (see below) |
| `WAZUH_TIME_WINDOW` | no | `PT1H` | Search window when no dates given |
| `WAZUH_MAX_RETRY` / `WAZUH_OFFSET` | no | `3` / `PT30S` | Detection-latency retry budget |

\* Basic auth is the normal Wazuh method. `API_KEY` / `PKI` are inherited from the
OpenSearch client and only apply if your indexer is configured for them.

## Customizing the alert query

Candidate alerts are fetched with a Lucene `query_string` rendered from a
template; the `timestamp` range is always applied separately. Override it with
`WAZUH_QUERY_TEMPLATE` (placeholders: `{source_ips}` `{target_ips}`
`{implant_urls}` `{implant_names}` `{start_date}` `{end_date}` `{time_window}`
`{alerts_index}`). Built-in default query:

```
(data.srcip:({source_ips}) OR agent.ip:({source_ips}) OR data.win.eventdata.sourceIp:({source_ips})) OR (data.dstip:({target_ips}) OR data.win.eventdata.destinationIp:({target_ips})) OR (data.url:({implant_urls}) OR full_log:({implant_urls})) OR (data.win.eventdata.commandLine:({implant_names}) OR data.win.eventdata.parentCommandLine:({implant_names}) OR data.command:({implant_names}) OR full_log:({implant_names}))
```

## Run

### Docker (recommended)

```bash
cp src/.env.sample .env   # fill it in; mount the CA if you verify TLS
docker compose up -d
docker compose logs -f
```

To trust the Wazuh CA, uncomment the `volumes:` block in `docker-compose.yml`
and set `WAZUH_CA_CERT=/certs/wazuh-root-ca.pem`.

### Local (development)

```bash
poetry install
cp src/config.yml.sample src/config.yml   # fill it in
poetry run python -m src
```

## Development

```bash
poetry install
poetry run pytest                 # unit tests (285 passed, 4 skipped; see PORTING.md)
poetry run pre-commit run -a      # black / isort / flake8 / mypy / ruff
```

Integration tests hit a real indexer: see `tests_integration/`.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
