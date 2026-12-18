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

> **Status: work in progress, not yet validated end-to-end.** The common
> correlation path (IP + time + command-line implant marker) is implemented; the
> test suite and the advanced process-event drilldown still need a Wazuh-specific
> pass. Do not treat this as production-ready until the checklist in `PORTING.md`
> is green.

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
| `WAZUH_EVENTS_INDEX` | no | — (off) | Advanced drilldown; see `PORTING.md` |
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
poetry run pytest                 # unit tests (see PORTING.md: suite not yet ported)
poetry run pre-commit run -a      # black / isort / flake8 / mypy / ruff
```

Integration tests hit a real indexer: see `tests_integration/`.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
