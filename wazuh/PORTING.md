# Porting notes — `elastic` → `wazuh`

This collector was ported from the official OpenAEV
[`elastic`](https://github.com/OpenAEV-Platform/collectors/tree/main/elastic)
collector, chosen because the **Wazuh indexer is OpenSearch**: the Elasticsearch
REST client, authentication (`USER_PASSWORD` + CA / `API_KEY` / `PKI`), the
`CollectorDaemon` wiring, the expectation service/manager, the retry window and
the signature-compat shim are reused verbatim. Only the alert **schema** and the
platform metadata were adapted.

## Field mapping (ECS → Wazuh alert)

Applied in `src/services/models.py` (`WazuhResponse.from_raw_response`) and the
default query in `src/services/client_api.py` (`DEFAULT_QUERY_TEMPLATE`).

| Purpose | Elastic (ECS) | Wazuh (`wazuh-alerts-*`) |
|---|---|---|
| Event time | `@timestamp` | `timestamp` |
| Alerts index | `.alerts-security.alerts-*` | `wazuh-alerts-*` |
| Source IP | `source.ip`, `client.ip` | `data.srcip`, `data.win.eventdata.sourceIp` |
| Host IPs | `host.ip` | `agent.ip` |
| Dest IP | `destination.ip`, `server.ip` | `data.dstip`, `data.win.eventdata.destinationIp` |
| Host name | `host.name` | `agent.name` |
| Process id | `process.pid` | `data.win.eventdata.processId` |
| Process GUID (ancestry seed) | `process.entity_id` | `data.win.eventdata.processGuid` |
| Implant marker lands in | `url.path`, process cmdline | `data.win.eventdata.commandLine` / `parentCommandLine`, `data.command`, `data.url` |
| Rule name | `kibana.alert.rule.name` | `rule.description` |
| Severity | `kibana.alert.severity` | `rule.level` |
| Event type | `event.category/action` | `rule.groups`, `data.win.system.eventID` |
| Alert id | `kibana.alert.uuid` | document `_id` |
| Alert URL | `kibana.alert.url` | `dashboard.alert.url` (else dashboard link built by the trace service) |

## Changed vs. inherited

**Changed for Wazuh:**
- `manifest-metadata.json`, `pyproject.toml` (name/author), README, `LICENSE`.
- `src/models/configs/wazuh_configs.py` — defaults: `wazuh-alerts-*`,
  `events_index` off by default, `dashboard_url`; descriptions reworded.
- `src/models/configs/config_loader.py` — collector id/name/tags/description/icon.
- `src/services/models.py` — the alert field mapping (table above).
- `src/services/client_api.py` — `DEFAULT_QUERY_TEMPLATE`, `timestamp` (was
  `@timestamp`), default index.
- `src/services/trace_service.py` — trace link simplified (see item 5 below).
- `src/config.yml.sample`, `src/.env.sample`, `docker-compose.yml`, `src/img/`.

**Inherited unchanged (reused framework):** `expectation_service.py`,
`expectation_manager.py`, `expectation_handler.py`, `signature_registry.py`,
`signature_compat.py`, `trace_manager.py`, `api_authentication.py`,
`client_api.py` transport/retry/auth, `src/collector/*`, `src/models/configs/*`
base classes, `utils/*`.

## Status

1. **Test suite — done.** `tests/` was carried over from `elastic` and rewritten
   around the Wazuh field mapping: **289 passed, 0 skipped** (`pytest`). The
   implant-marker drilldown tests (item 4) were re-fixtured to the Sysmon shape
   (`data.win.eventdata.image` / `processGuid` / `parentProcessGuid`, event 1)
   and re-enabled — no skips remain. Class names are `TestWazuh*`;
   fixtures/assertions use Wazuh fields (`data.srcip`, `agent.ip`,
   `data.win.eventdata.*`, `timestamp`). The trace tests assert the dashboard
   **base URL** (item 5). Integration tests (`tests_integration/`) are collected
   but marked `integration` (not run by default) and need a real Wazuh indexer.

   *Footgun found while porting (inherited from `elastic`):* the indexer
   `username` field is `pydantic-settings` `validate_by_name=True`, so a plain
   `USERNAME` in the OS environment (always set on Linux/macOS) is picked up as
   the indexer credential. The missing-required-value tests isolate the env with
   `patch.dict(os.environ, ..., clear=True)`. Consider renaming the env binding
   to `WAZUH_USERNAME`-only (drop the bare-name alias) so a stray `USERNAME`
   cannot silently satisfy a required credential at runtime.
2. **Toolchain — done in this fork.** Built on Python 3.14.4: `pytest` green
   (285 passed, 4 skipped). Under the monorepo's shared config the real
   pre-commit gate (black / flake8 / isort / check-yaml) is green and
   `mypy --strict` is clean (the 19 findings inherited from the `elastic` base —
   `oaev_data` dict typing in `converter.py`, `tuple` generics / `str > None` /
   `Any` returns in `client_api.py`, untyped shims in `signature_compat.py`,
   `pyoaev` missing a `py.typed` marker in `config_loader.py` — were closed).
   `types-requests` was added to dev-deps.
3. **End-to-end — done.** Validated against a live OpenAEV + Wazuh lab: with the
   implant-marker drilldown off (`events_index` unset), a launched assessment
   graded **20/20 DETECTION expectations `Detected` (score 100)** with traces,
   correlating on **agent/source/target IP + time**. This also exercised the
   field mapping on real `wazuh-alerts-*` documents (see item 7).
4. **Implant-marker drilldown — ported and validated.** The drilldown
   (`_enrich_alerts_with_source_events`, `_fetch_source_event_marker`,
   `_host_has_process_telemetry`, `_check_events_index` in `client_api.py`) now
   uses the Sysmon schema: process-creation events are `data.win.system.eventID:
   1`, the ancestry climbs by `data.win.eventdata.processGuid` /
   `parentProcessGuid`, the host is `agent.name`, and the marker is read from
   `image` / `parentImage` / `commandLine` / `parentCommandLine`. Still **off by
   default** (`events_index` unset → IP + time). Enable it by pointing
   `WAZUH_EVENTS_INDEX` at `wazuh-alerts-*` (Sysmon event 1 is indexed there) or,
   for fuller ancestry, `wazuh-archives-*` (requires `logall_json`). Its unit
   tests were re-fixtured to the Sysmon shape and re-enabled (no skips remain).
   Validated end-to-end against the live lab: with
   `WAZUH_EVENTS_INDEX=wazuh-alerts-*` the drilldown recovered the implant marker
   for the endpoint alerts and graded 20/20 DETECTION expectations `Detected`,
   with no regression vs. IP + time.
5. **Trace deep link — done.** The per-alert pivot is the alert's own
   `dashboard.alert.url`, validated and, when `WAZUH_DASHBOARD_URL` is set,
   rebased onto the reachable dashboard (`_resolve_alert_url`, kept — it is the
   native, deployment-correct link). When an alert carries no usable
   `dashboard.alert.url`, `_build_trace_url_from_alert_id` /
   `_build_trace_url_from_expectation` deliberately fall back to the dashboard
   **base URL**: a collector-built Discover deep link would need the deployment's
   `wazuh-alerts` index-pattern id and version-specific rison app-state, which
   cannot be emitted safely unvalidated (a Kibana-shaped link is silently ignored
   by the Wazuh dashboard). The inherited, now-unused Kibana rison helpers
   (`_build_alerts_url`, `_rison_str`, `_rison_timerange`) were pruned.
6. **Logo — done.** `src/img/wazuh-logo.png` is the official Wazuh logo.
7. **Wazuh field names — confirmed against the lab decoders** (Sysmon + the
   lab's custom ruleset) during the item-3 run. Sysmon field casing and the
   presence of `data.srcip` vs `data.win.eventdata.sourceIp` still vary by
   ruleset, so verify against the target deployment's decoders.

## Opening the PR

Repo: `OpenAEV-Platform/collectors` (one folder per collector → `wazuh/`).
Flow (from the repo CONTRIBUTING):

1. Open an **issue** proposing the Wazuh collector (draft below); note it first.
2. Fork, add the `wazuh/` folder, confirm the status list above.
3. Signed commits (`git commit -S`), Apache-2.0.
4. PR title in Conventional Commits with scope + issue:
   `feat(wazuh): add Wazuh SIEM collector (#NNN)`
5. Label `community`.

### Draft issue

> **Title:** New collector: Wazuh (SIEM/XDR)
>
> **Body:** Wazuh is a widely deployed open-source SIEM/XDR with no official
> OpenAEV collector. I'd like to contribute one. It targets the Wazuh indexer
> (OpenSearch) `wazuh-alerts-*`, correlates alerts to injects by agent/source/
> target IP + the implant marker in the Sysmon command line, and grades
> detection expectations with traces back to Wazuh. It is ported from the
> `elastic` collector (shared OpenSearch REST + expectation/trace framework),
> with the alert schema adapted to Wazuh. Any preferences on structure before I
> open the PR?
