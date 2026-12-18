"""Tests for the Wazuh trace service."""

from unittest.mock import Mock

import pytest
from src.collector.models import ExpectationResult
from src.services.exception import WazuhValidationError
from src.services.trace_service import WazuhTraceService
from tests.services.fixtures.factories import create_test_config


def _make_expectation(sig_type: str = "source_ipv4_address", value: str = "1.2.3.4"):
    """Build a mock expectation with a single signature."""
    signature = Mock()
    signature.type.value = sig_type
    signature.value = value
    expectation = Mock()
    expectation.inject_expectation_signatures = [signature]
    return expectation


def _make_result(matching_data: dict) -> ExpectationResult:
    """Build a valid ExpectationResult with a matched alert."""
    return ExpectationResult(
        expectation_id="exp-1",
        is_valid=True,
        expectation=_make_expectation(),
        matched_alerts=[matching_data],
    )


class TestWazuhTraceService:
    """Test cases for WazuhTraceService."""

    def test_init_without_config_raises(self):
        """Initialization without a config raises a validation error."""
        with pytest.raises(WazuhValidationError):
            WazuhTraceService(config=None)

    def test_init_reuses_given_client(self):
        """A given client is reused, so the collector builds and logs a single one."""
        client_api = Mock()

        service = WazuhTraceService(create_test_config(), client_api=client_api)

        assert service.client_api is client_api

    def test_create_traces_from_results_success(self):
        """A valid result produces a single trace with a source-IP alert name."""
        service = WazuhTraceService(config=create_test_config())
        result = _make_result({"source_ipv4_address": {"data": "1.2.3.4"}})

        traces = service.create_traces_from_results([result], "wazuh--collector")

        assert len(traces) == 1  # noqa: S101
        trace = traces[0]
        assert trace.inject_expectation_trace_expectation == "exp-1"  # noqa: S101
        assert (
            trace.inject_expectation_trace_source_id == "wazuh--collector"
        )  # noqa: S101
        assert "Source IP" in trace.inject_expectation_trace_alert_name  # noqa: S101
        assert trace.inject_expectation_trace_alert_link.startswith(
            "http"
        )  # noqa: S101

    def test_trace_links_to_matched_rule_name_and_dashboard(self):
        """With an alert id, the trace is named after the matched rule and links
        to the Wazuh dashboard.

        NOTE(port): a per-alert Wazuh dashboard deep link is pending (see
        PORTING.md); the link is currently the dashboard base URL.
        """
        service = WazuhTraceService(config=create_test_config())
        result = _make_result(
            {
                "source_ipv4_address": {"data": "192.0.2.10"},
                "_alert_id": "abc123-uuid",
                "_rule_name": "Potential PowerShell HackTool Script by Author",
            }
        )

        trace = service.create_traces_from_results([result], "wazuh--collector")[0]

        assert (  # noqa: S101
            trace.inject_expectation_trace_alert_name
            == "Potential PowerShell HackTool Script by Author"
        )
        link = trace.inject_expectation_trace_alert_link
        assert link.startswith("http")  # noqa: S101
        assert "query=" not in link  # noqa: S101  no Kibana-style deep link

    def test_alert_url_used_verbatim_for_colocated_dashboard(self):
        """dashboard.alert.url is used as-is when WAZUH_DASHBOARD_URL is unset AND the
        alert host is the Wazuh host (a co-located Wazuh dashboard).

        It is the canonical Wazuh link (a SOAR/connector uses it), correct by
        virtue of Wazuh dashboard's server.publicBaseUrl. A host that is NOT the Wazuh
        host cannot be verified as the real Wazuh dashboard and is not trusted verbatim
        (see test_client_readiness TestTraceLinkSafety.rogue_host).
        """
        config = create_test_config()
        config.wazuh.dashboard_url = None
        service = WazuhTraceService(config=config)
        alert_url = (
            "http://test-wazuh.example.com:5601/app/security/alerts/redirect/"
            "abc123-uuid?index=.alerts-security.alerts-default&timestamp=2026-09-23T07:32:23.656Z"
        )
        result = _make_result(
            {"source_ipv4_address": {"data": "192.0.2.10"}, "_alert_url": alert_url}
        )
        link = service.create_traces_from_results([result], "c")[
            0
        ].inject_expectation_trace_alert_link
        assert link == alert_url  # noqa: S101

    def test_alert_url_host_rebased_onto_configured_dashboard_url(self):
        """With WAZUH_DASHBOARD_URL set, only the host/scheme of the alert URL is
        rebased (path/query preserved) - the operator override for a wrong or
        unset server.publicBaseUrl, without guessing private/public."""
        config = create_test_config()
        config.wazuh.dashboard_url = "http://dashboard.example.com:5601"
        service = WazuhTraceService(config=config)
        alert_url = (
            "http://dashboard.internal:5601/app/security/alerts/redirect/"
            "abc123-uuid?index=.alerts-security.alerts-default&timestamp=2026-09-23T07:32:23.656Z"
        )
        result = _make_result(
            {"source_ipv4_address": {"data": "192.0.2.10"}, "_alert_url": alert_url}
        )
        link = service.create_traces_from_results([result], "c")[
            0
        ].inject_expectation_trace_alert_link
        assert link.startswith(
            "http://dashboard.example.com:5601/app/security/alerts/redirect/"
        )  # noqa: S101
        assert "abc123-uuid" in link  # noqa: S101
        assert "index=.alerts-security.alerts-default" in link  # noqa: S101
        assert "dashboard.internal" not in link  # noqa: S101

    def test_trace_link_is_dashboard_base_url(self):
        """WIP: the trace link is the Wazuh dashboard base URL (no Kibana rison
        deep link). A per-alert OpenSearch-Dashboards Discover deep link is a
        documented TODO (see PORTING.md)."""
        service = WazuhTraceService(config=create_test_config())
        result = _make_result(
            {
                "source_ipv4_address": {"data": "192.0.2.10"},
                "_alert_id": "abc123-uuid",
                "_rule_name": "Credential Acquisition via Registry Hive Dumping",
                "_alert_time": "2026-09-23T07:32:23.660Z",
            }
        )

        link = service.create_traces_from_results([result], "c")[
            0
        ].inject_expectation_trace_alert_link

        assert link == service._derive_dashboard_base_url()  # noqa: S101
        assert "query=" not in link and "timerange=" not in link  # noqa: S101

    def test_create_traces_target_ip_alert_name(self):
        """A target-IP match yields a target-IP alert name."""
        service = WazuhTraceService(config=create_test_config())
        result = _make_result({"target_ipv4_address": {"data": "10.0.0.1"}})

        traces = service.create_traces_from_results([result], "wazuh--collector")

        assert (
            "Target IP" in traces[0].inject_expectation_trace_alert_name
        )  # noqa: S101

    def test_create_traces_generic_alert_name(self):
        """A non-IP match yields the generic alert name."""
        service = WazuhTraceService(config=create_test_config())
        result = _make_result({"parent_process_name": {"data": "x.exe"}})

        traces = service.create_traces_from_results([result], "wazuh--collector")

        name = traces[0].inject_expectation_trace_alert_name
        assert name == "Wazuh Detection Alert"  # noqa: S101

    def test_create_traces_empty_collector_id_raises(self):
        """An empty collector_id raises a validation error."""
        service = WazuhTraceService(config=create_test_config())
        with pytest.raises(WazuhValidationError):
            service.create_traces_from_results([], "")

    def test_create_traces_non_list_raises(self):
        """A non-list results argument raises a validation error."""
        service = WazuhTraceService(config=create_test_config())
        with pytest.raises(WazuhValidationError):
            service.create_traces_from_results("nope", "wazuh--collector")

    def test_create_traces_no_valid_results(self):
        """Invalid results (no matches) produce no traces."""
        service = WazuhTraceService(config=create_test_config())
        invalid = ExpectationResult(
            expectation_id="exp-2", is_valid=False, matched_alerts=None
        )
        assert service.create_traces_from_results([invalid], "c") == []  # noqa: S101

    def test_create_traces_dashboard_url_used(self):
        """When dashboard_url is configured it is used for the trace link."""
        config = create_test_config()
        config.wazuh.dashboard_url = "https://dashboard.example.com:5601"
        service = WazuhTraceService(config=config)
        result = _make_result({"source_ipv4_address": {"data": "1.2.3.4"}})

        traces = service.create_traces_from_results([result], "wazuh--collector")

        assert traces[0].inject_expectation_trace_alert_link.startswith(  # noqa: S101
            "https://dashboard.example.com:5601"
        )

    def test_derive_dashboard_base_url_uses_configured_url(self):
        """A configured dashboard_url is used verbatim (trailing slash trimmed)."""
        config = create_test_config()
        config.wazuh.dashboard_url = "https://dashboard.example.com:5601/"
        service = WazuhTraceService(config=config)

        assert (  # noqa: S101
            service._derive_dashboard_base_url() == "https://dashboard.example.com:5601"
        )

    def test_derive_dashboard_base_url_rewrites_9200_to_5601(self):
        """Without dashboard_url, the Wazuh indexer :9200 port becomes Wazuh dashboard :5601."""
        config = create_test_config()
        config.wazuh.dashboard_url = None
        config.wazuh.base_url = "https://es.example.com:9200"
        service = WazuhTraceService(config=config)

        assert (  # noqa: S101
            service._derive_dashboard_base_url() == "https://es.example.com:5601"
        )

    def test_derive_dashboard_base_url_rewrites_non_default_port(self):
        """Any explicit port (not only 9200) is rewritten to Wazuh dashboard :5601."""
        config = create_test_config()
        config.wazuh.dashboard_url = None
        config.wazuh.base_url = "https://es.example.com:443"
        service = WazuhTraceService(config=config)

        assert (  # noqa: S101
            service._derive_dashboard_base_url() == "https://es.example.com:5601"
        )

    def test_derive_dashboard_base_url_without_port_falls_back(self):
        """With no explicit port the Wazuh indexer URL is returned unchanged.

        The heuristic must not silently invent a :5601 port when base_url has
        none (e.g. a host behind a reverse proxy); the operator is expected to
        set WAZUH_DASHBOARD_URL instead.
        """
        config = create_test_config()
        config.wazuh.dashboard_url = None
        config.wazuh.base_url = "https://es.example.com"
        service = WazuhTraceService(config=config)

        assert (  # noqa: S101
            service._derive_dashboard_base_url() == "https://es.example.com"
        )

    def test_derive_dashboard_base_url_strips_credentials(self):
        """Userinfo in base_url must never leak into the derived Wazuh dashboard URL."""
        config = create_test_config()
        config.wazuh.dashboard_url = None
        config.wazuh.base_url = "https://user:secret@es.example.com:9200"
        service = WazuhTraceService(config=config)

        derived = service._derive_dashboard_base_url()
        assert derived == "https://es.example.com:5601"  # noqa: S101
        assert "secret" not in derived  # noqa: S101
        assert "user" not in derived  # noqa: S101

    def test_derive_dashboard_base_url_strips_credentials_without_port(self):
        """Credentials are stripped even on the no-port fallback path."""
        config = create_test_config()
        config.wazuh.dashboard_url = None
        config.wazuh.base_url = "https://user:secret@es.example.com"
        service = WazuhTraceService(config=config)

        derived = service._derive_dashboard_base_url()
        assert derived == "https://es.example.com"  # noqa: S101
        assert "secret" not in derived  # noqa: S101

    def test_create_traces_heuristic_link_uses_dashboard_base(self):
        """End to end, a :9200 base_url without dashboard_url yields the :5601
        dashboard base URL as the trace link."""
        config = create_test_config()
        config.wazuh.dashboard_url = None
        config.wazuh.base_url = "https://es.example.com:9200"
        service = WazuhTraceService(config=config)
        result = _make_result({"source_ipv4_address": {"data": "1.2.3.4"}})

        traces = service.create_traces_from_results([result], "wazuh--collector")

        assert (  # noqa: S101
            traces[0].inject_expectation_trace_alert_link
            == "https://es.example.com:5601"
        )

    def test_get_service_info(self):
        """The service exposes detection-only metadata."""
        service = WazuhTraceService(config=create_test_config())
        info = service.get_service_info()
        assert info["creates_detection_traces"] is True  # noqa: S101
        assert info["creates_prevention_traces"] is False  # noqa: S101
