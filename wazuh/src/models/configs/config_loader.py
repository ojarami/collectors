"""Base class for global config models."""

from pathlib import Path

from pydantic import Field
from pydantic_settings import (
    BaseSettings,
    DotEnvSettingsSource,
    EnvSettingsSource,
    PydanticBaseSettingsSource,
    YamlConfigSettingsSource,
)
from pyoaev.configuration import Configuration  # type: ignore[import-untyped]
from src.models.configs import (
    ConfigBaseSettings,
    _ConfigLoaderCollector,
    _ConfigLoaderOAEV,
    _ConfigLoaderWazuh,
)


class ConfigLoaderCollector(_ConfigLoaderCollector):
    """Basic collector configurations.

    Extends the base collector configuration with specific default values
    for the Wazuh collector instance.
    """

    id: str = Field(
        alias="Collector_ID",
        default="wazuh--dc325866-c75b-4998-a212-0eab523595dc",
        description="A unique UUIDv4 identifier for this collector instance.",
    )
    name: str = Field(
        alias="Collector_NAME",
        default="Wazuh",
        description="Name of the collector.",
    )
    platform_description: str | None = Field(
        alias="COLLECTOR_PLATFORM_DESCRIPTION",
        default=(
            "Wazuh, the open source SIEM and XDR platform. "
            "Automatically registered by the Wazuh collector, which matches "
            "Wazuh alerts to validate detection "
            "expectations."
        ),
        description="Description applied to the security platform auto-created by the collector.",
    )
    platform_tags: list[str] | None = Field(
        alias="COLLECTOR_PLATFORM_TAGS",
        default=["siem", "wazuh"],
        description="Tag names applied to the security platform auto-created by the collector.",
    )


class ConfigLoader(ConfigBaseSettings):
    """Configuration loader for the collector.

    Main configuration class that combines OpenAEV, collector, and Wazuh
    settings. Supports loading from YAML files, environment variables, and
    provides methods for converting to daemon-compatible format.
    """

    openaev: _ConfigLoaderOAEV = Field(
        default_factory=_ConfigLoaderOAEV,  # type: ignore[unused-ignore]
        description="OpenAEV configurations.",
    )
    collector: ConfigLoaderCollector = Field(
        default_factory=ConfigLoaderCollector,  # type: ignore[unused-ignore]
        description="Collector configurations.",
    )
    wazuh: _ConfigLoaderWazuh = Field(
        default_factory=_ConfigLoaderWazuh,
        description="Wazuh configurations.",
    )

    @classmethod
    def settings_customise_sources(
        cls,
        settings_cls: type[BaseSettings],
        init_settings: PydanticBaseSettingsSource,
        env_settings: PydanticBaseSettingsSource,
        dotenv_settings: PydanticBaseSettingsSource,
        file_secret_settings: PydanticBaseSettingsSource,
    ) -> tuple[PydanticBaseSettingsSource]:
        """Pydantic settings customisation sources.

        Defines the priority order for loading configuration settings:
        1. .env file (if exists)
        2. config.yml file (if exists)
        3. Environment variables (fallback)

        Args:
            settings_cls: The settings class being configured.
            init_settings: Initialization settings source.
            env_settings: Environment variables settings source.
            dotenv_settings: .env file settings source.
            file_secret_settings: File secrets settings source.

        Returns:
            Tuple containing the selected settings source.

        """
        env_path = Path(__file__).parents[2] / ".env"
        yaml_path = Path(__file__).parents[2] / "config.yml"

        if env_path.exists():
            return (
                DotEnvSettingsSource(
                    settings_cls,
                    env_file=env_path,
                    env_ignore_empty=True,
                    env_file_encoding="utf-8",
                ),
            )
        elif yaml_path.exists():
            return (
                YamlConfigSettingsSource(
                    settings_cls,
                    yaml_file=yaml_path,
                    yaml_file_encoding="utf-8",
                ),
            )
        else:
            return (
                EnvSettingsSource(
                    settings_cls,
                    env_ignore_empty=True,
                ),
            )

    def to_daemon_config(self) -> Configuration:
        """Convert the nested configuration to the list of config hints expected by BaseDaemon.

        Flattens the nested configuration structure into a dictionary format
        that can be consumed by the collector daemon infrastructure.

        Returns:
            Dictionary with flattened configuration keys and values suitable
            for daemon initialization.

        """
        return Configuration(
            config_hints={
                # OpenAEV configuration (flattened)
                "openaev_url": {"data": str(self.openaev.url)},
                "openaev_token": {"data": self.openaev.token},
                "openaev_tenant_id": {"data": self.openaev.tenant_id},
                # Collector configuration (flattened)
                "collector_id": {"data": self.collector.id},
                "collector_name": {"data": self.collector.name},
                "collector_platform": {"data": self.collector.platform},
                "collector_platform_description": {
                    "data": self.collector.platform_description
                },
                "collector_platform_tags": {"data": self.collector.platform_tags},
                "collector_log_level": {"data": self.collector.log_level},
                "collector_period": {
                    "data": int(self.collector.period.total_seconds()),  # type: ignore[union-attr]
                    "is_number": True,
                },
                "collector_icon_filepath": {"data": self.collector.icon_filepath},
                # Wazuh configuration (flattened)
                "wazuh_base_url": {"data": str(self.wazuh.base_url)},
                "wazuh_authentication_type": {"data": self.wazuh.authentication_type},
                "wazuh_api_key": {
                    "data": (
                        self.wazuh.api_key.get_secret_value()
                        if self.wazuh.api_key
                        else None
                    )
                },
                "wazuh_username": {"data": self.wazuh.username},
                "wazuh_password": {
                    "data": (
                        self.wazuh.password.get_secret_value()
                        if self.wazuh.password
                        else None
                    )
                },
                "wazuh_alerts_index": {"data": self.wazuh.alerts_index},
                "wazuh_query_template": {"data": self.wazuh.query_template},
                "wazuh_events_index": {"data": self.wazuh.events_index},
                "wazuh_dashboard_url": {"data": self.wazuh.dashboard_url},
                "wazuh_time_window": {"data": self.wazuh.time_window},
                "wazuh_max_retry": {"data": self.wazuh.max_retry},
                "wazuh_offset": {"data": self.wazuh.offset},
                "wazuh_verify_ssl": {"data": self.wazuh.verify_ssl},
                "wazuh_ca_cert": {"data": self.wazuh.ca_cert},
                "wazuh_client_cert": {"data": self.wazuh.client_cert},
                "wazuh_client_key": {
                    "data": (
                        self.wazuh.client_key.get_secret_value()
                        if self.wazuh.client_key
                        else None
                    )
                },
            },
            config_base_model=self,
        )
