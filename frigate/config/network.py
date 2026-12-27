import logging

from pydantic import Field, field_validator, model_validator

from frigate.const import INTERNAL_VOD_PORT
from frigate.util.config import parse_listen_address

from .base import FrigateBaseModel

logger = logging.getLogger(__name__)

__all__ = ["IPv6Config", "ListenConfig", "NetworkingConfig"]


class IPv6Config(FrigateBaseModel):
    enabled: bool = Field(
        default=False,
        title="Enable IPv6",
        description="Enable IPv6 support for Frigate services (API and UI) where applicable.",
    )


class ListenConfig(FrigateBaseModel):
    external: int | str = Field(
        default=8971,
        title="External port",
        description="External listening port for Frigate (default 8971).",
    )

    @model_validator(mode="before")
    @classmethod
    def drop_legacy_internal(cls, data):
        if isinstance(data, dict) and "internal" in data:
            logger.warning(
                "networking.listen.internal is ignored because the unauthenticated port 5000 endpoint has been removed."
            )
            data = dict(data)
            data.pop("internal", None)
        return data

    # Runs before pydantic coerces a bool to an int port, which
    # get_nginx_settings.py rejects when it reads the raw YAML
    @field_validator("external", mode="before")
    @classmethod
    def validate_listen(cls, value: int | str) -> int | str:
        return parse_listen_address(value)[0]

    @property
    def external_port(self) -> int:
        return parse_listen_address(self.external)[1]

    @model_validator(mode="after")
    def validate_external_port(self) -> "ListenConfig":
        if self.external_port == INTERNAL_VOD_PORT:
            raise ValueError(
                f"external cannot use reserved internal VOD port {INTERNAL_VOD_PORT}"
            )

        return self


class NetworkingConfig(FrigateBaseModel):
    ipv6: IPv6Config = Field(
        default_factory=IPv6Config,
        title="IPv6 configuration",
        description="IPv6-specific settings for Frigate network services.",
    )
    listen: ListenConfig = Field(
        default_factory=ListenConfig,
        title="Listening ports configuration",
        description="Configuration for internal and external listening ports. This is for advanced users. For the majority of use cases it's recommended to change the ports section of your Docker compose file.",
    )
