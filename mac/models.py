"""Pydantic domain models for events."""

from datetime import datetime
from enum import Enum
from typing import Any, Optional

from pydantic import BaseModel, Field, IPvAnyAddress, field_validator


class SourceType(str, Enum):
    NGINX_ACCESS = "nginx_access_log"
    APACHE_ACCESS = "apache_access_log"
    SYSLOG = "syslog"
    THREAT_INTEL = "threat_intel"
    CSV = "csv"
    NETFLOW = "netflow"
    WAF = "waf_log"
    DATASET = "dataset"


class RawEvent(BaseModel):
    source_type: SourceType
    raw_payload: str | dict[str, Any]
    collected_at: datetime = Field(default_factory=datetime.utcnow)
    source_id: Optional[str] = None


class GeoInfo(BaseModel):
    country: Optional[str] = None
    city: Optional[str] = None
    lat: Optional[float] = None
    lng: Optional[float] = None
    asn: Optional[str] = None


class ReputationInfo(BaseModel):
    is_malicious: bool = False
    threat_score: float = 0.0
    sources: list[str] = Field(default_factory=list)
    tags: list[str] = Field(default_factory=list)


class UriMeta(BaseModel):
    depth: int = 0
    is_admin_path: bool = False
    extension: Optional[str] = None
    query_params: dict[str, str] = Field(default_factory=dict)


class UserAgentInfo(BaseModel):
    browser: Optional[str] = None
    os: Optional[str] = None
    device: Optional[str] = None
    is_bot: bool = False
    raw: Optional[str] = None


class NormalizedEvent(BaseModel):
    source_type: SourceType
    timestamp: datetime
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    method: Optional[str] = None
    uri: Optional[str] = None
    status_code: Optional[int] = None
    bytes_sent: Optional[int] = None
    user_agent: Optional[str] = None
    protocol: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    raw_line: Optional[str] = None
    extra: dict[str, Any] = Field(default_factory=dict)

    @field_validator("src_ip", "dst_ip")
    @classmethod
    def validate_ip(cls, v: Optional[str]) -> Optional[str]:
        if v is None:
            return v
        try:
            IPvAnyAddress(v)
            return v
        except ValueError:
            return None


class EnrichedEvent(NormalizedEvent):
    geo: Optional[GeoInfo] = None
    reputation: Optional[ReputationInfo] = None
    uri_meta: Optional[UriMeta] = None
    user_agent_info: Optional[UserAgentInfo] = None
    enriched_at: datetime = Field(default_factory=datetime.utcnow)


class ErrorEvent(BaseModel):
    agent: str
    error: str
    payload: Optional[str | dict] = None
    timestamp: datetime = Field(default_factory=datetime.utcnow)
