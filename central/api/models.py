"""Pydantic models for Central Admin and Sensor APIs."""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field


class JoinCodeCreateRequest(BaseModel):
    sensor_id: str = Field(pattern=r"^(pi|vm-a|vm-b|vm-c)$")
    central_lab_ip: str | None = Field(default=None, max_length=64)


class JoinCodeResponse(BaseModel):
    sensor_id: str
    code: str
    expires_at: str
    central_lab_ip: str
    fingerprint: str
    join_command: str


class SensorJoinRequest(BaseModel):
    code: str = Field(min_length=8, max_length=64)
    arch: str = Field(default="unknown", max_length=32)
    lab_ip: str = Field(default="", max_length=64)


class SensorJoinResponse(BaseModel):
    sensor_id: str
    token: str
    ca_crt: str
    client_crt: str
    client_key: str
    logstash_host: str
    logstash_port: int


class SensorHeartbeatRequest(BaseModel):
    sensor_id: str = Field(pattern=r"^(pi|vm-a|vm-b|vm-c)$")
    lab_ip: str = Field(max_length=64)
    lab_mac: str = Field(default="", max_length=32)
    arch: str = Field(default="unknown", max_length=32)
    memory_total_mb: int = Field(default=0, ge=0)
    memory_used_mb: int = Field(default=0, ge=0)
    running_device: str | None = Field(default=None, max_length=64)
    device_status: str = Field(default="stopped", max_length=32)
    applied_action_ids: list[str] = Field(default_factory=list)
    unsupported_action_ids: list[str] = Field(default_factory=list)
    confirmed_reset_nonce: int = Field(default=0, ge=0)


class SensorHeartbeatResponse(BaseModel):
    desired_device: str | None
    settings: dict[str, Any] | None
    active_actions: list[dict[str, Any]] = Field(default_factory=list)
    reset_nonce: int = 0


class AssignDeviceRequest(BaseModel):
    device_id: str | None = Field(default=None, max_length=64)
    overrides: dict[str, Any] = Field(default_factory=dict)


class SensorSettingsRequest(BaseModel):
    hostname: str | None = Field(default=None, max_length=63)
    serial: str | None = Field(default=None, max_length=64)
    username: str | None = Field(default=None, max_length=64)
    password: str | None = Field(default=None, max_length=64)


class ConfigUpdateRequest(BaseModel):
    session_quiet_seconds: int = Field(ge=10, le=3600)


class SimulatorPackRequest(BaseModel):
    central_lab_ip: str | None = Field(default=None, max_length=64)


class SimulatorPreflightRequest(BaseModel):
    marker: str = Field(min_length=4, max_length=64)


class AdaptationConfigRequest(BaseModel):
    demo_mode: bool
