"""
Pydantic Models for Backend API

Defines data models for request/response validation
and database document schemas.
"""

from datetime import datetime
from typing import List, Optional, Dict, Any
from pydantic import BaseModel, Field
from enum import Enum


# =============================================================================
# Enums
# =============================================================================

class Protocol(str, Enum):
    """Supported protocols."""
    SSH = "ssh"
    HTTP = "http"
    HTTPS = "https"
    FTP = "ftp"
    TELNET = "telnet"
    SMB = "smb"


class IOCType(str, Enum):
    """Indicator of Compromise types."""
    IP = "ip"
    DOMAIN = "domain"
    URL = "url"
    HASH_MD5 = "hash_md5"
    HASH_SHA256 = "hash_sha256"
    EMAIL = "email"


class RiskLevel(str, Enum):
    """Risk level classifications."""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class PatternType(str, Enum):
    """Attack pattern types."""
    BRUTE_FORCE = "brute_force"
    CREDENTIAL_STUFFING = "credential_stuffing"
    COMMAND_INJECTION = "command_injection"
    MALWARE_DISTRIBUTION = "malware_distribution"
    RECONNAISSANCE = "reconnaissance"
    DATA_EXFILTRATION = "data_exfiltration"


# =============================================================================
# Attack Models
# =============================================================================

class AttackBase(BaseModel):
    """Base attack model."""
    source_ip: str
    node_id: str
    protocol: str
    timestamp: Optional[str] = None


class AttackCreate(AttackBase):
    """Model for creating new attack records."""
    username: Optional[str] = None
    password: Optional[str] = None
    commands: List[str] = []
    urls: List[str] = []
    payload: Optional[str] = None
    session_duration: Optional[float] = None
    country: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None


class AttackRecord(AttackBase):
    """Full attack record model."""
    id: str
    username: Optional[str] = None
    password: Optional[str] = None
    commands: List[str] = []
    urls: List[str] = []
    payload: Optional[str] = None
    session_duration: Optional[float] = None
    country: Optional[str] = None
    city: Optional[str] = None
    asn: Optional[str] = None
    
    class Config:
        from_attributes = True


# =============================================================================
# IOC Models
# =============================================================================

class IOCBase(BaseModel):
    """Base IOC model."""
    type: str
    value: str


class IOCCreate(IOCBase):
    """Model for creating IOC records."""
    risk_score: float = 0.0
    source: str = "honeypot"
    tags: List[str] = []
    context: Optional[Dict[str, Any]] = None


class IOCRecord(IOCBase):
    """Full IOC record model."""
    id: str
    first_seen: str
    last_seen: str
    count: int
    risk_score: float
    source: str = "honeypot"
    tags: List[str] = []
    
    class Config:
        from_attributes = True


# =============================================================================
# Pattern Models
# =============================================================================

class PatternBase(BaseModel):
    """Base pattern model."""
    pattern_type: str
    description: str


class PatternCreate(PatternBase):
    """Model for creating pattern records."""
    indicators: List[str] = []
    source_ips: List[str] = []
    attack_count: int = 0
    risk_level: str = "medium"


class PatternRecord(PatternBase):
    """Full pattern record model."""
    id: str
    indicators: List[str] = []
    attack_count: int
    first_seen: str
    last_seen: Optional[str] = None
    risk_level: str
    
    class Config:
        from_attributes = True


# =============================================================================
# Threat Score Models
# =============================================================================

class ThreatScore(BaseModel):
    """Threat score model for attacker IPs."""
    ip: str
    score: float = Field(ge=0, le=10)
    attack_count: int
    protocols_used: List[str]
    brute_force_attempts: int
    unique_usernames: int
    command_diversity: float
    nodes_targeted: int
    first_seen: str
    last_seen: str
    risk_level: str


# =============================================================================
# Statistics Models
# =============================================================================

class StatsOverview(BaseModel):
    """Overview statistics model."""
    total_attacks: int
    unique_ips: int
    attacks_today: int
    attacks_per_hour: float
    active_honeypots: int
    top_protocol: str
    timestamp: str


class HoneypotStats(BaseModel):
    """Per-honeypot statistics model."""
    node_id: str
    node_type: str
    protocol: str
    total_attacks: int
    unique_ips: int
    active_connections: int
    last_attack: Optional[str]


class TimelinePoint(BaseModel):
    """Single point in attack timeline."""
    timestamp: str
    count: int


class GeoStats(BaseModel):
    """Geographic attack statistics."""
    country: str
    attacks: int
    unique_ips: int


# =============================================================================
# Response Models
# =============================================================================

class PaginatedResponse(BaseModel):
    """Generic paginated response."""
    items: List[Any]
    total: int
    page: int
    page_size: int
    pages: int


class ErrorResponse(BaseModel):
    """Error response model."""
    error: str
    detail: Optional[str] = None
    timestamp: str = Field(default_factory=lambda: datetime.utcnow().isoformat())
