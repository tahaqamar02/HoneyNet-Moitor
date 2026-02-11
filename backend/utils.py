"""
Utility Functions for Backend Services

Common helpers for:
- IP geolocation lookup
- Hash calculation
- Data validation
- Formatting
"""

import hashlib
import re
import logging
from typing import Optional, Dict, List, Any
from datetime import datetime

logger = logging.getLogger("backend_utils")


# =============================================================================
# IP and Network Utilities
# =============================================================================

def is_valid_ip(ip: str) -> bool:
    """
    Validate IPv4 or IPv6 address format.
    
    Args:
        ip: IP address string
        
    Returns:
        True if valid IP address
    """
    # IPv4 pattern
    ipv4_pattern = r'^(\d{1,3}\.){3}\d{1,3}$'
    
    # IPv6 pattern (simplified)
    ipv6_pattern = r'^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$'
    
    if re.match(ipv4_pattern, ip):
        # Validate each octet
        parts = ip.split('.')
        return all(0 <= int(p) <= 255 for p in parts)
    
    return bool(re.match(ipv6_pattern, ip))


def is_private_ip(ip: str) -> bool:
    """
    Check if IP is in private/reserved range.
    
    Private ranges:
        - 10.0.0.0/8
        - 172.16.0.0/12
        - 192.168.0.0/16
        - 127.0.0.0/8 (loopback)
    """
    try:
        parts = [int(p) for p in ip.split('.')]
        
        if parts[0] == 10:
            return True
        if parts[0] == 172 and 16 <= parts[1] <= 31:
            return True
        if parts[0] == 192 and parts[1] == 168:
            return True
        if parts[0] == 127:
            return True
        
        return False
    except (ValueError, IndexError):
        return False


async def get_ip_geolocation(ip: str) -> Dict[str, Any]:
    """
    Get geolocation data for an IP address.
    
    Uses a placeholder implementation. In production,
    integrate with MaxMind GeoIP2 or similar service.
    
    Args:
        ip: IP address
        
    Returns:
        Dict with country, city, coordinates, ASN
    """
    # Placeholder - in production use GeoIP service
    # Example: geoip2.database.Reader('GeoLite2-City.mmdb')
    
    if is_private_ip(ip):
        return {
            "country": "Private",
            "country_code": "XX",
            "city": "Local Network",
            "latitude": 0.0,
            "longitude": 0.0,
            "asn": "Private"
        }
    
    # Simulated geolocation based on IP ranges
    # In production, use actual GeoIP database
    first_octet = int(ip.split('.')[0]) if '.' in ip else 0
    
    geo_map = {
        range(1, 50): ("United States", "US", "New York"),
        range(50, 100): ("China", "CN", "Beijing"),
        range(100, 150): ("Russia", "RU", "Moscow"),
        range(150, 200): ("Germany", "DE", "Berlin"),
        range(200, 256): ("Brazil", "BR", "São Paulo")
    }
    
    for ip_range, (country, code, city) in geo_map.items():
        if first_octet in ip_range:
            return {
                "country": country,
                "country_code": code,
                "city": city,
                "latitude": 0.0,
                "longitude": 0.0,
                "asn": f"AS{first_octet * 100}"
            }
    
    return {
        "country": "Unknown",
        "country_code": "XX",
        "city": "Unknown",
        "latitude": 0.0,
        "longitude": 0.0,
        "asn": "Unknown"
    }


# =============================================================================
# Hash Utilities
# =============================================================================

def calculate_md5(data: str) -> str:
    """Calculate MD5 hash of string data."""
    return hashlib.md5(data.encode()).hexdigest()


def calculate_sha256(data: str) -> str:
    """Calculate SHA256 hash of string data."""
    return hashlib.sha256(data.encode()).hexdigest()


def calculate_file_hash(file_content: bytes) -> Dict[str, str]:
    """
    Calculate multiple hashes for file content.
    
    Returns:
        Dict with md5, sha1, sha256 hashes
    """
    return {
        "md5": hashlib.md5(file_content).hexdigest(),
        "sha1": hashlib.sha1(file_content).hexdigest(),
        "sha256": hashlib.sha256(file_content).hexdigest()
    }


# =============================================================================
# IOC Extraction
# =============================================================================

def extract_urls(text: str) -> List[str]:
    """
    Extract URLs from text content.
    
    Args:
        text: Input text
        
    Returns:
        List of extracted URLs
    """
    url_pattern = r'https?://[^\s<>"{}|\\^`\[\]]+'
    urls = re.findall(url_pattern, text)
    return list(set(urls))


def extract_domains(text: str) -> List[str]:
    """
    Extract domain names from text.
    
    Args:
        text: Input text
        
    Returns:
        List of extracted domains
    """
    domain_pattern = r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b'
    domains = re.findall(domain_pattern, text)
    
    # Filter out common false positives
    excluded = {'example.com', 'test.com', 'localhost.localdomain'}
    return [d for d in set(domains) if d.lower() not in excluded]


def extract_ips(text: str) -> List[str]:
    """
    Extract IP addresses from text.
    
    Args:
        text: Input text
        
    Returns:
        List of extracted IPs
    """
    ip_pattern = r'\b(?:\d{1,3}\.){3}\d{1,3}\b'
    ips = re.findall(ip_pattern, text)
    return [ip for ip in set(ips) if is_valid_ip(ip)]


def extract_hashes(text: str) -> Dict[str, List[str]]:
    """
    Extract file hashes from text.
    
    Identifies MD5, SHA1, SHA256 hashes.
    
    Returns:
        Dict with hash type as key, list of hashes as value
    """
    md5_pattern = r'\b[a-fA-F0-9]{32}\b'
    sha1_pattern = r'\b[a-fA-F0-9]{40}\b'
    sha256_pattern = r'\b[a-fA-F0-9]{64}\b'
    
    return {
        "md5": list(set(re.findall(md5_pattern, text))),
        "sha1": list(set(re.findall(sha1_pattern, text))),
        "sha256": list(set(re.findall(sha256_pattern, text)))
    }


# =============================================================================
# Command Analysis
# =============================================================================

# Suspicious command patterns
SUSPICIOUS_COMMANDS = [
    r'wget\s+',
    r'curl\s+',
    r'cat\s+/etc/passwd',
    r'cat\s+/etc/shadow',
    r'chmod\s+\+x',
    r'rm\s+-rf',
    r'/tmp/',
    r'base64\s+',
    r'python\s+-c',
    r'bash\s+-i',
    r'nc\s+',
    r'netcat',
    r'nmap',
    r'ssh\s+',
    r'scp\s+',
    r'tftp',
    r'ftp\s+',
    r'echo\s+.*>',
    r'crontab',
    r'/dev/tcp/',
    r'/dev/udp/',
]

def analyze_commands(commands: List[str]) -> Dict[str, Any]:
    """
    Analyze executed commands for threat indicators.
    
    Args:
        commands: List of executed commands
        
    Returns:
        Analysis results with risk indicators
    """
    if not commands:
        return {"risk_level": "low", "suspicious_count": 0, "indicators": []}
    
    indicators = []
    suspicious_count = 0
    
    for cmd in commands:
        for pattern in SUSPICIOUS_COMMANDS:
            if re.search(pattern, cmd, re.IGNORECASE):
                suspicious_count += 1
                indicators.append({
                    "command": cmd,
                    "pattern": pattern,
                    "type": "suspicious_command"
                })
                break
    
    # Determine risk level
    if suspicious_count >= 5:
        risk_level = "critical"
    elif suspicious_count >= 3:
        risk_level = "high"
    elif suspicious_count >= 1:
        risk_level = "medium"
    else:
        risk_level = "low"
    
    return {
        "risk_level": risk_level,
        "suspicious_count": suspicious_count,
        "total_commands": len(commands),
        "indicators": indicators
    }


# =============================================================================
# Credential Analysis
# =============================================================================

# Common/weak passwords
WEAK_PASSWORDS = {
    'admin', 'password', '123456', 'root', 'admin123', 'password123',
    '12345678', 'qwerty', 'abc123', 'monkey', 'master', 'dragon',
    'letmein', 'login', 'welcome', 'shadow', '123123', 'ubuntu',
    'raspberry', 'test', 'guest', 'default', ''
}

def analyze_credentials(username: str, password: str) -> Dict[str, Any]:
    """
    Analyze credentials for weakness indicators.
    
    Args:
        username: Attempted username
        password: Attempted password
        
    Returns:
        Analysis with weakness indicators
    """
    indicators = []
    
    # Check for weak username
    if username and username.lower() in {'root', 'admin', 'administrator', 'user', 'guest'}:
        indicators.append(f"Common username: {username}")
    
    # Check for weak password
    if password and password.lower() in WEAK_PASSWORDS:
        indicators.append(f"Weak password attempted")
    
    # Check for default credential combinations
    default_creds = [
        ('root', 'root'), ('admin', 'admin'), ('admin', 'password'),
        ('root', ''), ('admin', ''), ('pi', 'raspberry'),
        ('ubuntu', 'ubuntu'), ('test', 'test')
    ]
    
    if (username, password) in default_creds:
        indicators.append("Default credential combination")
    
    return {
        "username": username,
        "is_common_user": username.lower() in {'root', 'admin', 'administrator'},
        "is_weak_password": password.lower() in WEAK_PASSWORDS if password else False,
        "is_default_combo": (username, password) in default_creds,
        "indicators": indicators
    }


# =============================================================================
# Formatting Utilities
# =============================================================================

def format_timestamp(dt: datetime = None) -> str:
    """Format datetime to ISO string."""
    if dt is None:
        dt = datetime.utcnow()
    return dt.isoformat() + "Z"


def truncate_string(s: str, max_length: int = 100) -> str:
    """Truncate string to max length with ellipsis."""
    if len(s) <= max_length:
        return s
    return s[:max_length-3] + "..."


def sanitize_log_data(data: Dict) -> Dict:
    """
    Sanitize log data for storage.
    
    Removes sensitive fields and truncates long values.
    """
    sanitized = {}
    
    sensitive_fields = {'password', 'secret', 'token', 'key'}
    
    for key, value in data.items():
        if key.lower() in sensitive_fields:
            sanitized[key] = "***REDACTED***"
        elif isinstance(value, str) and len(value) > 10000:
            sanitized[key] = truncate_string(value, 10000)
        else:
            sanitized[key] = value
    
    return sanitized
