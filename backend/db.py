"""
Database Module - MongoDB Connection and Queries

Provides database connection management and query functions
for accessing honeypot attack data, threat intelligence, and analytics.

Collections:
    - attacks: Raw attack logs from honeypots
    - threat_scores: Calculated threat scores per IP
    - iocs: Extracted indicators of compromise
    - patterns: Detected attack patterns
"""

import os
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Any
from bson import ObjectId

from motor.motor_asyncio import AsyncIOMotorClient, AsyncIOMotorDatabase

logger = logging.getLogger("backend_db")

# =============================================================================
# Database Connection
# =============================================================================

# Global database client and instance
_client: Optional[AsyncIOMotorClient] = None
_db: Optional[AsyncIOMotorDatabase] = None

# MongoDB connection settings
MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongodb:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "honeypot_db")


async def get_database() -> AsyncIOMotorDatabase:
    """
    Get or create database connection.
    
    Initializes MongoDB connection and creates indexes
    for optimal query performance.
    
    Returns:
        AsyncIOMotorDatabase instance
    """
    global _client, _db
    
    if _db is None:
        logger.info(f"Connecting to MongoDB: {MONGO_URI}")
        _client = AsyncIOMotorClient(MONGO_URI)
        _db = _client[MONGO_DB_NAME]
        
        # Create indexes for performance
        await _create_indexes()
        
        logger.info(f"Connected to database: {MONGO_DB_NAME}")
    
    return _db


async def _create_indexes():
    """Create database indexes for query optimization."""
    global _db
    
    # Attacks collection indexes
    await _db.attacks.create_index("timestamp")
    await _db.attacks.create_index("source_ip")
    await _db.attacks.create_index("node_id")
    await _db.attacks.create_index("protocol")
    await _db.attacks.create_index([("timestamp", -1)])
    
    # Threat scores indexes
    await _db.threat_scores.create_index("ip")
    await _db.threat_scores.create_index("score")
    await _db.threat_scores.create_index([("score", -1)])
    
    # IOCs indexes
    await _db.iocs.create_index("type")
    await _db.iocs.create_index("value")
    await _db.iocs.create_index("risk_score")
    
    # Patterns indexes
    await _db.patterns.create_index("pattern_type")
    await _db.patterns.create_index("first_seen")
    
    logger.info("Database indexes created")


async def close_database():
    """Close database connection."""
    global _client, _db
    
    if _client:
        _client.close()
        _client = None
        _db = None
        logger.info("Database connection closed")


# =============================================================================
# Statistics Queries
# =============================================================================

async def get_attack_stats() -> Dict[str, Any]:
    """
    Get aggregate attack statistics.
    
    Returns:
        Dictionary containing:
        - total_attacks: Total number of attacks
        - unique_ips: Count of unique attacker IPs
        - attacks_today: Attacks in last 24 hours
        - attacks_per_hour: Average attack rate
        - top_protocol: Most attacked protocol
    """
    db = await get_database()
    
    # Total attacks
    total_attacks = await db.attacks.count_documents({})
    
    # Unique IPs
    unique_ips = len(await db.attacks.distinct("source_ip"))
    
    # Attacks today
    today_start = datetime.utcnow().replace(hour=0, minute=0, second=0, microsecond=0)
    attacks_today = await db.attacks.count_documents({
        "timestamp": {"$gte": today_start.isoformat()}
    })
    
    # Attacks per hour (last 24 hours)
    yesterday = datetime.utcnow() - timedelta(hours=24)
    attacks_24h = await db.attacks.count_documents({
        "timestamp": {"$gte": yesterday.isoformat()}
    })
    attacks_per_hour = attacks_24h / 24 if attacks_24h > 0 else 0
    
    # Top protocol
    pipeline = [
        {"$group": {"_id": "$protocol", "count": {"$sum": 1}}},
        {"$sort": {"count": -1}},
        {"$limit": 1}
    ]
    top_protocol_result = await db.attacks.aggregate(pipeline).to_list(1)
    top_protocol = top_protocol_result[0]["_id"] if top_protocol_result else "ssh"
    
    # Active honeypots (nodes that received attacks)
    active_honeypots = len(await db.attacks.distinct("node_id"))
    
    return {
        "total_attacks": total_attacks,
        "unique_ips": unique_ips,
        "attacks_today": attacks_today,
        "attacks_per_hour": attacks_per_hour,
        "active_honeypots": max(active_honeypots, 4),  # Minimum 4 configured
        "top_protocol": top_protocol
    }


async def get_honeypot_stats() -> List[Dict]:
    """
    Get statistics per honeypot node.
    
    Returns list of dicts with per-node metrics.
    """
    db = await get_database()
    
    pipeline = [
        {
            "$group": {
                "_id": "$node_id",
                "total_attacks": {"$sum": 1},
                "unique_ips": {"$addToSet": "$source_ip"},
                "protocols": {"$addToSet": "$protocol"},
                "last_attack": {"$max": "$timestamp"}
            }
        },
        {
            "$project": {
                "node_id": "$_id",
                "total_attacks": 1,
                "unique_ips": {"$size": "$unique_ips"},
                "protocol": {"$arrayElemAt": ["$protocols", 0]},
                "last_attack": 1
            }
        },
        {"$sort": {"total_attacks": -1}}
    ]
    
    results = await db.attacks.aggregate(pipeline).to_list(100)
    
    # Add node types
    node_types = {
        "honeypot-ssh-1": "cowrie",
        "honeypot-ssh-2": "cowrie",
        "honeypot-http-1": "dionaea",
        "honeypot-http-2": "dionaea"
    }
    
    honeypots = []
    for r in results:
        honeypots.append({
            "node_id": r.get("node_id", "unknown"),
            "node_type": node_types.get(r.get("node_id"), "unknown"),
            "protocol": r.get("protocol", "unknown"),
            "total_attacks": r.get("total_attacks", 0),
            "unique_ips": r.get("unique_ips", 0),
            "active_connections": 0,  # Would come from load balancer
            "last_attack": r.get("last_attack")
        })
    
    return honeypots


async def get_attack_timeline(hours: int = 24) -> List[Dict]:
    """
    Get attack counts over time for charts.
    
    Args:
        hours: Number of hours of history
        
    Returns:
        List of {timestamp, count} dicts
    """
    db = await get_database()
    
    start_time = datetime.utcnow() - timedelta(hours=hours)
    
    pipeline = [
        {
            "$match": {
                "timestamp": {"$gte": start_time.isoformat()}
            }
        },
        {
            "$group": {
                "_id": {
                    "$dateToString": {
                        "format": "%Y-%m-%dT%H:00:00",
                        "date": {"$dateFromString": {"dateString": "$timestamp"}}
                    }
                },
                "count": {"$sum": 1}
            }
        },
        {"$sort": {"_id": 1}}
    ]
    
    results = await db.attacks.aggregate(pipeline).to_list(hours)
    
    return [
        {"timestamp": r["_id"], "count": r["count"]}
        for r in results
    ]


async def get_geo_stats() -> List[Dict]:
    """
    Get geographic distribution of attacks.
    
    Returns country-level statistics.
    """
    db = await get_database()
    
    pipeline = [
        {
            "$group": {
                "_id": "$country",
                "count": {"$sum": 1},
                "unique_ips": {"$addToSet": "$source_ip"}
            }
        },
        {
            "$project": {
                "country": "$_id",
                "attacks": "$count",
                "unique_ips": {"$size": "$unique_ips"}
            }
        },
        {"$sort": {"attacks": -1}},
        {"$limit": 50}
    ]
    
    results = await db.attacks.aggregate(pipeline).to_list(50)
    
    return [
        {
            "country": r.get("country") or "Unknown",
            "attacks": r.get("attacks", 0),
            "unique_ips": r.get("unique_ips", 0)
        }
        for r in results
    ]


# =============================================================================
# Attack Data Queries
# =============================================================================

async def get_recent_attacks(
    limit: int = 50,
    protocol: Optional[str] = None,
    node_id: Optional[str] = None
) -> List[Dict]:
    """
    Get recent attack logs with optional filtering.
    
    Args:
        limit: Maximum records to return
        protocol: Filter by protocol
        node_id: Filter by honeypot node
        
    Returns:
        List of attack records
    """
    db = await get_database()
    
    # Build query filter
    query = {}
    if protocol:
        query["protocol"] = protocol
    if node_id:
        query["node_id"] = node_id
    
    cursor = db.attacks.find(query).sort("timestamp", -1).limit(limit)
    attacks = await cursor.to_list(limit)
    
    # Convert ObjectId to string
    return [
        {
            "id": str(a.get("_id", "")),
            "timestamp": a.get("timestamp"),
            "source_ip": a.get("source_ip"),
            "node_id": a.get("node_id"),
            "protocol": a.get("protocol"),
            "username": a.get("username"),
            "password": a.get("password"),
            "commands": a.get("commands", []),
            "country": a.get("country")
        }
        for a in attacks
    ]


async def get_attack_by_id(attack_id: str) -> Optional[Dict]:
    """Get single attack by ID."""
    db = await get_database()
    
    try:
        attack = await db.attacks.find_one({"_id": ObjectId(attack_id)})
        if attack:
            attack["id"] = str(attack.pop("_id"))
        return attack
    except Exception:
        return None


# =============================================================================
# Threat Intelligence Queries
# =============================================================================

async def get_iocs(
    ioc_type: Optional[str] = None,
    limit: int = 100,
    min_risk: float = 0.0
) -> List[Dict]:
    """
    Get Indicators of Compromise.
    
    Args:
        ioc_type: Filter by type (ip, domain, hash, url)
        limit: Maximum records
        min_risk: Minimum risk score threshold
        
    Returns:
        List of IOC records
    """
    db = await get_database()
    
    query = {"risk_score": {"$gte": min_risk}}
    if ioc_type:
        query["type"] = ioc_type
    
    cursor = db.iocs.find(query).sort("risk_score", -1).limit(limit)
    iocs = await cursor.to_list(limit)
    
    return [
        {
            "id": str(i.get("_id", "")),
            "type": i.get("type"),
            "value": i.get("value"),
            "first_seen": i.get("first_seen"),
            "last_seen": i.get("last_seen"),
            "count": i.get("count", 1),
            "risk_score": i.get("risk_score", 0)
        }
        for i in iocs
    ]


async def get_patterns(
    pattern_type: Optional[str] = None,
    limit: int = 50
) -> List[Dict]:
    """
    Get detected attack patterns.
    
    Args:
        pattern_type: Filter by type
        limit: Maximum records
        
    Returns:
        List of pattern records
    """
    db = await get_database()
    
    query = {}
    if pattern_type:
        query["pattern_type"] = pattern_type
    
    cursor = db.patterns.find(query).sort("attack_count", -1).limit(limit)
    patterns = await cursor.to_list(limit)
    
    return [
        {
            "id": str(p.get("_id", "")),
            "pattern_type": p.get("pattern_type"),
            "description": p.get("description"),
            "indicators": p.get("indicators", []),
            "attack_count": p.get("attack_count", 0),
            "first_seen": p.get("first_seen"),
            "risk_level": p.get("risk_level", "medium")
        }
        for p in patterns
    ]


# =============================================================================
# Top Attackers Queries
# =============================================================================

async def get_top_ips(limit: int = 20, period: str = "all") -> List[Dict]:
    """
    Get top attacker IPs ranked by activity.
    
    Args:
        limit: Number of top IPs
        period: Time filter (all, day, week, month)
        
    Returns:
        List of top attacker records
    """
    db = await get_database()
    
    # Build time filter
    match_stage = {}
    if period != "all":
        period_map = {
            "day": timedelta(days=1),
            "week": timedelta(weeks=1),
            "month": timedelta(days=30)
        }
        if period in period_map:
            start = datetime.utcnow() - period_map[period]
            match_stage["timestamp"] = {"$gte": start.isoformat()}
    
    pipeline = [
        {"$match": match_stage} if match_stage else {"$match": {}},
        {
            "$group": {
                "_id": "$source_ip",
                "attack_count": {"$sum": 1},
                "nodes_targeted": {"$addToSet": "$node_id"},
                "protocols": {"$addToSet": "$protocol"},
                "usernames": {"$addToSet": "$username"},
                "first_seen": {"$min": "$timestamp"},
                "last_seen": {"$max": "$timestamp"},
                "country": {"$first": "$country"}
            }
        },
        {
            "$project": {
                "ip": "$_id",
                "attack_count": 1,
                "nodes_targeted": {"$size": "$nodes_targeted"},
                "protocols": 1,
                "unique_usernames": {"$size": {"$ifNull": ["$usernames", []]}},
                "first_seen": 1,
                "last_seen": 1,
                "country": 1
            }
        },
        {"$sort": {"attack_count": -1}},
        {"$limit": limit}
    ]
    
    results = await db.attacks.aggregate(pipeline).to_list(limit)
    
    # Get threat scores if available
    top_ips = []
    for r in results:
        ip = r.get("ip")
        
        # Get threat score from threat_scores collection
        threat_doc = await db.threat_scores.find_one({"ip": ip})
        threat_score = threat_doc.get("score", 0) if threat_doc else 0
        
        top_ips.append({
            "ip": ip,
            "attack_count": r.get("attack_count", 0),
            "nodes_targeted": r.get("nodes_targeted", 0),
            "protocols": r.get("protocols", []),
            "unique_usernames": r.get("unique_usernames", 0),
            "first_seen": r.get("first_seen"),
            "last_seen": r.get("last_seen"),
            "country": r.get("country") or "Unknown",
            "threat_score": threat_score
        })
    
    return top_ips


async def get_ip_details(ip_address: str) -> Optional[Dict]:
    """
    Get detailed information about an attacker IP.
    
    Returns comprehensive analysis including history,
    credentials used, commands executed, etc.
    """
    db = await get_database()
    
    # Get all attacks from this IP
    attacks = await db.attacks.find({"source_ip": ip_address}).to_list(1000)
    
    if not attacks:
        return None
    
    # Aggregate data
    all_usernames = set()
    all_passwords = set()
    all_commands = []
    protocols = set()
    nodes = set()
    
    for a in attacks:
        if a.get("username"):
            all_usernames.add(a["username"])
        if a.get("password"):
            all_passwords.add(a["password"])
        all_commands.extend(a.get("commands", []))
        protocols.add(a.get("protocol"))
        nodes.add(a.get("node_id"))
    
    # Get threat score
    threat_doc = await db.threat_scores.find_one({"ip": ip_address})
    
    return {
        "ip": ip_address,
        "total_attacks": len(attacks),
        "first_seen": min(a.get("timestamp") for a in attacks),
        "last_seen": max(a.get("timestamp") for a in attacks),
        "protocols": list(protocols),
        "nodes_targeted": list(nodes),
        "usernames_tried": list(all_usernames)[:50],
        "passwords_tried": list(all_passwords)[:50],
        "commands_executed": list(set(all_commands))[:100],
        "country": attacks[0].get("country"),
        "threat_score": threat_doc.get("score", 0) if threat_doc else 0,
        "threat_details": threat_doc.get("details", {}) if threat_doc else {}
    }


# =============================================================================
# Write Operations (used by collector/analyzer)
# =============================================================================

async def insert_attack(attack_data: Dict) -> str:
    """
    Insert a new attack record.
    
    Args:
        attack_data: Attack document
        
    Returns:
        Inserted document ID
    """
    db = await get_database()
    result = await db.attacks.insert_one(attack_data)
    return str(result.inserted_id)


async def upsert_ioc(ioc_data: Dict):
    """Insert or update an IOC record."""
    db = await get_database()
    await db.iocs.update_one(
        {"type": ioc_data["type"], "value": ioc_data["value"]},
        {
            "$set": {
                "last_seen": ioc_data.get("last_seen"),
                "risk_score": ioc_data.get("risk_score", 0)
            },
            "$inc": {"count": 1},
            "$setOnInsert": {"first_seen": ioc_data.get("first_seen")}
        },
        upsert=True
    )


async def upsert_threat_score(ip: str, score: float, details: Dict):
    """Insert or update threat score for an IP."""
    db = await get_database()
    await db.threat_scores.update_one(
        {"ip": ip},
        {
            "$set": {
                "score": score,
                "details": details,
                "updated_at": datetime.utcnow().isoformat()
            }
        },
        upsert=True
    )


async def insert_pattern(pattern_data: Dict) -> str:
    """Insert a new attack pattern."""
    db = await get_database()
    result = await db.patterns.insert_one(pattern_data)
    return str(result.inserted_id)
