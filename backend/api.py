"""
Backend API Service - Main Entry Point

Provides REST API endpoints for the honeypot dashboard:
- Attack statistics and metrics
- Threat intelligence (IOCs)
- Attack patterns and analysis
- Top attacker rankings

All data is retrieved from MongoDB collections populated by
the collector and analyzer services.
"""

import logging
from datetime import datetime, timedelta
from typing import List, Optional
from contextlib import asynccontextmanager

import uvicorn
from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

from db import (
    get_database,
    close_database,
    get_attack_stats,
    get_honeypot_stats,
    get_recent_attacks,
    get_iocs,
    get_patterns,
    get_top_ips,
    get_attack_timeline,
    get_geo_stats
)

# =============================================================================
# Logging Configuration
# =============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("backend_api")


# =============================================================================
# Pydantic Response Models
# =============================================================================

class StatsOverview(BaseModel):
    """Overview statistics response model."""
    total_attacks: int
    unique_ips: int
    attacks_today: int
    attacks_per_hour: float
    active_honeypots: int
    top_protocol: str


class HoneypotStats(BaseModel):
    """Per-honeypot statistics model."""
    node_id: str
    node_type: str
    protocol: str
    total_attacks: int
    unique_ips: int
    active_connections: int
    last_attack: Optional[str]


class AttackRecord(BaseModel):
    """Attack record model."""
    id: str
    timestamp: str
    source_ip: str
    node_id: str
    protocol: str
    username: Optional[str]
    password: Optional[str]
    commands: List[str]
    country: Optional[str]


class IOCRecord(BaseModel):
    """Indicator of Compromise record model."""
    id: str
    type: str  # ip, domain, hash, url
    value: str
    first_seen: str
    last_seen: str
    count: int
    risk_score: float


class PatternRecord(BaseModel):
    """Attack pattern record model."""
    id: str
    pattern_type: str
    description: str
    indicators: List[str]
    attack_count: int
    first_seen: str
    risk_level: str


# =============================================================================
# FastAPI Application
# =============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan - database connection management."""
    logger.info("=" * 60)
    logger.info("  HONEYPOT BACKEND API STARTING")
    logger.info("=" * 60)
    
    # Initialize database connection
    await get_database()
    logger.info("Connected to MongoDB")
    
    yield
    
    # Cleanup
    await close_database()
    logger.info("Backend API shutdown complete")


app = FastAPI(
    title="Honeypot Backend API",
    description="REST API for honeypot attack data and threat intelligence",
    version="1.0.0",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# Health & Status Endpoints
# =============================================================================

@app.get("/api/health")
async def health_check():
    """API health check endpoint."""
    return {
        "status": "healthy",
        "service": "backend_api",
        "timestamp": datetime.utcnow().isoformat()
    }


# =============================================================================
# Statistics Endpoints
# =============================================================================

@app.get("/api/stats/overview")
async def stats_overview():
    """
    Get overview statistics for the dashboard.
    
    Returns:
        - Total attacks captured
        - Unique attacker IPs
        - Today's attack count
        - Attack rate per hour
        - Active honeypot count
        - Most targeted protocol
    """
    try:
        stats = await get_attack_stats()
        return {
            "total_attacks": stats.get("total_attacks", 0),
            "unique_ips": stats.get("unique_ips", 0),
            "attacks_today": stats.get("attacks_today", 0),
            "attacks_per_hour": round(stats.get("attacks_per_hour", 0), 2),
            "active_honeypots": stats.get("active_honeypots", 4),
            "top_protocol": stats.get("top_protocol", "ssh"),
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting stats overview: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/stats/honeypots")
async def stats_honeypots():
    """
    Get per-honeypot statistics.
    
    Returns statistics for each honeypot node including:
        - Attack counts
        - Unique IPs
        - Protocol distribution
        - Last attack timestamp
    """
    try:
        honeypots = await get_honeypot_stats()
        return {
            "honeypots": honeypots,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting honeypot stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/stats/timeline")
async def stats_timeline(
    hours: int = Query(24, ge=1, le=168, description="Hours of history to retrieve")
):
    """
    Get attack timeline data for charts.
    
    Returns time-series data of attacks per interval.
    """
    try:
        timeline = await get_attack_timeline(hours=hours)
        return {
            "timeline": timeline,
            "hours": hours,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting timeline: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/stats/geo")
async def stats_geo():
    """
    Get geographic distribution of attacks.
    
    Returns country-level attack statistics for map visualization.
    """
    try:
        geo_data = await get_geo_stats()
        return {
            "countries": geo_data,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting geo stats: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# =============================================================================
# Attack Data Endpoints
# =============================================================================

@app.get("/api/attacks/recent")
async def attacks_recent(
    limit: int = Query(50, ge=1, le=500, description="Number of attacks to retrieve"),
    protocol: Optional[str] = Query(None, description="Filter by protocol"),
    node_id: Optional[str] = Query(None, description="Filter by honeypot node")
):
    """
    Get recent attack logs.
    
    Returns the most recent attacks with optional filtering
    by protocol or honeypot node.
    """
    try:
        attacks = await get_recent_attacks(
            limit=limit,
            protocol=protocol,
            node_id=node_id
        )
        return {
            "attacks": attacks,
            "count": len(attacks),
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting recent attacks: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/attacks/{attack_id}")
async def attack_detail(attack_id: str):
    """
    Get detailed information about a specific attack.
    
    Returns full attack record including:
        - Credentials attempted
        - Commands executed
        - Payloads captured
        - Session duration
    """
    try:
        from db import get_attack_by_id
        attack = await get_attack_by_id(attack_id)
        
        if not attack:
            raise HTTPException(status_code=404, detail="Attack not found")
        
        return {"attack": attack}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting attack detail: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# =============================================================================
# Threat Intelligence Endpoints
# =============================================================================

@app.get("/api/iocs")
async def get_iocs_endpoint(
    ioc_type: Optional[str] = Query(None, description="Filter by IOC type (ip, domain, hash, url)"),
    limit: int = Query(100, ge=1, le=1000),
    min_risk: float = Query(0.0, ge=0.0, le=10.0, description="Minimum risk score")
):
    """
    Get Indicators of Compromise (IOCs).
    
    Returns extracted threat indicators:
        - Malicious IPs
        - Malware domains
        - File hashes
        - Malicious URLs
    """
    try:
        iocs = await get_iocs(
            ioc_type=ioc_type,
            limit=limit,
            min_risk=min_risk
        )
        return {
            "iocs": iocs,
            "count": len(iocs),
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting IOCs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/patterns")
async def get_patterns_endpoint(
    pattern_type: Optional[str] = Query(None, description="Filter by pattern type"),
    limit: int = Query(50, ge=1, le=200)
):
    """
    Get detected attack patterns.
    
    Returns patterns identified by the analyzer:
        - Brute-force campaigns
        - Command sequences
        - Malware distribution patterns
        - Credential stuffing attempts
    """
    try:
        patterns = await get_patterns(
            pattern_type=pattern_type,
            limit=limit
        )
        return {
            "patterns": patterns,
            "count": len(patterns),
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting patterns: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# =============================================================================
# Top Attackers Endpoints
# =============================================================================

@app.get("/api/top-ips")
async def top_ips_endpoint(
    limit: int = Query(20, ge=1, le=100, description="Number of top IPs to retrieve"),
    period: str = Query("all", description="Time period: all, day, week, month")
):
    """
    Get top attacker IPs ranked by activity.
    
    Returns ranking based on:
        - Total attack count
        - Unique honeypots targeted
        - Attack diversity score
        - Risk assessment
    """
    try:
        top_attackers = await get_top_ips(limit=limit, period=period)
        return {
            "top_ips": top_attackers,
            "count": len(top_attackers),
            "period": period,
            "timestamp": datetime.utcnow().isoformat()
        }
    except Exception as e:
        logger.error(f"Error getting top IPs: {e}")
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/api/ip/{ip_address}")
async def ip_detail(ip_address: str):
    """
    Get detailed information about a specific attacker IP.
    
    Returns comprehensive analysis:
        - Attack history
        - Targeted services
        - Credentials used
        - Commands executed
        - Risk score
    """
    try:
        from db import get_ip_details
        details = await get_ip_details(ip_address)
        
        if not details:
            raise HTTPException(status_code=404, detail="IP not found")
        
        return {"ip_details": details}
    except HTTPException:
        raise
    except Exception as e:
        logger.error(f"Error getting IP details: {e}")
        raise HTTPException(status_code=500, detail=str(e))


# =============================================================================
# Main Entry Point
# =============================================================================

if __name__ == "__main__":
    uvicorn.run("api:app", host="0.0.0.0", port=8001, reload=True)
