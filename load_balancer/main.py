"""
Load Balancer Service - Main Entry Point

Distributes incoming attacker traffic across multiple honeypot nodes
using least-connections algorithm for optimal load distribution.

Architecture:
    Attacker → Load Balancer → Honeypot Node (least loaded)
                    ↓
              Redis Streams (log events)
"""

import json
import time
import threading
import logging
from datetime import datetime
from typing import Dict, List, Optional
from contextlib import asynccontextmanager

import uvicorn
import redis
from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel

# =============================================================================
# Logging Configuration
# =============================================================================
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("load_balancer")

# =============================================================================
# Configuration - Honeypot Nodes Registry
# =============================================================================

# Honeypot nodes with load counters (thread-safe access via lock)
HONEYPOT_NODES: Dict[str, dict] = {
    "honeypot-ssh-1": {
        "id": "honeypot-ssh-1",
        "host": "honeypot-ssh-1",
        "port": 2222,
        "type": "cowrie",
        "protocol": "ssh",
        "active_connections": 0,
        "total_attacks": 0,
        "healthy": True,
        "last_health_check": None
    },
    "honeypot-ssh-2": {
        "id": "honeypot-ssh-2", 
        "host": "honeypot-ssh-2",
        "port": 2222,
        "type": "cowrie",
        "protocol": "ssh",
        "active_connections": 0,
        "total_attacks": 0,
        "healthy": True,
        "last_health_check": None
    },
    "honeypot-http-1": {
        "id": "honeypot-http-1",
        "host": "honeypot-http-1",
        "port": 80,
        "type": "dionaea",
        "protocol": "http",
        "active_connections": 0,
        "total_attacks": 0,
        "healthy": True,
        "last_health_check": None
    },
    "honeypot-http-2": {
        "id": "honeypot-http-2",
        "host": "honeypot-http-2",
        "port": 80,
        "type": "dionaea", 
        "protocol": "http",
        "active_connections": 0,
        "total_attacks": 0,
        "healthy": True,
        "last_health_check": None
    }
}

# Thread lock for safe counter updates
nodes_lock = threading.Lock()

# Redis connection for publishing events
redis_client: Optional[redis.Redis] = None

# =============================================================================
# Pydantic Models
# =============================================================================

class AttackRequest(BaseModel):
    """Incoming attack/connection request model."""
    source_ip: str
    protocol: str = "ssh"
    port: int = 22
    payload: Optional[str] = None


class ConnectionClose(BaseModel):
    """Connection close notification model."""
    node_id: str
    source_ip: str
    duration_seconds: float = 0


# =============================================================================
# Load Balancer Core Logic
# =============================================================================

def select_node_least_connections(protocol: str = None) -> Optional[dict]:
    """
    Select honeypot node using least-connections algorithm.
    
    Algorithm:
        1. Filter healthy nodes (optionally by protocol)
        2. Sort by active_connections ascending
        3. Return node with minimum connections
        
    Thread Safety:
        Uses nodes_lock for safe read access
        
    Args:
        protocol: Optional protocol filter (ssh, http)
        
    Returns:
        Selected node dict or None if no healthy nodes
    """
    with nodes_lock:
        # Filter healthy nodes
        available = [
            node for node in HONEYPOT_NODES.values()
            if node["healthy"] and (protocol is None or node["protocol"] == protocol)
        ]
        
        if not available:
            logger.warning(f"No healthy nodes available for protocol: {protocol}")
            return None
        
        # Sort by active connections (least first)
        available.sort(key=lambda n: n["active_connections"])
        
        selected = available[0]
        logger.info(f"Selected node {selected['id']} (connections: {selected['active_connections']})")
        
        return selected.copy()


def increment_node_connections(node_id: str) -> bool:
    """Increment active connection count for a node (thread-safe)."""
    with nodes_lock:
        if node_id in HONEYPOT_NODES:
            HONEYPOT_NODES[node_id]["active_connections"] += 1
            HONEYPOT_NODES[node_id]["total_attacks"] += 1
            return True
        return False


def decrement_node_connections(node_id: str) -> bool:
    """Decrement active connection count for a node (thread-safe)."""
    with nodes_lock:
        if node_id in HONEYPOT_NODES:
            HONEYPOT_NODES[node_id]["active_connections"] = max(
                0, HONEYPOT_NODES[node_id]["active_connections"] - 1
            )
            return True
        return False


def publish_attack_event(event_data: dict):
    """
    Publish attack event to Redis Streams for collector processing.
    
    Event is added to 'attack_logs' stream for parallel processing.
    """
    global redis_client
    
    try:
        if redis_client:
            event_data["timestamp"] = datetime.utcnow().isoformat()
            
            # Get node info for complete record
            node_id = event_data.get("node_id", "")
            if node_id and node_id in HONEYPOT_NODES:
                node = HONEYPOT_NODES[node_id]
                event_data["node_type"] = node.get("type", "unknown")
                event_data["node_protocol"] = node.get("protocol", "unknown")
            
            # Publish to Redis Stream - flatten all values to strings
            redis_data = {}
            for k, v in event_data.items():
                if isinstance(v, (dict, list)):
                    redis_data[k] = json.dumps(v)
                elif v is None:
                    redis_data[k] = ""
                else:
                    redis_data[k] = str(v)
            
            redis_client.xadd("attack_logs", redis_data)
            logger.info(f"Published attack event to Redis: {event_data.get('source_ip')} -> {node_id}")
    except Exception as e:
        logger.error(f"Failed to publish to Redis: {e}")


# =============================================================================
# FastAPI Application
# =============================================================================

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager - setup and teardown."""
    global redis_client
    
    logger.info("=" * 60)
    logger.info("  HONEYPOT LOAD BALANCER STARTING")
    logger.info("=" * 60)
    
    # Initialize Redis connection
    try:
        redis_client = redis.Redis(
            host="redis",
            port=6379,
            db=0,
            decode_responses=True
        )
        redis_client.ping()
        logger.info("Connected to Redis")
    except Exception as e:
        logger.warning(f"Redis connection failed: {e} - continuing without Redis")
        redis_client = None
    
    yield
    
    if redis_client:
        redis_client.close()
    logger.info("Load balancer shutdown complete")


app = FastAPI(
    title="Honeypot Load Balancer",
    description="Distributes attack traffic across honeypot nodes",
    version="1.0.0",
    lifespan=lifespan
)

# CORS for frontend access
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# =============================================================================
# API Endpoints
# =============================================================================

@app.get("/api/health")
async def health_check():
    """Health check endpoint with node statistics."""
    with nodes_lock:
        healthy_count = sum(1 for n in HONEYPOT_NODES.values() if n["healthy"])
        total_connections = sum(n["active_connections"] for n in HONEYPOT_NODES.values())
    
    return {
        "status": "healthy",
        "service": "load_balancer",
        "timestamp": datetime.utcnow().isoformat(),
        "nodes": {"total": len(HONEYPOT_NODES), "healthy": healthy_count},
        "active_connections": total_connections,
        "redis_connected": redis_client is not None
    }


@app.get("/api/nodes")
async def get_nodes():
    """Get all honeypot nodes with current status."""
    with nodes_lock:
        nodes_list = list(HONEYPOT_NODES.values())
    return {"nodes": nodes_list, "timestamp": datetime.utcnow().isoformat()}


@app.post("/api/balance")
async def balance_request(attack: AttackRequest):
    """
    Main load balancing endpoint.
    
    Receives incoming attack metadata and routes to optimal node.
    """
    node = select_node_least_connections(attack.protocol)
    
    if not node:
        raise HTTPException(status_code=503, detail="No healthy honeypot nodes available")
    
    increment_node_connections(node["id"])
    
    # Publish attack event to Redis
    event = {
        "source_ip": attack.source_ip,
        "node_id": node["id"],
        "protocol": attack.protocol,
        "port": attack.port,
        "payload": attack.payload,
        "event_type": "connection_start"
    }
    publish_attack_event(event)
    
    logger.info(f"Balanced {attack.source_ip} -> {node['id']}")
    
    return {
        "node_id": node["id"],
        "node_host": node["host"],
        "node_port": node["port"],
        "protocol": node["protocol"],
        "timestamp": datetime.utcnow().isoformat()
    }


@app.post("/api/connection/close")
async def close_connection(conn: ConnectionClose):
    """Handle connection close notification."""
    decrement_node_connections(conn.node_id)
    
    event = {
        "source_ip": conn.source_ip,
        "node_id": conn.node_id,
        "duration_seconds": conn.duration_seconds,
        "event_type": "connection_end"
    }
    publish_attack_event(event)
    
    return {"status": "closed", "node_id": conn.node_id}


@app.get("/api/balance-test")
async def balance_test():
    """
    Test endpoint to verify load distribution.
    
    Simulates 100 requests and shows distribution across nodes.
    """
    test_distribution = {node_id: 0 for node_id in HONEYPOT_NODES}
    
    # Simulate 100 requests
    for i in range(100):
        node = select_node_least_connections()
        if node:
            test_distribution[node["id"]] += 1
            increment_node_connections(node["id"])
    
    # Reset test loads
    with nodes_lock:
        for node_id in HONEYPOT_NODES:
            HONEYPOT_NODES[node_id]["active_connections"] = 0
    
    total = sum(test_distribution.values())
    percentages = {
        node_id: round(count / total * 100, 2) if total > 0 else 0
        for node_id, count in test_distribution.items()
    }
    
    return {
        "test_requests": 100,
        "distribution": test_distribution,
        "percentages": percentages,
        "algorithm": "least_connections",
        "result": "PASS" if all(p > 15 for p in percentages.values() if p > 0) else "UNEVEN"
    }


@app.get("/api/stats")
async def get_stats():
    """Get load balancer statistics."""
    with nodes_lock:
        total_attacks = sum(n["total_attacks"] for n in HONEYPOT_NODES.values())
        active_connections = sum(n["active_connections"] for n in HONEYPOT_NODES.values())
        healthy_nodes = sum(1 for n in HONEYPOT_NODES.values() if n["healthy"])
        
        per_node = [
            {
                "id": n["id"],
                "type": n["type"],
                "protocol": n["protocol"],
                "active_connections": n["active_connections"],
                "total_attacks": n["total_attacks"],
                "healthy": n["healthy"]
            }
            for n in HONEYPOT_NODES.values()
        ]
    
    return {
        "total_attacks": total_attacks,
        "active_connections": active_connections,
        "total_nodes": len(HONEYPOT_NODES),
        "healthy_nodes": healthy_nodes,
        "per_node": per_node,
        "timestamp": datetime.utcnow().isoformat()
    }


@app.post("/api/simulate-attack")
async def simulate_attack(request: Request):
    """Simulate an attack for testing purposes."""
    body = await request.json()
    
    attack = AttackRequest(
        source_ip=body.get("source_ip", "192.168.1.100"),
        protocol=body.get("protocol", "ssh"),
        port=body.get("port", 22),
        payload=body.get("payload", "test")
    )
    
    result = await balance_request(attack)
    
    attack_log = {
        "source_ip": attack.source_ip,
        "node_id": result["node_id"],
        "protocol": attack.protocol,
        "username": body.get("username", "root"),
        "password": body.get("password", "admin123"),
        "commands": body.get("commands", ["ls", "cat /etc/passwd"]),
        "urls": body.get("urls", []),
        "event_type": "attack_data"
    }
    publish_attack_event(attack_log)
    
    return {"status": "simulated", "attack": attack_log, "routed_to": result}


if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)
