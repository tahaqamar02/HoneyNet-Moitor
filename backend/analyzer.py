"""
Analyzer Service - Threat Analysis Engine

Runs periodic analysis on collected attack data to:
1. Detect brute-force attacks
2. Extract IOCs (Indicators of Compromise)
3. Identify attack patterns
4. Calculate threat scores for IPs

Uses ThreadPoolExecutor for parallel analysis tasks.
"""

import os
import logging
import asyncio
import signal
import sys
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor
from typing import Dict, Any, List, Optional, Set
from collections import defaultdict
import json

from motor.motor_asyncio import AsyncIOMotorClient
import pymongo

from utils import (
    extract_urls, extract_domains, extract_ips, extract_hashes,
    analyze_commands, analyze_credentials, calculate_md5
)

# =============================================================================
# Configuration
# =============================================================================

MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongodb:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "honeypot_db")

ANALYSIS_INTERVAL = int(os.getenv("ANALYSIS_INTERVAL", "60"))  # seconds
NUM_ANALYSIS_WORKERS = int(os.getenv("NUM_ANALYSIS_WORKERS", "4"))

# Thresholds
BRUTE_FORCE_THRESHOLD = 10  # Attempts in window
BRUTE_FORCE_WINDOW = 300    # 5 minutes in seconds
HIGH_THREAT_SCORE = 7.0
CRITICAL_THREAT_SCORE = 9.0

# =============================================================================
# Logging Setup
# =============================================================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("analyzer")


# =============================================================================
# Analyzer Engine
# =============================================================================

class AnalyzerEngine:
    """
    Threat analysis engine.
    
    Runs multiple analysis tasks in parallel:
    - Brute force detection
    - IOC extraction
    - Pattern clustering
    - Threat scoring
    """
    
    def __init__(self):
        """Initialize analyzer engine."""
        self.mongo_client: Optional[pymongo.MongoClient] = None
        self.db = None
        self.running = False
        self.analysis_count = 0
        
        # Thread pool for parallel analysis
        self.executor = ThreadPoolExecutor(
            max_workers=NUM_ANALYSIS_WORKERS,
            thread_name_prefix="analyzer"
        )
        
        logger.info("AnalyzerEngine initialized")
    
    def connect(self):
        """Connect to MongoDB."""
        self.mongo_client = pymongo.MongoClient(MONGO_URI)
        self.db = self.mongo_client[MONGO_DB_NAME]
        logger.info(f"Connected to MongoDB: {MONGO_DB_NAME}")
    
    def disconnect(self):
        """Close database connection."""
        if self.mongo_client:
            self.mongo_client.close()
        logger.info("Disconnected from MongoDB")
    
    # =========================================================================
    # Brute Force Detection
    # =========================================================================
    
    def detect_brute_force(self) -> List[Dict]:
        """
        Detect brute-force attacks.
        
        Identifies IPs with high login attempt rates within
        a short time window.
        
        Returns:
            List of brute-force detection records
        """
        logger.info("Running brute-force detection...")
        
        window_start = datetime.utcnow() - timedelta(seconds=BRUTE_FORCE_WINDOW)
        
        # Aggregate attempts per IP in time window
        pipeline = [
            {
                "$match": {
                    "timestamp": {"$gte": window_start.isoformat()},
                    "protocol": "ssh"  # SSH brute force
                }
            },
            {
                "$group": {
                    "_id": "$source_ip",
                    "attempt_count": {"$sum": 1},
                    "usernames": {"$addToSet": "$username"},
                    "passwords": {"$addToSet": "$password"},
                    "first_attempt": {"$min": "$timestamp"},
                    "last_attempt": {"$max": "$timestamp"}
                }
            },
            {
                "$match": {
                    "attempt_count": {"$gte": BRUTE_FORCE_THRESHOLD}
                }
            },
            {"$sort": {"attempt_count": -1}}
        ]
        
        results = list(self.db.attacks.aggregate(pipeline))
        
        detections = []
        for r in results:
            detection = {
                "ip": r["_id"],
                "type": "brute_force",
                "attempt_count": r["attempt_count"],
                "unique_usernames": len(r.get("usernames", [])),
                "unique_passwords": len(r.get("passwords", [])),
                "window_seconds": BRUTE_FORCE_WINDOW,
                "first_attempt": r.get("first_attempt"),
                "last_attempt": r.get("last_attempt"),
                "detected_at": datetime.utcnow().isoformat()
            }
            detections.append(detection)
            
            # Store as pattern
            self._store_pattern({
                "pattern_type": "brute_force",
                "description": f"Brute-force attack from {r['_id']}: {r['attempt_count']} attempts",
                "source_ips": [r["_id"]],
                "indicators": [r["_id"]] + list(r.get("usernames", []))[:10],
                "attack_count": r["attempt_count"],
                "risk_level": "high" if r["attempt_count"] >= 50 else "medium",
                "first_seen": r.get("first_attempt"),
                "last_seen": r.get("last_attempt")
            })
        
        logger.info(f"Detected {len(detections)} brute-force attacks")
        return detections
    
    # =========================================================================
    # IOC Extraction
    # =========================================================================
    
    def extract_iocs(self) -> Dict[str, int]:
        """
        Extract Indicators of Compromise from attack data.
        
        Extracts:
        - Malicious IPs (high activity)
        - URLs from commands
        - Domains from commands
        - File hashes from payloads
        
        Returns:
            Dict with counts per IOC type
        """
        logger.info("Extracting IOCs...")
        
        counts = {"ip": 0, "url": 0, "domain": 0, "hash": 0}
        
        # Get recent attacks with commands
        recent = datetime.utcnow() - timedelta(hours=24)
        attacks = list(self.db.attacks.find({
            "timestamp": {"$gte": recent.isoformat()},
            "commands": {"$exists": True, "$ne": []}
        }).limit(1000))
        
        seen_urls: Set[str] = set()
        seen_domains: Set[str] = set()
        seen_hashes: Set[str] = set()
        
        for attack in attacks:
            commands = attack.get("commands", [])
            
            for cmd in commands:
                # Extract URLs
                urls = extract_urls(cmd)
                for url in urls:
                    if url not in seen_urls:
                        seen_urls.add(url)
                        self._store_ioc({
                            "type": "url",
                            "value": url,
                            "risk_score": 5.0,
                            "first_seen": attack.get("timestamp"),
                            "last_seen": attack.get("timestamp"),
                            "source_ip": attack.get("source_ip")
                        })
                        counts["url"] += 1
                
                # Extract domains
                domains = extract_domains(cmd)
                for domain in domains:
                    if domain not in seen_domains:
                        seen_domains.add(domain)
                        self._store_ioc({
                            "type": "domain",
                            "value": domain,
                            "risk_score": 4.0,
                            "first_seen": attack.get("timestamp"),
                            "last_seen": attack.get("timestamp"),
                            "source_ip": attack.get("source_ip")
                        })
                        counts["domain"] += 1
                
                # Extract hashes
                hashes = extract_hashes(cmd)
                for hash_type, hash_values in hashes.items():
                    for h in hash_values:
                        if h not in seen_hashes:
                            seen_hashes.add(h)
                            self._store_ioc({
                                "type": f"hash_{hash_type}",
                                "value": h,
                                "risk_score": 7.0,
                                "first_seen": attack.get("timestamp"),
                                "last_seen": attack.get("timestamp"),
                                "source_ip": attack.get("source_ip")
                            })
                            counts["hash"] += 1
        
        # Extract high-activity IPs as IOCs
        high_activity_ips = self._get_high_activity_ips()
        for ip_data in high_activity_ips:
            self._store_ioc({
                "type": "ip",
                "value": ip_data["ip"],
                "risk_score": ip_data.get("risk_score", 5.0),
                "first_seen": ip_data.get("first_seen"),
                "last_seen": ip_data.get("last_seen"),
                "attack_count": ip_data.get("attack_count", 0)
            })
            counts["ip"] += 1
        
        logger.info(f"Extracted IOCs: {counts}")
        return counts
    
    def _get_high_activity_ips(self) -> List[Dict]:
        """Get IPs with high attack activity."""
        pipeline = [
            {
                "$group": {
                    "_id": "$source_ip",
                    "attack_count": {"$sum": 1},
                    "first_seen": {"$min": "$timestamp"},
                    "last_seen": {"$max": "$timestamp"}
                }
            },
            {
                "$match": {
                    "attack_count": {"$gte": 20}
                }
            },
            {"$sort": {"attack_count": -1}},
            {"$limit": 100}
        ]
        
        results = list(self.db.attacks.aggregate(pipeline))
        
        return [
            {
                "ip": r["_id"],
                "attack_count": r["attack_count"],
                "first_seen": r.get("first_seen"),
                "last_seen": r.get("last_seen"),
                "risk_score": min(10.0, 3.0 + (r["attack_count"] / 20))
            }
            for r in results
        ]
    
    # =========================================================================
    # Pattern Detection
    # =========================================================================
    
    def detect_patterns(self) -> List[Dict]:
        """
        Detect attack patterns.
        
        Identifies:
        - Credential stuffing (same user/pass across IPs)
        - Command sequences
        - Coordinated attacks
        
        Returns:
            List of detected patterns
        """
        logger.info("Detecting attack patterns...")
        
        patterns = []
        
        # Credential stuffing detection
        cred_patterns = self._detect_credential_patterns()
        patterns.extend(cred_patterns)
        
        # Command sequence patterns
        cmd_patterns = self._detect_command_patterns()
        patterns.extend(cmd_patterns)
        
        logger.info(f"Detected {len(patterns)} patterns")
        return patterns
    
    def _detect_credential_patterns(self) -> List[Dict]:
        """Detect credential stuffing patterns."""
        # Find credentials used by multiple IPs
        pipeline = [
            {
                "$match": {
                    "username": {"$exists": True, "$ne": None},
                    "password": {"$exists": True, "$ne": None}
                }
            },
            {
                "$group": {
                    "_id": {"username": "$username", "password": "$password"},
                    "ips": {"$addToSet": "$source_ip"},
                    "count": {"$sum": 1}
                }
            },
            {
                "$match": {
                    "count": {"$gte": 5}
                }
            },
            {"$sort": {"count": -1}},
            {"$limit": 50}
        ]
        
        results = list(self.db.attacks.aggregate(pipeline))
        
        patterns = []
        for r in results:
            if len(r.get("ips", [])) >= 3:  # Multiple IPs using same creds
                pattern = {
                    "pattern_type": "credential_stuffing",
                    "description": f"Credential pair used by {len(r['ips'])} different IPs",
                    "indicators": [r["_id"]["username"]],
                    "source_ips": r["ips"][:20],
                    "attack_count": r["count"],
                    "risk_level": "high",
                    "first_seen": datetime.utcnow().isoformat()
                }
                patterns.append(pattern)
                self._store_pattern(pattern)
        
        return patterns
    
    def _detect_command_patterns(self) -> List[Dict]:
        """Detect common command sequences."""
        # Find frequently executed command sequences
        pipeline = [
            {
                "$match": {
                    "commands": {"$exists": True, "$ne": []}
                }
            },
            {
                "$unwind": "$commands"
            },
            {
                "$group": {
                    "_id": "$commands",
                    "count": {"$sum": 1},
                    "ips": {"$addToSet": "$source_ip"}
                }
            },
            {
                "$match": {
                    "count": {"$gte": 10}
                }
            },
            {"$sort": {"count": -1}},
            {"$limit": 30}
        ]
        
        results = list(self.db.attacks.aggregate(pipeline))
        
        patterns = []
        for r in results:
            command = r["_id"]
            # Analyze command for suspiciousness
            analysis = analyze_commands([command])
            
            if analysis["risk_level"] in ["medium", "high", "critical"]:
                pattern = {
                    "pattern_type": "suspicious_command",
                    "description": f"Suspicious command executed {r['count']} times",
                    "indicators": [command[:100]],  # Truncate
                    "source_ips": r["ips"][:20],
                    "attack_count": r["count"],
                    "risk_level": analysis["risk_level"],
                    "first_seen": datetime.utcnow().isoformat()
                }
                patterns.append(pattern)
                self._store_pattern(pattern)
        
        return patterns
    
    # =========================================================================
    # Threat Scoring
    # =========================================================================
    
    def calculate_threat_scores(self) -> int:
        """
        Calculate threat scores for all active IPs.
        
        Score is based on:
        - Attack count (0-3 points)
        - Brute force activity (0-2 points)
        - Command diversity (0-2 points)
        - Nodes targeted (0-1.5 points)
        - Suspicious commands (0-1.5 points)
        
        Returns:
            Number of IPs scored
        """
        logger.info("Calculating threat scores...")
        
        # Get all IPs with attacks
        pipeline = [
            {
                "$group": {
                    "_id": "$source_ip",
                    "attack_count": {"$sum": 1},
                    "nodes": {"$addToSet": "$node_id"},
                    "protocols": {"$addToSet": "$protocol"},
                    "usernames": {"$addToSet": "$username"},
                    "all_commands": {"$push": "$commands"}
                }
            },
            {"$limit": 500}
        ]
        
        results = list(self.db.attacks.aggregate(pipeline))
        scored_count = 0
        
        for r in results:
            ip = r["_id"]
            
            # Calculate score components
            score = 0.0
            details = {}
            
            # Attack count (0-3 points)
            attack_count = r["attack_count"]
            attack_score = min(3.0, attack_count / 50)
            score += attack_score
            details["attack_count"] = attack_count
            details["attack_score"] = attack_score
            
            # Brute force indicator (0-2 points)
            unique_users = len([u for u in r.get("usernames", []) if u])
            bf_score = min(2.0, unique_users / 25)
            score += bf_score
            details["unique_usernames"] = unique_users
            details["brute_force_score"] = bf_score
            
            # Command diversity (0-2 points)
            all_cmds = []
            for cmd_list in r.get("all_commands", []):
                if cmd_list:
                    all_cmds.extend(cmd_list)
            unique_cmds = len(set(all_cmds))
            cmd_score = min(2.0, unique_cmds / 20)
            score += cmd_score
            details["unique_commands"] = unique_cmds
            details["command_score"] = cmd_score
            
            # Nodes targeted (0-1.5 points)
            nodes_count = len(r.get("nodes", []))
            node_score = min(1.5, nodes_count / 3)
            score += node_score
            details["nodes_targeted"] = nodes_count
            details["node_score"] = node_score
            
            # Suspicious command bonus (0-1.5 points)
            cmd_analysis = analyze_commands(all_cmds[:100])
            if cmd_analysis["risk_level"] == "critical":
                score += 1.5
            elif cmd_analysis["risk_level"] == "high":
                score += 1.0
            elif cmd_analysis["risk_level"] == "medium":
                score += 0.5
            details["command_risk"] = cmd_analysis["risk_level"]
            
            # Normalize to 0-10 scale
            final_score = min(10.0, score)
            details["final_score"] = final_score
            
            # Determine risk level
            if final_score >= CRITICAL_THREAT_SCORE:
                risk_level = "critical"
            elif final_score >= HIGH_THREAT_SCORE:
                risk_level = "high"
            elif final_score >= 4.0:
                risk_level = "medium"
            else:
                risk_level = "low"
            
            details["risk_level"] = risk_level
            
            # Store threat score
            self._store_threat_score(ip, final_score, details)
            scored_count += 1
        
        logger.info(f"Calculated threat scores for {scored_count} IPs")
        return scored_count
    
    # =========================================================================
    # Storage Helpers
    # =========================================================================
    
    def _store_ioc(self, ioc_data: Dict):
        """Store or update IOC in database."""
        self.db.iocs.update_one(
            {"type": ioc_data["type"], "value": ioc_data["value"]},
            {
                "$set": {
                    "last_seen": ioc_data.get("last_seen"),
                    "risk_score": ioc_data.get("risk_score", 0)
                },
                "$inc": {"count": 1},
                "$setOnInsert": {
                    "first_seen": ioc_data.get("first_seen", datetime.utcnow().isoformat())
                }
            },
            upsert=True
        )
    
    def _store_pattern(self, pattern_data: Dict):
        """Store attack pattern in database."""
        # Use hash of pattern for deduplication
        pattern_hash = calculate_md5(
            f"{pattern_data['pattern_type']}:{json.dumps(sorted(pattern_data.get('indicators', [])))}"
        )
        
        self.db.patterns.update_one(
            {"pattern_hash": pattern_hash},
            {
                "$set": {
                    "pattern_type": pattern_data["pattern_type"],
                    "description": pattern_data["description"],
                    "indicators": pattern_data.get("indicators", []),
                    "source_ips": pattern_data.get("source_ips", []),
                    "risk_level": pattern_data.get("risk_level", "medium"),
                    "last_seen": datetime.utcnow().isoformat()
                },
                "$inc": {"attack_count": pattern_data.get("attack_count", 1)},
                "$setOnInsert": {
                    "first_seen": pattern_data.get("first_seen", datetime.utcnow().isoformat())
                }
            },
            upsert=True
        )
    
    def _store_threat_score(self, ip: str, score: float, details: Dict):
        """Store threat score for IP."""
        self.db.threat_scores.update_one(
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
    
    # =========================================================================
    # Main Analysis Loop
    # =========================================================================
    
    def run_analysis_cycle(self):
        """Run one complete analysis cycle."""
        logger.info("=" * 50)
        logger.info(f"Starting analysis cycle #{self.analysis_count + 1}")
        logger.info("=" * 50)
        
        start_time = datetime.utcnow()
        
        try:
            # Run analyses in parallel using thread pool
            futures = {
                self.executor.submit(self.detect_brute_force): "brute_force",
                self.executor.submit(self.extract_iocs): "iocs",
                self.executor.submit(self.detect_patterns): "patterns",
                self.executor.submit(self.calculate_threat_scores): "threat_scores"
            }
            
            results = {}
            for future in futures:
                analysis_type = futures[future]
                try:
                    results[analysis_type] = future.result(timeout=120)
                except Exception as e:
                    logger.error(f"Error in {analysis_type} analysis: {e}")
                    results[analysis_type] = None
            
            elapsed = (datetime.utcnow() - start_time).total_seconds()
            self.analysis_count += 1
            
            logger.info(f"Analysis cycle completed in {elapsed:.2f}s")
            logger.info(f"Results: {results}")
            
        except Exception as e:
            logger.error(f"Analysis cycle error: {e}")
    
    def start(self):
        """Start the analyzer service."""
        logger.info("=" * 60)
        logger.info("  ANALYZER SERVICE STARTING")
        logger.info(f"  Analysis Interval: {ANALYSIS_INTERVAL}s")
        logger.info(f"  Workers: {NUM_ANALYSIS_WORKERS}")
        logger.info("=" * 60)
        
        self.connect()
        self.running = True
        
        try:
            while self.running:
                self.run_analysis_cycle()
                
                # Wait for next interval
                logger.info(f"Sleeping for {ANALYSIS_INTERVAL}s...")
                for _ in range(ANALYSIS_INTERVAL):
                    if not self.running:
                        break
                    import time
                    time.sleep(1)
        
        except KeyboardInterrupt:
            logger.info("Received shutdown signal")
        
        finally:
            self.stop()
    
    def stop(self):
        """Stop the analyzer service."""
        logger.info("Stopping analyzer service...")
        self.running = False
        self.executor.shutdown(wait=True)
        self.disconnect()
        logger.info("Analyzer service stopped")


# =============================================================================
# Signal Handlers
# =============================================================================

_engine: Optional[AnalyzerEngine] = None

def signal_handler(signum, frame):
    """Handle shutdown signals."""
    global _engine
    logger.info(f"Received signal {signum}")
    if _engine:
        _engine.stop()
    sys.exit(0)


# =============================================================================
# Main Entry Point
# =============================================================================

def main():
    """Main entry point for analyzer service."""
    global _engine
    
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    _engine = AnalyzerEngine()
    _engine.start()


if __name__ == "__main__":
    main()
