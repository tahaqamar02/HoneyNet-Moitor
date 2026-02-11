"""
Collector Service - Parallel Log Processing

Uses ThreadPoolExecutor to run multiple workers that:
1. Read attack events from Redis Streams (attack_logs)
2. Enrich data with geolocation
3. Store processed attacks in MongoDB

This service runs continuously, consuming events published
by the load balancer when attacks are routed to honeypots.
"""

import os
import json
import logging
import asyncio
import signal
import sys
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Dict, Any, List, Optional
import threading

import redis
from motor.motor_asyncio import AsyncIOMotorClient

from utils import get_ip_geolocation, sanitize_log_data

# =============================================================================
# Configuration
# =============================================================================

REDIS_HOST = os.getenv("REDIS_HOST", "redis")
REDIS_PORT = int(os.getenv("REDIS_PORT", "6379"))
REDIS_STREAM = os.getenv("REDIS_STREAM", "attack_logs")
CONSUMER_GROUP = os.getenv("CONSUMER_GROUP", "collectors")
CONSUMER_NAME = os.getenv("CONSUMER_NAME", f"collector-{os.getpid()}")

MONGO_URI = os.getenv("MONGO_URI", "mongodb://mongodb:27017")
MONGO_DB_NAME = os.getenv("MONGO_DB_NAME", "honeypot_db")

NUM_WORKERS = int(os.getenv("NUM_WORKERS", "4"))
BATCH_SIZE = int(os.getenv("BATCH_SIZE", "100"))
POLL_TIMEOUT_MS = int(os.getenv("POLL_TIMEOUT_MS", "5000"))

# =============================================================================
# Logging Setup
# =============================================================================

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger("collector")


# =============================================================================
# Collector Worker Class
# =============================================================================

class CollectorWorker:
    """
    Worker that processes attack events from Redis Stream.
    
    Each worker:
    1. Reads batch of events from Redis
    2. Enriches with geolocation
    3. Writes to MongoDB
    4. Acknowledges processed events
    """
    
    def __init__(self, worker_id: int):
        """
        Initialize collector worker.
        
        Args:
            worker_id: Unique worker identifier
        """
        self.worker_id = worker_id
        self.worker_name = f"worker-{worker_id}"
        self.running = True
        self.processed_count = 0
        self.error_count = 0
        
        # Redis connection (each worker gets its own)
        self.redis_client: Optional[redis.Redis] = None
        
        # MongoDB connection
        self.mongo_client: Optional[AsyncIOMotorClient] = None
        self.db = None
        
        logger.info(f"[{self.worker_name}] Initialized")
    
    def connect(self):
        """Establish database connections."""
        try:
            # Connect to Redis
            self.redis_client = redis.Redis(
                host=REDIS_HOST,
                port=REDIS_PORT,
                decode_responses=True
            )
            self.redis_client.ping()
            logger.info(f"[{self.worker_name}] Connected to Redis")
            
            # Ensure consumer group exists
            try:
                self.redis_client.xgroup_create(
                    REDIS_STREAM,
                    CONSUMER_GROUP,
                    id='0',
                    mkstream=True
                )
                logger.info(f"[{self.worker_name}] Created consumer group: {CONSUMER_GROUP}")
            except redis.ResponseError as e:
                if "BUSYGROUP" not in str(e):
                    raise
                # Group already exists
            
            # Connect to MongoDB (sync wrapper for thread)
            import pymongo
            self.mongo_sync = pymongo.MongoClient(MONGO_URI)
            self.db_sync = self.mongo_sync[MONGO_DB_NAME]
            logger.info(f"[{self.worker_name}] Connected to MongoDB")
            
        except Exception as e:
            logger.error(f"[{self.worker_name}] Connection error: {e}")
            raise
    
    def disconnect(self):
        """Close database connections."""
        if self.redis_client:
            self.redis_client.close()
        if hasattr(self, 'mongo_sync') and self.mongo_sync:
            self.mongo_sync.close()
        logger.info(f"[{self.worker_name}] Disconnected")
    
    def process_event(self, event_id: str, event_data: Dict) -> bool:
        """
        Process a single attack event.
        
        Args:
            event_id: Redis stream event ID
            event_data: Event payload
            
        Returns:
            True if processed successfully
        """
        try:
            # Parse event data - Redis stream sends flat key-value pairs
            attack_data = {}
            for key, value in event_data.items():
                try:
                    # Try to parse JSON values
                    attack_data[key] = json.loads(value) if isinstance(value, str) and value.startswith(('[', '{')) else value
                except (json.JSONDecodeError, TypeError):
                    attack_data[key] = value
            
            # Enrich with geolocation (blocking call in thread)
            source_ip = attack_data.get("source_ip", "")
            if source_ip:
                # Simplified sync geolocation for thread
                geo = self._get_geo_sync(source_ip)
                attack_data["country"] = geo.get("country")
                attack_data["city"] = geo.get("city")
                attack_data["asn"] = geo.get("asn")
            
            # Add processing metadata
            attack_data["processed_at"] = datetime.utcnow().isoformat()
            attack_data["collector_worker"] = self.worker_name
            
            # Sanitize and store
            clean_data = sanitize_log_data(attack_data)
            
            # Insert into MongoDB
            self.db_sync.attacks.insert_one(clean_data)
            
            # Acknowledge event
            self.redis_client.xack(REDIS_STREAM, CONSUMER_GROUP, event_id)
            
            self.processed_count += 1
            return True
            
        except Exception as e:
            logger.error(f"[{self.worker_name}] Error processing event {event_id}: {e}")
            self.error_count += 1
            return False
    
    def _get_geo_sync(self, ip: str) -> Dict:
        """Synchronous geolocation lookup."""
        # Simplified implementation for thread context
        from utils import is_private_ip
        
        if is_private_ip(ip):
            return {"country": "Private", "city": "Local", "asn": "Private"}
        
        # In production, use actual GeoIP database
        first_octet = int(ip.split('.')[0]) if '.' in ip else 0
        
        geo_map = {
            (1, 50): ("United States", "New York", "AS15169"),
            (50, 100): ("China", "Beijing", "AS4134"),
            (100, 150): ("Russia", "Moscow", "AS8402"),
            (150, 200): ("Germany", "Berlin", "AS3320"),
            (200, 256): ("Brazil", "São Paulo", "AS28573")
        }
        
        for (low, high), (country, city, asn) in geo_map.items():
            if low <= first_octet < high:
                return {"country": country, "city": city, "asn": asn}
        
        return {"country": "Unknown", "city": "Unknown", "asn": "Unknown"}
    
    def run(self):
        """
        Main worker loop.
        
        Continuously reads from Redis stream and processes events.
        """
        logger.info(f"[{self.worker_name}] Starting main loop")
        
        try:
            self.connect()
            
            while self.running:
                try:
                    # Read batch of events from stream
                    events = self.redis_client.xreadgroup(
                        CONSUMER_GROUP,
                        self.worker_name,
                        {REDIS_STREAM: '>'},
                        count=BATCH_SIZE,
                        block=POLL_TIMEOUT_MS
                    )
                    
                    if not events:
                        continue
                    
                    # Process each event
                    for stream_name, messages in events:
                        for event_id, event_data in messages:
                            self.process_event(event_id, event_data)
                    
                    # Log progress periodically
                    if self.processed_count % 100 == 0 and self.processed_count > 0:
                        logger.info(
                            f"[{self.worker_name}] Processed: {self.processed_count}, "
                            f"Errors: {self.error_count}"
                        )
                
                except redis.ConnectionError as e:
                    logger.error(f"[{self.worker_name}] Redis connection lost: {e}")
                    # Attempt reconnect
                    import time
                    time.sleep(5)
                    try:
                        self.connect()
                    except Exception:
                        pass
                
                except Exception as e:
                    logger.error(f"[{self.worker_name}] Error in main loop: {e}")
                    import time
                    time.sleep(1)
            
        finally:
            self.disconnect()
            logger.info(
                f"[{self.worker_name}] Stopped. "
                f"Total processed: {self.processed_count}, Errors: {self.error_count}"
            )
    
    def stop(self):
        """Signal worker to stop."""
        self.running = False


# =============================================================================
# Collector Service Manager
# =============================================================================

class CollectorService:
    """
    Manages pool of collector workers.
    
    Uses ThreadPoolExecutor to run multiple workers in parallel,
    each consuming from the Redis stream.
    """
    
    def __init__(self, num_workers: int = NUM_WORKERS):
        """
        Initialize collector service.
        
        Args:
            num_workers: Number of parallel workers
        """
        self.num_workers = num_workers
        self.workers: List[CollectorWorker] = []
        self.executor: Optional[ThreadPoolExecutor] = None
        self.running = False
        
        logger.info(f"CollectorService initialized with {num_workers} workers")
    
    def start(self):
        """Start all collector workers."""
        logger.info("=" * 60)
        logger.info("  COLLECTOR SERVICE STARTING")
        logger.info(f"  Workers: {self.num_workers}")
        logger.info(f"  Redis: {REDIS_HOST}:{REDIS_PORT}")
        logger.info(f"  Stream: {REDIS_STREAM}")
        logger.info(f"  Consumer Group: {CONSUMER_GROUP}")
        logger.info("=" * 60)
        
        self.running = True
        
        # Create worker instances
        self.workers = [
            CollectorWorker(i) for i in range(self.num_workers)
        ]
        
        # Create thread pool
        self.executor = ThreadPoolExecutor(
            max_workers=self.num_workers,
            thread_name_prefix="collector"
        )
        
        # Submit workers to thread pool
        futures = [
            self.executor.submit(worker.run)
            for worker in self.workers
        ]
        
        logger.info(f"Started {len(futures)} collector workers")
        
        # Wait for completion (or shutdown)
        try:
            for future in as_completed(futures):
                try:
                    future.result()
                except Exception as e:
                    logger.error(f"Worker exception: {e}")
        except KeyboardInterrupt:
            logger.info("Received shutdown signal")
            self.stop()
    
    def stop(self):
        """Stop all workers gracefully."""
        logger.info("Stopping collector service...")
        
        self.running = False
        
        # Signal all workers to stop
        for worker in self.workers:
            worker.stop()
        
        # Shutdown thread pool
        if self.executor:
            self.executor.shutdown(wait=True, cancel_futures=False)
        
        # Print final stats
        total_processed = sum(w.processed_count for w in self.workers)
        total_errors = sum(w.error_count for w in self.workers)
        
        logger.info("=" * 60)
        logger.info("  COLLECTOR SERVICE STOPPED")
        logger.info(f"  Total Processed: {total_processed}")
        logger.info(f"  Total Errors: {total_errors}")
        logger.info("=" * 60)
    
    def get_stats(self) -> Dict:
        """Get service statistics."""
        return {
            "workers": self.num_workers,
            "running": self.running,
            "total_processed": sum(w.processed_count for w in self.workers),
            "total_errors": sum(w.error_count for w in self.workers),
            "per_worker": [
                {
                    "id": w.worker_id,
                    "processed": w.processed_count,
                    "errors": w.error_count
                }
                for w in self.workers
            ]
        }


# =============================================================================
# Signal Handlers
# =============================================================================

_service: Optional[CollectorService] = None

def signal_handler(signum, frame):
    """Handle shutdown signals."""
    global _service
    logger.info(f"Received signal {signum}")
    if _service:
        _service.stop()
    sys.exit(0)


# =============================================================================
# Main Entry Point
# =============================================================================

def main():
    """Main entry point for collector service."""
    global _service
    
    # Register signal handlers
    signal.signal(signal.SIGINT, signal_handler)
    signal.signal(signal.SIGTERM, signal_handler)
    
    # Create and start service
    _service = CollectorService(num_workers=NUM_WORKERS)
    _service.start()


if __name__ == "__main__":
    main()
