# System Architecture

## Overview

The Distributed Honeypot Network is a microservices-based system designed to capture, process, analyze, and visualize cyber attacks in real-time. The architecture emphasizes scalability, parallel processing, and separation of concerns.

## Components

### 1. Load Balancer Service

**Purpose:** Intelligently distribute incoming attacks across honeypot nodes.

**Algorithm:** Least-connections with thread-safe counters

**Key Features:**
- Maintains real-time connection counts per node
- Publishes events to Redis Streams for async processing
- Health monitoring for all honeypot nodes
- FastAPI-based REST interface

**Data Flow:**
```
Attack → Load Balancer → Select Node (Least Connections) → Forward Attack
                      ↓
              Publish to Redis Stream
```

### 2. Redis Streams (Message Queue)

**Purpose:** Decouple attack reception from log processing.

**Stream Name:** `attack_logs`

**Consumer Group:** `collectors`

**Benefits:**
- At-least-once delivery guarantee
- Multiple consumers for parallel processing
- Persistence with AOF
- Built-in consumer group management

### 3. Collector Service (Parallel Processing)

**Purpose:** Process attack logs in parallel using ThreadPoolExecutor.

**Architecture:**
```
┌─────────────────────────────────────────────┐
│           CollectorService                   │
├─────────────────────────────────────────────┤
│  ThreadPoolExecutor (NUM_WORKERS=4)         │
│  ┌─────────┐ ┌─────────┐ ┌─────────┐       │
│  │Worker 1 │ │Worker 2 │ │Worker N │       │
│  │ (Read)  │ │ (Read)  │ │ (Read)  │       │
│  │ (Enrich)│ │ (Enrich)│ │ (Enrich)│       │
│  │ (Store) │ │ (Store) │ │ (Store) │       │
│  └─────────┘ └─────────┘ └─────────┘       │
└─────────────────────────────────────────────┘
```

**Processing Pipeline:**
1. Read batch from Redis Stream (XREADGROUP)
2. Parse JSON event data
3. Enrich with geolocation
4. Sanitize sensitive data
5. Store in MongoDB
6. Acknowledge event (XACK)

### 4. Analyzer Service (Threat Intelligence)

**Purpose:** Detect patterns, extract IOCs, calculate threat scores.

**Analysis Tasks (Parallel):**
1. **Brute Force Detection** - High login attempt rates
2. **IOC Extraction** - URLs, domains, hashes from commands
3. **Pattern Clustering** - Credential stuffing, command sequences
4. **Threat Scoring** - 0-10 scale based on behavior

**Scoring Algorithm:**
```python
score = 0
score += min(3.0, attack_count / 50)      # Attack volume
score += min(2.0, unique_usernames / 25)  # Brute force indicator
score += min(2.0, unique_commands / 20)   # Command diversity
score += min(1.5, nodes_targeted / 3)     # Target spread
score += command_risk_bonus               # Suspicious commands
```

### 5. MongoDB (Database)

**Collections:**

| Collection | Purpose |
|------------|---------|
| `attacks` | Raw attack logs with enrichment |
| `iocs` | Extracted indicators of compromise |
| `patterns` | Detected attack patterns |
| `threat_scores` | Per-IP threat assessments |

**Indexes:**
- `attacks.timestamp` (descending)
- `attacks.source_ip`
- `attacks.protocol`
- `iocs.type`, `iocs.risk_score`
- `threat_scores.ip`, `threat_scores.score`

### 6. Backend API

**Purpose:** Provide REST endpoints for dashboard and integrations.

**Endpoints Categories:**
- Statistics & Metrics
- Attack Data
- Threat Intelligence (IOCs)
- Attack Patterns
- Top Attackers

### 7. React Dashboard

**Purpose:** Real-time visualization of honeypot network.

**Technology Stack:**
- React 18 with Vite
- TailwindCSS for styling
- Chart.js for visualizations
- React Router for navigation

**Pages:**
- Dashboard (Overview)
- Attacks (Live feed)
- IOCs (Threat intelligence)
- Patterns (Attack patterns)
- Top Attackers (Rankings)

## Data Flow

```
┌──────────────┐
│   Attacker   │
└──────┬───────┘
       │ Attack
       ▼
┌──────────────┐
│  Honeypot    │───────────────────┐
│   (Cowrie/   │                   │
│   Dionaea)   │                   │
└──────┬───────┘                   │
       │ Log Event                 │
       ▼                           │
┌──────────────┐                   │
│    Load      │                   │
│   Balancer   │◄──────────────────┘
│  (Port 8000) │     Least-Connections
└──────┬───────┘
       │ Publish
       ▼
┌──────────────┐
│    Redis     │
│   Streams    │
└──────┬───────┘
       │ Consume (Parallel)
       ▼
┌──────────────┐
│  Collector   │
│  (Workers)   │
└──────┬───────┘
       │ Store
       ▼
┌──────────────┐
│   MongoDB    │
└──────┬───────┘
       │ Read
       ├────────────────┐
       ▼                ▼
┌──────────────┐  ┌──────────────┐
│   Analyzer   │  │  Backend API │
└──────────────┘  └──────┬───────┘
                         │ REST
                         ▼
                  ┌──────────────┐
                  │  Dashboard   │
                  │  (React)     │
                  └──────────────┘
```

## Scalability

### Horizontal Scaling

1. **Collectors:** Add more collector containers
2. **Honeypots:** Add more honeypot nodes
3. **API:** Load balance multiple backend instances

### Vertical Scaling

1. Increase `NUM_WORKERS` for collectors
2. Increase `BATCH_SIZE` for throughput
3. Add MongoDB replica set for read scaling

## Security Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    DMZ / Isolated Network                    │
│  ┌───────────┐  ┌───────────┐  ┌───────────┐               │
│  │ Honeypot  │  │ Honeypot  │  │ Honeypot  │               │
│  └─────┬─────┘  └─────┬─────┘  └─────┬─────┘               │
│        └──────────────┼──────────────┘                      │
│                       │                                      │
│                       ▼                                      │
│              ┌─────────────────┐                            │
│              │  Load Balancer  │                            │
│              └────────┬────────┘                            │
└───────────────────────┼─────────────────────────────────────┘
                        │
                        │ Internal Network Only
                        ▼
┌───────────────────────────────────────────────────────────────┐
│                    Internal Network                            │
│  ┌─────────┐  ┌─────────┐  ┌───────────┐  ┌──────────────┐  │
│  │  Redis  │  │ MongoDB │  │ Collector │  │   Analyzer   │  │
│  └─────────┘  └─────────┘  └───────────┘  └──────────────┘  │
│                                                               │
│  ┌─────────────┐  ┌─────────────┐                           │
│  │ Backend API │  │  Dashboard  │                           │
│  └─────────────┘  └─────────────┘                           │
└───────────────────────────────────────────────────────────────┘
```

## Performance Considerations

1. **Batch Processing:** Collector processes events in batches
2. **Index Optimization:** MongoDB indexes on frequently queried fields
3. **Connection Pooling:** Reuse database connections
4. **Async I/O:** FastAPI async handlers for API
5. **Redis Pipelining:** Batch Redis operations where possible
