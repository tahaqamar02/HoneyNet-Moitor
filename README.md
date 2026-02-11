# Distributed Honeypot Network
## Intelligent Load Balancing, Parallel Log Processing, Threat Analysis & Real-Time Dashboard

![Architecture](docs/architecture-diagram.png)

A production-ready distributed honeypot network system featuring intelligent attack distribution, parallel log processing with ThreadPoolExecutor, real-time threat analysis, and a modern React dashboard for security monitoring.

---

## 🎯 Features

### Load Balancer Service
- **Least-connections algorithm** for optimal attack distribution
- **Thread-safe** connection counting with locks
- **Redis Streams** integration for async event publishing
- Real-time node health monitoring
- Attack simulation endpoints for testing

### Backend API
- **FastAPI** REST API with async MongoDB driver
- Comprehensive attack statistics and metrics
- Threat intelligence endpoints (IOCs, patterns)
- Top attacker rankings with threat scores
- Geographic attack distribution

### Parallel Log Collector
- **ThreadPoolExecutor** with configurable workers (default: 4)
- **Redis Streams** consumer groups for scalable processing
- Geolocation enrichment for attack data
- Automatic reconnection on failures
- Batch processing for efficiency

### Threat Analyzer
- **Brute-force attack detection**
- **IOC extraction** (IPs, URLs, domains, hashes)
- **Attack pattern clustering**
- **Threat scoring** (0-10 scale)
- Parallel analysis with thread pool

### React Dashboard
- **Real-time** attack visualization
- **Chart.js** powered analytics
- Attack timeline, geographic distribution
- IOC browser, pattern viewer
- Top attacker rankings

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────────────┐
│                         DISTRIBUTED HONEYPOT NETWORK                      │
├─────────────────────────────────────────────────────────────────────────┤
│                                                                           │
│   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐              │
│   │  Cowrie SSH  │    │  Cowrie SSH  │    │   Dionaea    │              │
│   │  Honeypot 1  │    │  Honeypot 2  │    │  HTTP/SMB    │              │
│   └──────┬───────┘    └──────┬───────┘    └──────┬───────┘              │
│          │                   │                   │                       │
│          └───────────────────┼───────────────────┘                       │
│                              ▼                                           │
│                    ┌─────────────────────┐                               │
│                    │    LOAD BALANCER    │                               │
│                    │  (Least Connections)│                               │
│                    │    FastAPI:8000     │                               │
│                    └─────────┬───────────┘                               │
│                              │                                           │
│                              ▼                                           │
│                    ┌─────────────────────┐                               │
│                    │   REDIS STREAMS     │                               │
│                    │   (attack_logs)     │                               │
│                    └─────────┬───────────┘                               │
│                              │                                           │
│          ┌───────────────────┼───────────────────┐                       │
│          ▼                   ▼                   ▼                       │
│   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐              │
│   │   Collector  │    │   Collector  │    │   Collector  │              │
│   │   Worker 1   │    │   Worker 2   │    │   Worker N   │              │
│   │ (ThreadPool) │    │ (ThreadPool) │    │ (ThreadPool) │              │
│   └──────┬───────┘    └──────┬───────┘    └──────┬───────┘              │
│          └───────────────────┼───────────────────┘                       │
│                              ▼                                           │
│                    ┌─────────────────────┐                               │
│                    │      MongoDB        │                               │
│                    │   (attacks, iocs,   │                               │
│                    │ patterns, scores)   │                               │
│                    └─────────┬───────────┘                               │
│                              │                                           │
│          ┌───────────────────┼───────────────────┐                       │
│          ▼                   ▼                   ▼                       │
│   ┌──────────────┐    ┌──────────────┐    ┌──────────────┐              │
│   │   Analyzer   │    │  Backend API │    │  Dashboard   │              │
│   │ (Threat Det) │    │  FastAPI:8001│    │  React:3000  │              │
│   └──────────────┘    └──────────────┘    └──────────────┘              │
│                                                                           │
└─────────────────────────────────────────────────────────────────────────┘
```

---

## 🚀 Quick Start

### Prerequisites
- Docker & Docker Compose
- Git

### Deployment

```bash
# Clone the repository
git clone <repository-url>
cd Project_3

# Start all services
docker-compose up -d

# Check service status
docker-compose ps

# View logs
docker-compose logs -f

# Access the dashboard
# Open http://localhost:3000
```

### Services & Ports

| Service | Port | Description |
|---------|------|-------------|
| Dashboard | 3000 | React web interface |
| Load Balancer | 8000 | Attack distribution API |
| Backend API | 8001 | REST API for dashboard |
| Redis | 6379 | Message queue |
| MongoDB | 27017 | Database |

---

## 📁 Project Structure

```
Project_3/
├── docker-compose.yml          # Container orchestration
├── README.md                   # This file
│
├── load_balancer/              # Load Balancer Service
│   ├── main.py                 # FastAPI load balancer
│   ├── requirements.txt        # Python dependencies
│   └── Dockerfile
│
├── backend/                    # Backend Services
│   ├── api.py                  # REST API endpoints
│   ├── db.py                   # MongoDB connection & queries
│   ├── collector.py            # Parallel log processor
│   ├── analyzer.py             # Threat analysis engine
│   ├── models.py               # Pydantic models
│   ├── utils.py                # Utility functions
│   ├── requirements.txt
│   └── Dockerfile
│
├── honeypots/                  # Honeypot Configurations
│   ├── cowrie/                 # SSH honeypot
│   │   ├── cowrie.cfg
│   │   ├── userdb.txt
│   │   └── Dockerfile
│   └── dionaea/                # HTTP/SMB honeypot
│       ├── dionaea.cfg
│       └── Dockerfile
│
├── dashboard/                  # React Frontend
│   ├── src/
│   │   ├── main.jsx
│   │   ├── App.jsx
│   │   ├── api.js
│   │   ├── index.css
│   │   └── pages/
│   │       ├── Dashboard.jsx
│   │       ├── Attacks.jsx
│   │       ├── IOCs.jsx
│   │       ├── Patterns.jsx
│   │       └── TopAttackers.jsx
│   ├── package.json
│   ├── vite.config.js
│   ├── tailwind.config.js
│   ├── nginx.conf
│   └── Dockerfile
│
└── docs/                       # Documentation
    ├── architecture.md
    └── api-reference.md
```

---

## 🔧 Configuration

### Environment Variables

**Load Balancer:**
```env
REDIS_HOST=redis
REDIS_PORT=6379
REDIS_STREAM=attack_logs
```

**Backend/Collector/Analyzer:**
```env
MONGO_URI=mongodb://mongodb:27017
MONGO_DB_NAME=honeypot_db
REDIS_HOST=redis
REDIS_PORT=6379
NUM_WORKERS=4
ANALYSIS_INTERVAL=60
```

---

## 📊 API Endpoints

### Load Balancer (Port 8000)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/health` | GET | Health check |
| `/api/nodes` | GET | List honeypot nodes |
| `/api/balance` | POST | Distribute attack to honeypot |
| `/api/stats` | GET | Load balancer statistics |
| `/api/simulate-attack` | POST | Simulate attack (testing) |

### Backend API (Port 8001)

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/stats/overview` | GET | Dashboard statistics |
| `/api/stats/honeypots` | GET | Per-honeypot stats |
| `/api/stats/timeline` | GET | Attack timeline |
| `/api/stats/geo` | GET | Geographic distribution |
| `/api/attacks/recent` | GET | Recent attacks |
| `/api/iocs` | GET | Indicators of Compromise |
| `/api/patterns` | GET | Attack patterns |
| `/api/top-ips` | GET | Top attacker IPs |

---

## 🧪 Testing

### Simulate Attacks

```bash
# Simulate SSH attack
curl -X POST http://localhost:8000/api/simulate-attack \
  -H "Content-Type: application/json" \
  -d '{"source_ip": "192.168.1.100", "protocol": "ssh"}'

# Check attack was recorded
curl http://localhost:8001/api/attacks/recent?limit=5
```

### Run Load Balancer Test

```bash
curl -X POST http://localhost:8000/api/balance-test
```

---

## 📈 Dashboard Features

1. **Overview Dashboard**
   - Total attacks, unique IPs, attacks today
   - Attack timeline (24h chart)
   - Honeypot distribution chart
   - Geographic attack origins

2. **Attacks View**
   - Real-time attack log
   - Filter by protocol/node
   - Detailed attack inspection

3. **IOCs Browser**
   - IP addresses, URLs, domains, hashes
   - Risk scoring
   - Search and filter

4. **Patterns View**
   - Brute-force detection
   - Credential stuffing patterns
   - Suspicious command sequences

5. **Top Attackers**
   - Ranked by attack count
   - Threat score calculation
   - Attacker profiles

---

## 🔒 Security Considerations

- Honeypots should be deployed in isolated networks
- Use firewall rules to limit honeypot traffic
- Regularly backup MongoDB data
- Monitor resource usage
- Review collected data for false positives

---

## 📝 License

MIT License - See LICENSE file

---

## 👥 Contributors

- PDC Lab - 5th Semester Project

---

## 🆘 Troubleshooting

### Services not starting
```bash
docker-compose logs <service-name>
```

### Redis connection issues
```bash
docker exec -it honeypot-redis redis-cli ping
```

### MongoDB connection issues
```bash
docker exec -it honeypot-mongodb mongosh --eval "db.adminCommand('ping')"
```

### Dashboard not loading
Check if backend is running:
```bash
curl http://localhost:8001/api/health
```
