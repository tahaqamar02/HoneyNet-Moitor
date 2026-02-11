import React, { useState, useEffect } from 'react';
import { Line, Doughnut, Bar } from 'react-chartjs-2';
import {
  Chart as ChartJS,
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend,
  Filler
} from 'chart.js';
import { 
  Activity, Shield, Users, Server, 
  TrendingUp, Clock, Globe, AlertTriangle 
} from 'lucide-react';
import { getStatsOverview, getHoneypotStats, getAttackTimeline, getGeoStats } from '../api';

// Register Chart.js components
ChartJS.register(
  CategoryScale,
  LinearScale,
  PointElement,
  LineElement,
  BarElement,
  ArcElement,
  Title,
  Tooltip,
  Legend,
  Filler
);

// Stat Card Component
function StatCard({ icon: Icon, label, value, change, color = 'blue' }) {
  const colors = {
    blue: 'text-cyber-blue border-cyber-blue/30',
    green: 'text-cyber-green border-cyber-green/30',
    red: 'text-cyber-red border-cyber-red/30',
    yellow: 'text-cyber-yellow border-cyber-yellow/30',
  };

  return (
    <div className={`cyber-card p-6 border ${colors[color]}`}>
      <div className="flex items-center justify-between">
        <div>
          <p className="text-gray-400 text-sm mb-1">{label}</p>
          <p className="text-3xl font-bold text-white">{value}</p>
          {change && (
            <p className={`text-sm mt-1 ${change > 0 ? 'text-cyber-red' : 'text-cyber-green'}`}>
              {change > 0 ? '↑' : '↓'} {Math.abs(change)}% from yesterday
            </p>
          )}
        </div>
        <Icon className={`w-12 h-12 ${colors[color].split(' ')[0]} opacity-50`} />
      </div>
    </div>
  );
}

// Dashboard Page Component
function Dashboard() {
  const [stats, setStats] = useState(null);
  const [honeypots, setHoneypots] = useState([]);
  const [timeline, setTimeline] = useState([]);
  const [geoData, setGeoData] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);

  // Fetch data on component mount
  useEffect(() => {
    fetchDashboardData();
    
    // Auto-refresh every 30 seconds
    const interval = setInterval(fetchDashboardData, 30000);
    return () => clearInterval(interval);
  }, []);

  const fetchDashboardData = async () => {
    try {
      const [statsData, honeypotsData, timelineData, geoStatsData] = await Promise.all([
        getStatsOverview(),
        getHoneypotStats(),
        getAttackTimeline(24),
        getGeoStats()
      ]);

      setStats(statsData);
      setHoneypots(honeypotsData.honeypots || []);
      setTimeline(timelineData.timeline || []);
      setGeoData(geoStatsData.countries || []);
      setLoading(false);
    } catch (err) {
      console.error('Error fetching dashboard data:', err);
      setError('Failed to load dashboard data');
      setLoading(false);
      
      // Use mock data for demo
      setStats({
        total_attacks: 15847,
        unique_ips: 3421,
        attacks_today: 523,
        attacks_per_hour: 21.79,
        active_honeypots: 4,
        top_protocol: 'ssh'
      });
      setHoneypots([
        { node_id: 'honeypot-ssh-1', node_type: 'cowrie', protocol: 'ssh', total_attacks: 5234, unique_ips: 1234 },
        { node_id: 'honeypot-ssh-2', node_type: 'cowrie', protocol: 'ssh', total_attacks: 4521, unique_ips: 987 },
        { node_id: 'honeypot-http-1', node_type: 'dionaea', protocol: 'http', total_attacks: 3892, unique_ips: 756 },
        { node_id: 'honeypot-http-2', node_type: 'dionaea', protocol: 'http', total_attacks: 2200, unique_ips: 444 }
      ]);
      setTimeline(generateMockTimeline());
      setGeoData([
        { country: 'China', attacks: 4521, unique_ips: 890 },
        { country: 'Russia', attacks: 3214, unique_ips: 654 },
        { country: 'United States', attacks: 2876, unique_ips: 543 },
        { country: 'Brazil', attacks: 1543, unique_ips: 321 },
        { country: 'India', attacks: 987, unique_ips: 234 }
      ]);
    }
  };

  // Generate mock timeline data
  const generateMockTimeline = () => {
    const data = [];
    const now = new Date();
    for (let i = 23; i >= 0; i--) {
      const time = new Date(now - i * 3600000);
      data.push({
        timestamp: time.toISOString().slice(0, 13) + ':00:00',
        count: Math.floor(Math.random() * 50) + 10
      });
    }
    return data;
  };

  // Chart configurations
  const timelineChartData = {
    labels: timeline.map(t => t.timestamp?.slice(11, 16) || ''),
    datasets: [{
      label: 'Attacks',
      data: timeline.map(t => t.count),
      borderColor: '#00d4ff',
      backgroundColor: 'rgba(0, 212, 255, 0.1)',
      fill: true,
      tension: 0.4
    }]
  };

  const timelineChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: { display: false },
      tooltip: {
        backgroundColor: '#1a1a2e',
        borderColor: '#00d4ff',
        borderWidth: 1
      }
    },
    scales: {
      x: {
        grid: { color: 'rgba(255,255,255,0.05)' },
        ticks: { color: '#888' }
      },
      y: {
        grid: { color: 'rgba(255,255,255,0.05)' },
        ticks: { color: '#888' }
      }
    }
  };

  const protocolChartData = {
    labels: honeypots.map(h => h.node_id),
    datasets: [{
      data: honeypots.map(h => h.total_attacks),
      backgroundColor: ['#00d4ff', '#00ff88', '#ff4444', '#ffcc00'],
      borderWidth: 0
    }]
  };

  const protocolChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    plugins: {
      legend: {
        position: 'bottom',
        labels: { color: '#888', padding: 20 }
      }
    }
  };

  const geoChartData = {
    labels: geoData.slice(0, 10).map(g => g.country),
    datasets: [{
      label: 'Attacks',
      data: geoData.slice(0, 10).map(g => g.attacks),
      backgroundColor: '#00d4ff',
      borderRadius: 4
    }]
  };

  const geoChartOptions = {
    responsive: true,
    maintainAspectRatio: false,
    indexAxis: 'y',
    plugins: {
      legend: { display: false }
    },
    scales: {
      x: {
        grid: { color: 'rgba(255,255,255,0.05)' },
        ticks: { color: '#888' }
      },
      y: {
        grid: { display: false },
        ticks: { color: '#888' }
      }
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center h-96">
        <div className="text-cyber-blue text-xl">Loading dashboard...</div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Page Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-white">Security Dashboard</h1>
        <div className="flex items-center text-gray-400 text-sm">
          <Clock className="w-4 h-4 mr-2" />
          Last updated: {new Date().toLocaleTimeString()}
        </div>
      </div>

      {/* Stats Grid */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-4">
        <StatCard
          icon={Activity}
          label="Total Attacks"
          value={stats?.total_attacks?.toLocaleString() || '0'}
          change={12}
          color="blue"
        />
        <StatCard
          icon={Users}
          label="Unique Attackers"
          value={stats?.unique_ips?.toLocaleString() || '0'}
          color="yellow"
        />
        <StatCard
          icon={AlertTriangle}
          label="Attacks Today"
          value={stats?.attacks_today?.toLocaleString() || '0'}
          change={8}
          color="red"
        />
        <StatCard
          icon={Server}
          label="Active Honeypots"
          value={stats?.active_honeypots || '0'}
          color="green"
        />
      </div>

      {/* Charts Row */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        {/* Timeline Chart */}
        <div className="lg:col-span-2 cyber-card p-6">
          <h2 className="text-lg font-semibold text-white mb-4 flex items-center">
            <TrendingUp className="w-5 h-5 mr-2 text-cyber-blue" />
            Attack Timeline (24h)
          </h2>
          <div className="h-64">
            <Line data={timelineChartData} options={timelineChartOptions} />
          </div>
        </div>

        {/* Protocol Distribution */}
        <div className="cyber-card p-6">
          <h2 className="text-lg font-semibold text-white mb-4 flex items-center">
            <Shield className="w-5 h-5 mr-2 text-cyber-blue" />
            Honeypot Distribution
          </h2>
          <div className="h-64">
            <Doughnut data={protocolChartData} options={protocolChartOptions} />
          </div>
        </div>
      </div>

      {/* Geographic & Honeypot Stats */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Geographic Distribution */}
        <div className="cyber-card p-6">
          <h2 className="text-lg font-semibold text-white mb-4 flex items-center">
            <Globe className="w-5 h-5 mr-2 text-cyber-blue" />
            Top Attack Origins
          </h2>
          <div className="h-72">
            <Bar data={geoChartData} options={geoChartOptions} />
          </div>
        </div>

        {/* Honeypot Status Table */}
        <div className="cyber-card p-6">
          <h2 className="text-lg font-semibold text-white mb-4 flex items-center">
            <Server className="w-5 h-5 mr-2 text-cyber-blue" />
            Honeypot Status
          </h2>
          <div className="overflow-x-auto">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>Node</th>
                  <th>Type</th>
                  <th>Protocol</th>
                  <th>Attacks</th>
                  <th>Unique IPs</th>
                </tr>
              </thead>
              <tbody>
                {honeypots.map((hp, idx) => (
                  <tr key={idx}>
                    <td className="text-cyber-blue">{hp.node_id}</td>
                    <td>{hp.node_type}</td>
                    <td>
                      <span className={`badge ${hp.protocol === 'ssh' ? 'badge-medium' : 'badge-low'}`}>
                        {hp.protocol?.toUpperCase()}
                      </span>
                    </td>
                    <td>{hp.total_attacks?.toLocaleString()}</td>
                    <td>{hp.unique_ips?.toLocaleString()}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
}

export default Dashboard;
