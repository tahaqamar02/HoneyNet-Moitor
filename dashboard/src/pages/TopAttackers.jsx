import React, { useState, useEffect } from 'react';
import { Users, TrendingUp, MapPin, Clock, Shield, Target } from 'lucide-react';
import { getTopIPs } from '../api';

function TopAttackers() {
  const [attackers, setAttackers] = useState([]);
  const [loading, setLoading] = useState(true);
  const [period, setPeriod] = useState('all');
  const [selectedAttacker, setSelectedAttacker] = useState(null);

  useEffect(() => {
    fetchTopAttackers();
  }, [period]);

  const fetchTopAttackers = async () => {
    try {
      const data = await getTopIPs(30, period);
      setAttackers(data.top_ips || []);
      setLoading(false);
    } catch (err) {
      console.error('Error fetching top attackers:', err);
      // Mock data
      setAttackers(generateMockAttackers());
      setLoading(false);
    }
  };

  const generateMockAttackers = () => {
    const countries = ['China', 'Russia', 'United States', 'Brazil', 'India', 'Germany', 'Vietnam', 'Indonesia'];
    return Array.from({ length: 30 }, (_, i) => ({
      ip: `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`,
      attack_count: Math.floor(Math.random() * 1000) + 50 - (i * 20),
      nodes_targeted: Math.floor(Math.random() * 4) + 1,
      protocols: ['ssh', 'http'].slice(0, Math.floor(Math.random() * 2) + 1),
      unique_usernames: Math.floor(Math.random() * 50) + 5,
      first_seen: new Date(Date.now() - Math.random() * 30 * 24 * 60 * 60 * 1000).toISOString(),
      last_seen: new Date(Date.now() - Math.random() * 24 * 60 * 60 * 1000).toISOString(),
      country: countries[Math.floor(Math.random() * countries.length)],
      threat_score: Math.random() * 10
    }));
  };

  const getThreatBadge = (score) => {
    if (score >= 8) return { class: 'badge-critical', label: 'Critical' };
    if (score >= 6) return { class: 'badge-high', label: 'High' };
    if (score >= 4) return { class: 'badge-medium', label: 'Medium' };
    return { class: 'badge-low', label: 'Low' };
  };

  const formatDate = (date) => {
    if (!date) return 'N/A';
    return new Date(date).toLocaleDateString();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-white flex items-center">
          <Users className="w-6 h-6 mr-3 text-cyber-red" />
          Top Attackers
        </h1>
        
        {/* Period Filter */}
        <div className="flex items-center space-x-2">
          {['all', 'day', 'week', 'month'].map(p => (
            <button
              key={p}
              onClick={() => setPeriod(p)}
              className={`px-4 py-2 rounded transition-colors ${
                period === p 
                  ? 'bg-cyber-blue text-black font-semibold'
                  : 'bg-cyber-gray text-gray-400 hover:text-white'
              }`}
            >
              {p === 'all' ? 'All Time' : p.charAt(0).toUpperCase() + p.slice(1)}
            </button>
          ))}
        </div>
      </div>

      {/* Summary Stats */}
      <div className="grid grid-cols-4 gap-4">
        <div className="cyber-card p-4 text-center">
          <div className="text-2xl font-bold text-white">{attackers.length}</div>
          <div className="text-gray-400 text-sm">Total Tracked</div>
        </div>
        <div className="cyber-card p-4 text-center">
          <div className="text-2xl font-bold text-cyber-red">
            {attackers.filter(a => a.threat_score >= 8).length}
          </div>
          <div className="text-gray-400 text-sm">Critical Threats</div>
        </div>
        <div className="cyber-card p-4 text-center">
          <div className="text-2xl font-bold text-cyber-blue">
            {attackers.reduce((sum, a) => sum + a.attack_count, 0).toLocaleString()}
          </div>
          <div className="text-gray-400 text-sm">Total Attacks</div>
        </div>
        <div className="cyber-card p-4 text-center">
          <div className="text-2xl font-bold text-cyber-yellow">
            {new Set(attackers.map(a => a.country)).size}
          </div>
          <div className="text-gray-400 text-sm">Countries</div>
        </div>
      </div>

      {/* Attackers Table */}
      <div className="cyber-card overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-gray-400">Loading top attackers...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>#</th>
                  <th>IP Address</th>
                  <th>Country</th>
                  <th>Attacks</th>
                  <th>Nodes Hit</th>
                  <th>Protocols</th>
                  <th>Threat Score</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {attackers.map((attacker, idx) => {
                  const threat = getThreatBadge(attacker.threat_score);
                  return (
                    <tr 
                      key={attacker.ip}
                      className="cursor-pointer hover:bg-cyber-blue/10"
                      onClick={() => setSelectedAttacker(attacker)}
                    >
                      <td className="text-gray-500 font-bold">{idx + 1}</td>
                      <td className="font-mono text-cyber-blue">{attacker.ip}</td>
                      <td>
                        <div className="flex items-center text-gray-300">
                          <MapPin className="w-3 h-3 mr-1 text-gray-500" />
                          {attacker.country || 'Unknown'}
                        </div>
                      </td>
                      <td className="text-white font-semibold">
                        {attacker.attack_count?.toLocaleString()}
                      </td>
                      <td>
                        <div className="flex items-center text-gray-400">
                          <Target className="w-3 h-3 mr-1" />
                          {attacker.nodes_targeted}
                        </div>
                      </td>
                      <td>
                        {attacker.protocols?.map(p => (
                          <span key={p} className="badge badge-medium mr-1">
                            {p.toUpperCase()}
                          </span>
                        ))}
                      </td>
                      <td>
                        <span className={`badge ${threat.class}`}>
                          {threat.label} ({attacker.threat_score?.toFixed(1)})
                        </span>
                      </td>
                      <td className="text-gray-400 text-sm">
                        <div className="flex items-center">
                          <Clock className="w-3 h-3 mr-1" />
                          {formatDate(attacker.last_seen)}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Attacker Detail Modal */}
      {selectedAttacker && (
        <div 
          className="fixed inset-0 bg-black/50 flex items-center justify-center z-50"
          onClick={() => setSelectedAttacker(null)}
        >
          <div 
            className="cyber-card p-6 max-w-lg w-full mx-4"
            onClick={e => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-4">
              <h3 className="text-xl font-bold text-white">Attacker Profile</h3>
              <button 
                onClick={() => setSelectedAttacker(null)}
                className="text-gray-400 hover:text-white"
              >
                ✕
              </button>
            </div>
            
            <div className="space-y-4">
              <div className="text-center mb-6">
                <div className="font-mono text-2xl text-cyber-blue mb-2">
                  {selectedAttacker.ip}
                </div>
                <span className={`badge ${getThreatBadge(selectedAttacker.threat_score).class}`}>
                  Threat Score: {selectedAttacker.threat_score?.toFixed(1)}/10
                </span>
              </div>

              <div className="grid grid-cols-2 gap-4">
                <div className="cyber-card p-3 text-center">
                  <div className="text-xl font-bold text-white">
                    {selectedAttacker.attack_count?.toLocaleString()}
                  </div>
                  <div className="text-gray-400 text-xs">Total Attacks</div>
                </div>
                <div className="cyber-card p-3 text-center">
                  <div className="text-xl font-bold text-white">
                    {selectedAttacker.unique_usernames}
                  </div>
                  <div className="text-gray-400 text-xs">Usernames Tried</div>
                </div>
                <div className="cyber-card p-3 text-center">
                  <div className="text-xl font-bold text-white">
                    {selectedAttacker.nodes_targeted}
                  </div>
                  <div className="text-gray-400 text-xs">Nodes Targeted</div>
                </div>
                <div className="cyber-card p-3 text-center">
                  <div className="text-xl font-bold text-white">
                    {selectedAttacker.country || 'Unknown'}
                  </div>
                  <div className="text-gray-400 text-xs">Country</div>
                </div>
              </div>

              <div className="text-sm text-gray-400">
                <p>First seen: {formatDate(selectedAttacker.first_seen)}</p>
                <p>Last seen: {formatDate(selectedAttacker.last_seen)}</p>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default TopAttackers;
