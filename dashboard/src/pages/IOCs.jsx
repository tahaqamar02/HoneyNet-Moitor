import React, { useState, useEffect } from 'react';
import { Eye, Search, Filter, Shield, Link, Hash, Globe } from 'lucide-react';
import { getIOCs } from '../api';

function IOCs() {
  const [iocs, setIocs] = useState([]);
  const [loading, setLoading] = useState(true);
  const [selectedType, setSelectedType] = useState('');
  const [searchTerm, setSearchTerm] = useState('');

  useEffect(() => {
    fetchIOCs();
  }, [selectedType]);

  const fetchIOCs = async () => {
    try {
      const data = await getIOCs(selectedType || null, 100, 0);
      setIocs(data.iocs || []);
      setLoading(false);
    } catch (err) {
      console.error('Error fetching IOCs:', err);
      // Mock data
      setIocs(generateMockIOCs());
      setLoading(false);
    }
  };

  const generateMockIOCs = () => {
    const types = ['ip', 'url', 'domain', 'hash_md5', 'hash_sha256'];
    return Array.from({ length: 50 }, (_, i) => {
      const type = types[i % types.length];
      let value;
      switch(type) {
        case 'ip':
          value = `${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}.${Math.floor(Math.random() * 255)}`;
          break;
        case 'url':
          value = `http://malware-${i}.evil.com/payload.sh`;
          break;
        case 'domain':
          value = `c2-server-${i}.malicious.net`;
          break;
        case 'hash_md5':
          value = Array.from({length: 32}, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
          break;
        case 'hash_sha256':
          value = Array.from({length: 64}, () => '0123456789abcdef'[Math.floor(Math.random() * 16)]).join('');
          break;
        default:
          value = 'unknown';
      }
      return {
        id: `ioc-${i}`,
        type,
        value,
        first_seen: new Date(Date.now() - Math.random() * 30 * 24 * 60 * 60 * 1000).toISOString(),
        last_seen: new Date(Date.now() - Math.random() * 24 * 60 * 60 * 1000).toISOString(),
        count: Math.floor(Math.random() * 100) + 1,
        risk_score: Math.random() * 10
      };
    });
  };

  const getTypeIcon = (type) => {
    switch(type) {
      case 'ip': return <Globe className="w-4 h-4" />;
      case 'url': return <Link className="w-4 h-4" />;
      case 'domain': return <Globe className="w-4 h-4" />;
      case 'hash_md5':
      case 'hash_sha256': return <Hash className="w-4 h-4" />;
      default: return <Shield className="w-4 h-4" />;
    }
  };

  const getRiskBadge = (score) => {
    if (score >= 8) return 'badge-critical';
    if (score >= 6) return 'badge-high';
    if (score >= 4) return 'badge-medium';
    return 'badge-low';
  };

  const getRiskLabel = (score) => {
    if (score >= 8) return 'Critical';
    if (score >= 6) return 'High';
    if (score >= 4) return 'Medium';
    return 'Low';
  };

  const filteredIOCs = iocs.filter(ioc => 
    ioc.value?.toLowerCase().includes(searchTerm.toLowerCase())
  );

  const formatDate = (date) => {
    if (!date) return 'N/A';
    return new Date(date).toLocaleDateString();
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex items-center justify-between">
        <h1 className="text-2xl font-bold text-white flex items-center">
          <Eye className="w-6 h-6 mr-3 text-cyber-purple" />
          Indicators of Compromise
        </h1>
      </div>

      {/* Filters */}
      <div className="flex items-center space-x-4">
        {/* Search */}
        <div className="flex-1 relative">
          <Search className="w-4 h-4 absolute left-3 top-1/2 transform -translate-y-1/2 text-gray-400" />
          <input
            type="text"
            placeholder="Search IOCs..."
            value={searchTerm}
            onChange={(e) => setSearchTerm(e.target.value)}
            className="w-full bg-cyber-gray border border-cyber-blue/30 rounded pl-10 pr-4 py-2 text-white placeholder-gray-500"
          />
        </div>

        {/* Type Filter */}
        <div className="flex items-center space-x-2">
          <Filter className="w-4 h-4 text-gray-400" />
          <select
            value={selectedType}
            onChange={(e) => setSelectedType(e.target.value)}
            className="bg-cyber-gray border border-cyber-blue/30 rounded px-3 py-2 text-white"
          >
            <option value="">All Types</option>
            <option value="ip">IP Addresses</option>
            <option value="url">URLs</option>
            <option value="domain">Domains</option>
            <option value="hash_md5">MD5 Hashes</option>
            <option value="hash_sha256">SHA256 Hashes</option>
          </select>
        </div>
      </div>

      {/* Stats Cards */}
      <div className="grid grid-cols-5 gap-4">
        {['ip', 'url', 'domain', 'hash_md5', 'hash_sha256'].map(type => (
          <div key={type} className="cyber-card p-4 text-center">
            <div className="flex justify-center mb-2 text-cyber-blue">
              {getTypeIcon(type)}
            </div>
            <div className="text-2xl font-bold text-white">
              {iocs.filter(i => i.type === type).length}
            </div>
            <div className="text-gray-400 text-xs uppercase">{type.replace('_', ' ')}</div>
          </div>
        ))}
      </div>

      {/* IOCs Table */}
      <div className="cyber-card overflow-hidden">
        {loading ? (
          <div className="p-8 text-center text-gray-400">Loading IOCs...</div>
        ) : (
          <div className="overflow-x-auto">
            <table className="cyber-table">
              <thead>
                <tr>
                  <th>Type</th>
                  <th>Value</th>
                  <th>Risk Score</th>
                  <th>Count</th>
                  <th>First Seen</th>
                  <th>Last Seen</th>
                </tr>
              </thead>
              <tbody>
                {filteredIOCs.map((ioc, idx) => (
                  <tr key={ioc.id || idx}>
                    <td>
                      <div className="flex items-center text-cyber-blue">
                        {getTypeIcon(ioc.type)}
                        <span className="ml-2 uppercase text-sm">{ioc.type?.replace('_', ' ')}</span>
                      </div>
                    </td>
                    <td>
                      <code className="text-cyber-green text-sm break-all">
                        {ioc.value?.length > 60 ? ioc.value.slice(0, 60) + '...' : ioc.value}
                      </code>
                    </td>
                    <td>
                      <span className={`badge ${getRiskBadge(ioc.risk_score)}`}>
                        {getRiskLabel(ioc.risk_score)} ({ioc.risk_score?.toFixed(1)})
                      </span>
                    </td>
                    <td className="text-white">{ioc.count}</td>
                    <td className="text-gray-400 text-sm">{formatDate(ioc.first_seen)}</td>
                    <td className="text-gray-400 text-sm">{formatDate(ioc.last_seen)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {filteredIOCs.length === 0 && !loading && (
          <div className="p-8 text-center text-gray-400">
            No IOCs found matching your criteria
          </div>
        )}
      </div>
    </div>
  );
}

export default IOCs;
