import React, { useState, useEffect } from 'react';
import { BrowserRouter as Router, Routes, Route, Link, useLocation } from 'react-router-dom';
import { 
  Shield, Activity, AlertTriangle, Globe, 
  Server, Database, Terminal, Clock,
  TrendingUp, Users, Zap, Eye
} from 'lucide-react';

// Import components
import Dashboard from './pages/Dashboard';
import Attacks from './pages/Attacks';
import IOCs from './pages/IOCs';
import Patterns from './pages/Patterns';
import TopAttackers from './pages/TopAttackers';

// Navigation Component
function Navigation() {
  const location = useLocation();
  
  const navItems = [
    { path: '/', icon: Activity, label: 'Dashboard' },
    { path: '/attacks', icon: AlertTriangle, label: 'Attacks' },
    { path: '/iocs', icon: Eye, label: 'IOCs' },
    { path: '/patterns', icon: Zap, label: 'Patterns' },
    { path: '/attackers', icon: Users, label: 'Top Attackers' },
  ];

  return (
    <nav className="bg-cyber-gray border-b border-cyber-blue/20">
      <div className="max-w-7xl mx-auto px-4">
        <div className="flex items-center justify-between h-16">
          {/* Logo */}
          <div className="flex items-center space-x-3">
            <Shield className="w-8 h-8 text-cyber-blue" />
            <span className="text-xl font-bold text-white">
              HoneyNet<span className="text-cyber-blue">Monitor</span>
            </span>
          </div>

          {/* Navigation Links */}
          <div className="flex space-x-1">
            {navItems.map(({ path, icon: Icon, label }) => (
              <Link
                key={path}
                to={path}
                className={`flex items-center px-4 py-2 rounded-lg transition-all ${
                  location.pathname === path
                    ? 'bg-cyber-blue/20 text-cyber-blue border border-cyber-blue/50'
                    : 'text-gray-400 hover:text-white hover:bg-white/5'
                }`}
              >
                <Icon className="w-4 h-4 mr-2" />
                {label}
              </Link>
            ))}
          </div>

          {/* Status Indicator */}
          <div className="flex items-center space-x-2">
            <div className="w-2 h-2 bg-cyber-green rounded-full pulse-glow"></div>
            <span className="text-cyber-green text-sm">Live</span>
          </div>
        </div>
      </div>
    </nav>
  );
}

// Main App Component
function App() {
  return (
    <Router>
      <div className="min-h-screen bg-cyber-dark">
        <Navigation />
        <main className="max-w-7xl mx-auto px-4 py-6">
          <Routes>
            <Route path="/" element={<Dashboard />} />
            <Route path="/attacks" element={<Attacks />} />
            <Route path="/iocs" element={<IOCs />} />
            <Route path="/patterns" element={<Patterns />} />
            <Route path="/attackers" element={<TopAttackers />} />
          </Routes>
        </main>
      </div>
    </Router>
  );
}

export default App;
