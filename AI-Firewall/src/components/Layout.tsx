import React from 'react';
import { 
  Shield, 
  LayoutDashboard, 
  Terminal, 
  FileSpreadsheet, 
  Settings, 
  Pause, 
  Play, 
  RotateCcw 
} from 'lucide-react';
import { useFirewall } from '../context/FirewallContext';

interface LayoutProps {
  children: React.ReactNode;
  activeTab: string;
  setActiveTab: (tab: string) => void;
}

export const Layout: React.FC<LayoutProps> = ({ children, activeTab, setActiveTab }) => {
  const { isLiveFeedActive, toggleLiveFeed, clearLogs } = useFirewall();

  const menuItems = [
    { id: 'dashboard', label: 'Monitor Dashboard', icon: LayoutDashboard },
    { id: 'playground', label: 'Attack Sandbox', icon: Terminal },
    { id: 'aibom', label: 'AI-BOM Auditor', icon: FileSpreadsheet },
    { id: 'config', label: 'Policy Configurator', icon: Settings },
  ];

  return (
    <div className="app-container">
      {/* Sidebar Navigation */}
      <aside className="sidebar">
        <div style={{ display: 'flex', alignItems: 'center', gap: '10px', marginBottom: '8px' }}>
          <Shield size={32} color="#3b82f6" style={{ filter: 'drop-shadow(0 0 8px rgba(59, 130, 246, 0.5))' }} />
          <div>
            <h2 style={{ fontSize: '1.2rem', fontWeight: 700, letterSpacing: '-0.5px' }}>
              AEGIS <span className="gradient-text">AI</span>
            </h2>
            <p style={{ fontSize: '0.65rem', color: 'var(--text-muted)', textTransform: 'uppercase', letterSpacing: '1px', fontWeight: 600 }}>
              Firewall & BOM
            </p>
          </div>
        </div>

        <div style={{ borderBottom: '1px solid var(--border-color)', margin: '16px 0' }}></div>

        <nav className="sidebar-nav">
          {menuItems.map((item) => {
            const Icon = item.icon;
            return (
              <button
                key={item.id}
                onClick={() => setActiveTab(item.id)}
                className={`nav-item ${activeTab === item.id ? 'active' : ''}`}
              >
                <Icon size={18} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div style={{ marginTop: 'auto', borderTop: '1px solid var(--border-color)', paddingTop: '16px' }}>
          <div style={{ display: 'flex', alignItems: 'center', justifyContent: 'space-between', marginBottom: '12px' }}>
            <span style={{ fontSize: '0.75rem', color: 'var(--text-secondary)' }}>System Feed:</span>
            <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
              <span className="live-indicator" style={{ backgroundColor: isLiveFeedActive ? 'var(--color-secondary)' : 'var(--text-muted)', boxShadow: isLiveFeedActive ? '0 0 8px var(--color-secondary)' : 'none' }}></span>
              <span style={{ fontSize: '0.75rem', fontWeight: 600, color: isLiveFeedActive ? 'var(--text-primary)' : 'var(--text-secondary)' }}>
                {isLiveFeedActive ? 'LIVE' : 'PAUSED'}
              </span>
            </div>
          </div>
          
          <div style={{ display: 'flex', gap: '8px' }}>
            <button 
              onClick={toggleLiveFeed} 
              className="btn-secondary" 
              style={{ flex: 1, padding: '6px 10px', fontSize: '0.75rem' }}
              title={isLiveFeedActive ? 'Pause background logs' : 'Resume background logs'}
            >
              {isLiveFeedActive ? <Pause size={12} /> : <Play size={12} />}
              <span>{isLiveFeedActive ? 'Pause' : 'Resume'}</span>
            </button>
            
            <button 
              onClick={clearLogs} 
              className="btn-secondary" 
              style={{ padding: '6px 10px', fontSize: '0.75rem' }}
              title="Clear all logs"
            >
              <RotateCcw size={12} />
            </button>
          </div>
        </div>
      </aside>

      {/* Main Content Area */}
      <main className="main-content">
        {children}
      </main>
    </div>
  );
};
