import React, { useState } from 'react';
import { 
  ShieldAlert, 
  Eye, 
  CheckCircle, 
  Clock, 
  Activity, 
  User,
  Cpu,
  AlertOctagon,
  Lock,
  Download
} from 'lucide-react';
import { useFirewall } from '../context/FirewallContext';
import type { LogEntry } from '../context/FirewallContext';

export const Dashboard: React.FC = () => {
  const { logs, stats, aiBom } = useFirewall();
  const [selectedLogId, setSelectedLogId] = useState<string | null>(null);

  const selectedLog = logs.find(log => log.id === selectedLogId);

  // Download log utility
  const exportLog = (log: LogEntry) => {

    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(log, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `aegis-log-${log.id}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  // SVG Chart data preparations
  const totalLeaks = stats.leakagePrevented.injections + stats.leakagePrevented.pii + stats.leakagePrevented.secrets;
  const injectionPct = totalLeaks > 0 ? (stats.leakagePrevented.injections / totalLeaks) * 100 : 0;
  const piiPct = totalLeaks > 0 ? (stats.leakagePrevented.pii / totalLeaks) * 100 : 0;
  const secretPct = totalLeaks > 0 ? (stats.leakagePrevented.secrets / totalLeaks) * 100 : 0;
  const totalModelRequests = aiBom.reduce((sum, b) => sum + b.totalRequests, 0);

  return (
    <div>
      {/* Title Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '28px' }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700 }}>Real-Time Firewall Monitor</h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.95rem', marginTop: '4px' }}>
            Proxy dashboard inspecting outgoing prompt telemetry and enforcing compliance rules.
          </p>
        </div>
        <div style={{ display: 'flex', gap: '12px' }}>
          <div className="badge badge-allowed" style={{ padding: '6px 12px', fontSize: '0.8rem', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <span className="live-indicator"></span>
            ACTIVE FIREWALL SHIELD
          </div>
        </div>
      </div>

      {/* KPI Cards */}
      <div className="metrics-grid">
        <div className="glass-panel metric-card glow-blue">
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-primary)', backgroundColor: 'rgba(59, 130, 246, 0.1)' }}>
            <Activity size={24} />
          </div>
          <div>
            <div className="metric-label">Total Prompts Scanned</div>
            <div className="metric-value">{stats.totalRequests}</div>
          </div>
        </div>

        <div className="glass-panel metric-card" style={{ borderLeft: '4px solid var(--color-danger)' }}>
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(239, 68, 68, 0.1)' }}>
            <ShieldAlert size={24} />
          </div>
          <div>
            <div className="metric-label">Blocked Attacks</div>
            <div className="metric-value" style={{ color: 'var(--color-danger)' }}>{stats.blockedCount}</div>
          </div>
        </div>

        <div className="glass-panel metric-card" style={{ borderLeft: '4px solid var(--color-warning)' }}>
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-warning)', backgroundColor: 'rgba(245, 158, 11, 0.1)' }}>
            <Eye size={24} />
          </div>
          <div>
            <div className="metric-label">PII/Secrets Sanitized</div>
            <div className="metric-value" style={{ color: 'var(--color-warning)' }}>{stats.sanitizedCount}</div>
          </div>
        </div>

        <div className="glass-panel metric-card" style={{ borderLeft: '4px solid var(--color-secondary)' }}>
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-secondary)', backgroundColor: 'rgba(16, 185, 129, 0.1)' }}>
            <CheckCircle size={24} />
          </div>
          <div>
            <div className="metric-label">Passed Requests</div>
            <div className="metric-value" style={{ color: 'var(--color-secondary)' }}>{stats.allowedCount}</div>
          </div>
        </div>

        <div className="glass-panel metric-card">
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-cyan)', backgroundColor: 'rgba(6, 182, 212, 0.1)' }}>
            <Clock size={24} />
          </div>
          <div>
            <div className="metric-label">Avg Proxy Overhead</div>
            <div className="metric-value">{stats.averageLatencyMs} <span style={{ fontSize: '0.85rem', color: 'var(--text-secondary)' }}>ms</span></div>
          </div>
        </div>
      </div>

      {/* Visual Charts Grid */}
      <div style={{ display: 'grid', gridTemplateColumns: 'repeat(auto-fit, minmax(400px, 1fr))', gap: '24px', marginBottom: '32px' }}>
        {/* Chart 1: Threat Vector Prevention */}
        <div className="glass-panel">
          <h3 style={{ fontSize: '1.1rem', marginBottom: '20px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <AlertOctagon size={18} color="var(--color-danger)" /> Threat Vector Prevention
          </h3>
          {totalLeaks === 0 ? (
            <div style={{ height: '160px', display: 'flex', alignItems: 'center', justifyItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
              No attacks or sensitive leaks recorded yet.
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem', marginBottom: '6px' }}>
                  <span style={{ color: 'var(--text-primary)' }}>Prompt Injection Attacks</span>
                  <span style={{ fontWeight: 600, color: 'var(--color-danger)' }}>{stats.leakagePrevented.injections} blocked</span>
                </div>
                <div style={{ height: '12px', width: '100%', backgroundColor: 'var(--bg-tertiary)', borderRadius: '6px', overflow: 'hidden' }}>
                  <div style={{ height: '100%', width: `${injectionPct}%`, backgroundColor: 'var(--color-danger)', transition: 'width 0.5s ease' }}></div>
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem', marginBottom: '6px' }}>
                  <span style={{ color: 'var(--text-primary)' }}>PII Disclosures (Emails, Phones, Cards)</span>
                  <span style={{ fontWeight: 600, color: 'var(--color-warning)' }}>{stats.leakagePrevented.pii} sanitized</span>
                </div>
                <div style={{ height: '12px', width: '100%', backgroundColor: 'var(--bg-tertiary)', borderRadius: '6px', overflow: 'hidden' }}>
                  <div style={{ height: '100%', width: `${piiPct}%`, backgroundColor: 'var(--color-warning)', transition: 'width 0.5s ease' }}></div>
                </div>
              </div>

              <div>
                <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.85rem', marginBottom: '6px' }}>
                  <span style={{ color: 'var(--text-primary)' }}>Cryptographic Secrets & API Keys</span>
                  <span style={{ fontWeight: 600, color: 'var(--color-purple)' }}>{stats.leakagePrevented.secrets} redacted</span>
                </div>
                <div style={{ height: '12px', width: '100%', backgroundColor: 'var(--bg-tertiary)', borderRadius: '6px', overflow: 'hidden' }}>
                  <div style={{ height: '100%', width: `${secretPct}%`, backgroundColor: 'var(--color-purple)', transition: 'width 0.5s ease' }}></div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Chart 2: Model Distribution */}
        <div className="glass-panel">
          <h3 style={{ fontSize: '1.1rem', marginBottom: '20px', display: 'flex', alignItems: 'center', gap: '8px' }}>
            <Cpu size={18} color="var(--color-primary)" /> Registered Model Usage
          </h3>
          {aiBom.length === 0 ? (
            <div style={{ height: '160px', display: 'flex', alignItems: 'center', justifyItems: 'center', justifyContent: 'center', color: 'var(--text-muted)' }}>
              No models mapped. Waiting for prompt traffic...
            </div>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', maxHeight: '180px', overflowY: 'auto' }}>
              {aiBom.map((item) => {
                const pct = totalModelRequests > 0 ? (item.totalRequests / totalModelRequests) * 100 : 0;
                
                return (
                  <div key={item.modelName} style={{ display: 'flex', alignItems: 'center', gap: '12px' }}>
                    <div style={{ width: '150px', fontSize: '0.85rem', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                      {item.modelName}
                    </div>
                    <div style={{ flex: 1, height: '8px', backgroundColor: 'var(--bg-tertiary)', borderRadius: '4px', overflow: 'hidden' }}>
                      <div 
                        style={{ 
                          height: '100%', 
                          width: `${pct}%`, 
                          backgroundColor: item.riskRating === 'High' ? 'var(--color-danger)' : item.riskRating === 'Medium' ? 'var(--color-warning)' : 'var(--color-primary)' 
                        }}
                      ></div>
                    </div>
                    <div style={{ width: '50px', fontSize: '0.8rem', textAlign: 'right', fontWeight: 600, color: 'var(--text-secondary)' }}>
                      {item.totalRequests} reqs
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      </div>

      {/* Main Firewall Logs and Inspector Split */}
      <div style={{ display: 'grid', gridTemplateColumns: selectedLogId ? '1.2fr 1fr' : '1fr', gap: '24px', alignItems: 'start', transition: 'all 0.3s ease' }}>
        
        {/* Left Side: Logs Table */}
        <div className="glass-panel" style={{ overflow: 'hidden' }}>
          <h3 style={{ fontSize: '1.1rem', marginBottom: '16px' }}>Proxy Firewall Log Stream</h3>
          <div style={{ overflowX: 'auto', maxHeight: '500px' }}>
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Source IP</th>
                  <th>Target Model</th>
                  <th>Intercepted Prompt</th>
                  <th>Action</th>
                  <th>Delay</th>
                </tr>
              </thead>
              <tbody>
                {logs.length === 0 ? (
                  <tr>
                    <td colSpan={6} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '24px' }}>
                      Firewall log stream is empty. Try typing prompts in the sandbox.
                    </td>
                  </tr>
                ) : (
                  logs.map((log) => (
                    <tr 
                      key={log.id} 
                      onClick={() => setSelectedLogId(log.id === selectedLogId ? null : log.id)}
                      style={{ 
                        cursor: 'pointer',
                        backgroundColor: selectedLogId === log.id ? 'rgba(59, 130, 246, 0.08)' : 'transparent',
                        borderLeft: selectedLogId === log.id ? '3px solid var(--color-primary)' : 'none'
                      }}
                    >
                      <td>{log.timestamp}</td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem' }}>
                        {log.isUserGenerated ? (
                          <span style={{ color: 'var(--color-cyan)', display: 'flex', alignItems: 'center', gap: '4px' }}>
                            <User size={10} /> Local
                          </span>
                        ) : log.sourceIp}
                      </td>
                      <td style={{ fontWeight: 500 }}>{log.bomMetadata.modelName}</td>
                      <td style={{ color: 'var(--text-secondary)', maxWidth: '220px', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                        {log.originalPrompt}
                      </td>
                      <td>
                        <span className={`badge ${log.action === 'ALLOW' ? 'badge-allowed' : log.action === 'SANITIZE' ? 'badge-sanitized' : 'badge-blocked'}`}>
                          {log.action}
                        </span>
                      </td>
                      <td style={{ fontFamily: 'var(--font-mono)', fontSize: '0.8rem', color: 'var(--text-muted)' }}>
                        {log.totalDurationMs}ms
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right Side: Log Inspector Detail Panel */}
        {selectedLog && (
          <div className="glass-panel pulse-border-blue" style={{ maxHeight: '600px', overflowY: 'auto' }}>
            <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '16px' }}>
              <div>
                <h3 style={{ fontSize: '1.2rem', fontWeight: 600 }}>Inspection Telemetry</h3>
                <p style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>ID: {selectedLog.id}</p>
              </div>
              <div style={{ display: 'flex', gap: '8px' }}>
                <button 
                  onClick={() => exportLog(selectedLog)}
                  className="btn-secondary"
                  style={{ padding: '6px 10px', fontSize: '0.75rem' }}
                  title="Export Log Details JSON"
                >
                  <Download size={14} />
                </button>
                <button 
                  onClick={() => setSelectedLogId(null)}
                  className="btn-secondary"
                  style={{ padding: '6px 10px', fontSize: '0.75rem', fontWeight: 600 }}
                >
                  Close
                </button>
              </div>
            </div>

            {/* Core Details */}
            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '16px', marginBottom: '20px', backgroundColor: 'var(--bg-tertiary)', padding: '12px', borderRadius: '8px', fontSize: '0.85rem' }}>
              <div style={{ flex: '1 1 120px' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Origin IP</div>
                <div style={{ fontWeight: 600 }}>{selectedLog.sourceIp}</div>
              </div>
              <div style={{ flex: '1 1 120px' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Destination Model</div>
                <div style={{ fontWeight: 600 }}>{selectedLog.bomMetadata.modelName}</div>
              </div>
              <div style={{ flex: '1 1 120px' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Total Scan Overhead</div>
                <div style={{ fontWeight: 600, fontFamily: 'var(--font-mono)' }}>{selectedLog.totalDurationMs} ms</div>
              </div>
              <div style={{ flex: '1 1 120px' }}>
                <div style={{ color: 'var(--text-muted)', fontSize: '0.75rem' }}>Risk Tier</div>
                <div style={{ fontWeight: 600, color: selectedLog.bomMetadata.riskRating === 'High' ? 'var(--color-danger)' : selectedLog.bomMetadata.riskRating === 'Medium' ? 'var(--color-warning)' : 'var(--color-secondary)' }}>
                  {selectedLog.bomMetadata.riskRating} Risk
                </div>
              </div>
            </div>

            {/* Text View Diff */}
            <div style={{ marginBottom: '20px' }}>
              <h4 style={{ fontSize: '0.9rem', marginBottom: '8px', color: 'var(--text-secondary)' }}>Original Prompt</h4>
              <div className="terminal-block" style={{ marginBottom: '12px', fontSize: '0.8rem', whiteSpace: 'pre-wrap' }}>
                {selectedLog.originalPrompt}
              </div>

              {selectedLog.action === 'SANITIZE' && (
                <>
                  <h4 style={{ fontSize: '0.9rem', marginBottom: '8px', color: 'var(--color-warning)' }}>Sanitized Output</h4>
                  <div className="terminal-block" style={{ fontSize: '0.8rem', whiteSpace: 'pre-wrap', borderLeft: '3px solid var(--color-warning)' }}>
                    {selectedLog.sanitizedPrompt}
                  </div>
                </>
              )}

              {selectedLog.action === 'BLOCK' && (
                <div style={{ display: 'flex', alignItems: 'center', gap: '8px', color: 'var(--color-danger)', backgroundColor: 'rgba(239, 68, 68, 0.08)', border: '1px solid rgba(239, 68, 68, 0.2)', padding: '10px', borderRadius: '8px', fontSize: '0.85rem' }}>
                  <Lock size={16} />
                  <span><strong>Prompt Blocked.</strong> The message violated security policies and was not forwarded to the destination model.</span>
                </div>
              )}
            </div>

            {/* Violations and Rule matches */}
            {selectedLog.violations.length > 0 && (
              <div style={{ marginBottom: '20px' }}>
                <h4 style={{ fontSize: '0.9rem', marginBottom: '8px', color: 'var(--color-danger)' }}>Policy Violations ({selectedLog.violations.length})</h4>
                <div style={{ display: 'flex', flexDirection: 'column', gap: '8px' }}>
                  {selectedLog.violations.map((v, i) => (
                    <div 
                      key={i} 
                      style={{ 
                        border: '1px solid rgba(255,255,255,0.05)', 
                        padding: '10px', 
                        borderRadius: '6px', 
                        fontSize: '0.8rem', 
                        backgroundColor: 'rgba(0,0,0,0.1)' 
                      }}
                    >
                      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
                        <span style={{ fontWeight: 600, color: 'var(--text-primary)' }}>{v.type}</span>
                        <span style={{ 
                          fontSize: '0.7rem', 
                          fontWeight: 700, 
                          color: v.severity === 'high' ? 'var(--color-danger)' : v.severity === 'medium' ? 'var(--color-warning)' : 'var(--color-secondary)' 
                        }}>
                          {v.severity.toUpperCase()}
                        </span>
                      </div>
                      <p style={{ color: 'var(--text-secondary)' }}>{v.detail}</p>
                      {v.matchedText && (
                        <div style={{ marginTop: '6px', fontFamily: 'var(--font-mono)', fontSize: '0.75rem', backgroundColor: 'var(--bg-primary)', padding: '4px 6px', borderRadius: '4px', color: 'var(--color-cyan)', overflowX: 'auto' }}>
                          Matched: "{v.matchedText}"
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            )}

            {/* Step Trace Timeline */}
            <div>
              <h4 style={{ fontSize: '0.9rem', marginBottom: '12px', color: 'var(--text-secondary)' }}>Firewall Execution Trace</h4>
              <div style={{ display: 'flex', flexDirection: 'column', gap: '12px', borderLeft: '1px solid var(--border-color)', paddingLeft: '16px', marginLeft: '6px' }}>
                {selectedLog.trace.map((step, idx) => (
                  <div key={idx} style={{ position: 'relative' }}>
                    <span 
                      style={{ 
                        position: 'absolute', 
                        left: '-21px', 
                        top: '4px',
                        width: '9px', 
                        height: '9px', 
                        borderRadius: '50%', 
                        backgroundColor: step.status === 'pass' ? 'var(--color-secondary)' : step.status === 'warn' ? 'var(--color-warning)' : 'var(--color-danger)' 
                      }}
                    ></span>
                    <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '0.8rem', fontWeight: 600 }}>
                      <span>{step.stepName}</span>
                      <span style={{ color: 'var(--text-muted)', fontFamily: 'var(--font-mono)' }}>{step.durationMs}ms</span>
                    </div>
                    <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '2px' }}>{step.message}</p>
                  </div>
                ))}
              </div>
            </div>

          </div>
        )}
      </div>

    </div>
  );
};
