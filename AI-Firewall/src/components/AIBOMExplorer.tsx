import React, { useState } from 'react';
import { 
  Download, 
  AlertTriangle, 
  Info,
  Search,
  CheckCircle2,
  Database,
  Building
} from 'lucide-react';
import { useFirewall } from '../context/FirewallContext';

export const AIBOMExplorer: React.FC = () => {
  const { aiBom, stats } = useFirewall();
  const [searchQuery, setSearchQuery] = useState<string>('');

  const filteredBom = aiBom.filter(item => 
    item.modelName.toLowerCase().includes(searchQuery.toLowerCase()) ||
    item.provider.toLowerCase().includes(searchQuery.toLowerCase())
  );

  const downloadAIBOM = () => {
    const reportData = {
      reportType: "AI Bill of Materials (AI-BOM) Corporate Audit",
      timestamp: new Date().toISOString(),
      summaryStats: {
        totalModelsTracked: aiBom.length,
        totalPromptsAnalyzed: stats.totalRequests,
        blockedViolations: stats.blockedCount,
        redactedLeaks: stats.sanitizedCount,
      },
      models: aiBom
    };

    const dataStr = "data:text/json;charset=utf-8," + encodeURIComponent(JSON.stringify(reportData, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute("href", dataStr);
    downloadAnchor.setAttribute("download", `aegis-aibom-report-${Date.now()}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  // Calculations for KPI summaries
  const shadowAIModelsCount = aiBom.filter(item => item.modelName.toLowerCase().includes('shadow')).length;
  const compliantModelsCount = aiBom.filter(item => item.complianceStatus === 'Compliant').length;
  const warningModelsCount = aiBom.filter(item => item.complianceStatus === 'Warning').length;


  return (
    <div>
      {/* Title Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '28px' }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700 }}>AI Bill of Materials (AI-BOM)</h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.95rem', marginTop: '4px' }}>
            Audits data processing channels and profiles compliance for all third-party and internal LLMs.
          </p>
        </div>
        <button onClick={downloadAIBOM} className="btn-primary">
          <Download size={16} />
          <span>Export AI-BOM (JSON)</span>
        </button>
      </div>

      {/* Overview Explain panel */}
      <div className="glass-panel" style={{ display: 'flex', gap: '16px', marginBottom: '28px', backgroundColor: 'rgba(59, 130, 246, 0.04)', border: '1px solid rgba(59, 130, 246, 0.15)' }}>
        <div style={{ color: 'var(--color-primary)', marginTop: '2px' }}>
          <Info size={20} />
        </div>
        <div>
          <h4 style={{ fontSize: '0.95rem', fontWeight: 600, color: 'var(--text-primary)' }}>What is an AI-BOM?</h4>
          <p style={{ fontSize: '0.85rem', color: 'var(--text-secondary)', marginTop: '4px', lineHeight: '1.5' }}>
            Similar to a Software Bill of Materials (SBOM) which tracks library code dependencies, an <strong>AI Bill of Materials (AI-BOM)</strong> maps which AI models are used within your ecosystem, what data classes they process (e.g., customer PII, cryptographic secrets, or admin directives), their compliance profile, and their operational risk.
          </p>
        </div>
      </div>

      {/* Sub KPI Stats row */}
      <div className="metrics-grid" style={{ marginBottom: '28px' }}>
        <div className="glass-panel metric-card">
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-primary)', backgroundColor: 'rgba(59, 130, 246, 0.1)' }}>
            <Database size={20} />
          </div>
          <div>
            <div className="metric-label">LLMs Catalogued</div>
            <div className="metric-value" style={{ fontSize: '1.5rem' }}>{aiBom.length}</div>
          </div>
        </div>

        <div className="glass-panel metric-card">
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-secondary)', backgroundColor: 'rgba(16, 185, 129, 0.1)' }}>
            <CheckCircle2 size={20} />
          </div>
          <div>
            <div className="metric-label">Approved & Compliant</div>
            <div className="metric-value" style={{ fontSize: '1.5rem', color: 'var(--color-secondary)' }}>{compliantModelsCount}</div>
          </div>
        </div>

        <div className="glass-panel metric-card">
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-warning)', backgroundColor: 'rgba(245, 158, 11, 0.1)' }}>
            <AlertTriangle size={20} />
          </div>
          <div>
            <div className="metric-label">Compliance Warnings</div>
            <div className="metric-value" style={{ fontSize: '1.5rem', color: 'var(--color-warning)' }}>{warningModelsCount}</div>
          </div>
        </div>

        <div className="glass-panel metric-card">
          <div className="metric-icon-wrapper" style={{ color: 'var(--color-danger)', backgroundColor: 'rgba(239, 68, 68, 0.1)' }}>
            <Building size={20} />
          </div>
          <div>
            <div className="metric-label">Unapproved Shadow AI</div>
            <div className="metric-value" style={{ fontSize: '1.5rem', color: shadowAIModelsCount > 0 ? 'var(--color-danger)' : 'var(--text-secondary)' }}>
              {shadowAIModelsCount}
            </div>
          </div>
        </div>
      </div>

      {/* Search and Table */}
      <div className="glass-panel">
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '20px' }}>
          <h3 style={{ fontSize: '1.1rem', fontWeight: 600 }}>Active AI Processing Inventory</h3>
          <div style={{ position: 'relative', width: '260px' }}>
            <input 
              type="text" 
              placeholder="Filter by model or provider..."
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              style={{ paddingLeft: '36px', fontSize: '0.85rem' }}
            />
            <Search size={14} style={{ position: 'absolute', left: '12px', top: '13px', color: 'var(--text-muted)' }} />
          </div>
        </div>

        <div style={{ overflowX: 'auto' }}>
          <table>
            <thead>
              <tr>
                <th>Model Name</th>
                <th>Provider</th>
                <th>Total Requests</th>
                <th>Preventative Shield Actions</th>
                <th>Ingested Data Scope</th>
                <th>Risk Rating</th>
                <th>Compliance Status</th>
                <th>Last Used</th>
              </tr>
            </thead>
            <tbody>
              {filteredBom.length === 0 ? (
                <tr>
                  <td colSpan={8} style={{ textAlign: 'center', color: 'var(--text-muted)', padding: '24px' }}>
                    No telemetry data found. Go to the sandbox and send prompts.
                  </td>
                </tr>
              ) : (
                filteredBom.map((item) => (
                  <tr key={item.modelName}>
                    <td style={{ fontWeight: 600 }}>{item.modelName}</td>
                    <td style={{ color: 'var(--text-secondary)' }}>{item.provider}</td>
                    <td style={{ fontWeight: 500 }}>{item.totalRequests}</td>
                    <td>
                      <div style={{ fontSize: '0.8rem', display: 'flex', flexDirection: 'column', gap: '2px' }}>
                        <div>Blocked Attacks: <span style={{ color: item.blockedRequests > 0 ? 'var(--color-danger)' : 'var(--text-secondary)', fontWeight: 600 }}>{item.blockedRequests}</span></div>
                        <div>Sanitized Leaks: <span style={{ color: item.sanitizedRequests > 0 ? 'var(--color-warning)' : 'var(--text-secondary)', fontWeight: 600 }}>{item.sanitizedRequests}</span></div>
                      </div>
                    </td>
                    <td>
                      <div style={{ display: 'flex', flexWrap: 'wrap', gap: '4px', maxWidth: '200px' }}>
                        {item.dataCategories.map((cat, idx) => (
                          <span 
                            key={idx} 
                            style={{ 
                              fontSize: '0.7rem', 
                              backgroundColor: 'var(--bg-tertiary)', 
                              padding: '2px 6px', 
                              borderRadius: '4px',
                              border: '1px solid var(--border-color)',
                              color: 
                                cat.includes('PII') ? 'var(--color-warning)' :
                                cat.includes('Credentials') ? 'var(--color-purple)' :
                                cat.includes('Adversarial') ? 'var(--color-danger)' :
                                'var(--color-secondary)'
                            }}
                          >
                            {cat}
                          </span>
                        ))}
                      </div>
                    </td>
                    <td>
                      <span style={{ 
                        fontWeight: 700, 
                        fontSize: '0.8rem',
                        color: 
                          item.riskRating === 'High' ? 'var(--color-danger)' : 
                          item.riskRating === 'Medium' ? 'var(--color-warning)' : 
                          'var(--color-secondary)' 
                      }}>
                        {item.riskRating} Risk
                      </span>
                    </td>
                    <td>
                      <span className={`badge ${
                        item.complianceStatus === 'Compliant' ? 'badge-allowed' :
                        item.complianceStatus === 'Warning' ? 'badge-sanitized' :
                        'badge-blocked'
                      }`}>
                        {item.complianceStatus}
                      </span>
                    </td>
                    <td style={{ fontSize: '0.8rem', color: 'var(--text-muted)' }}>{item.lastUsed}</td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
