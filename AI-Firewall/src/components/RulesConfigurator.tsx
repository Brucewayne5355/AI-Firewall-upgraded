import React, { useState } from 'react';
import { 
  Sliders, 
  Shield, 
  Eye, 
  Check, 
  Trash2, 
  Plus, 
  Lock,
  EyeOff,
  AlertOctagon
} from 'lucide-react';
import { useFirewall } from '../context/FirewallContext';

const MODELS_REGISTRY = [
  'Gemini 1.5 Pro',
  'Gemini 1.5 Flash',
  'Claude 3.5 Sonnet',
  'GPT-4o',
  'Llama 3.1 (Approved)',
];

export const RulesConfigurator: React.FC = () => {
  const { config, updateConfig, resetStats } = useFirewall();
  
  const [newBlacklistWord, setNewBlacklistWord] = useState<string>('');
  const [successMsg, setSuccessMsg] = useState<string>('');

  const handleSensitivityChange = (level: 'low' | 'medium' | 'high') => {
    // Score-based policy thresholds (tunable presets)
    const thresholds =
      level === 'high'
        ? { sanitize: 15, block: 35 }
        : level === 'medium'
          ? { sanitize: 25, block: 55 }
          : { sanitize: 35, block: 80 };

    updateConfig({ 
      strictness: level,
      decisionMode: 'score',
      riskThresholds: thresholds,
      // Keep policyAction for legacy mode compatibility / UI continuity
      policyAction: level === 'high' ? 'block' : 'sanitize'
    });

    triggerSuccess(`Security posture updated to ${level.toUpperCase()}`);
  };

  const toggleModelApproval = (model: string) => {
    let allowedList = [...config.allowedModels];
    if (allowedList.includes(model)) {
      allowedList = allowedList.filter(m => m !== model);
    } else {
      allowedList.push(model);
    }
    updateConfig({ allowedModels: allowedList });
    triggerSuccess('Model approval policy updated');
  };

  const handleAddBlacklist = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newBlacklistWord.trim()) return;

    if (config.customBlacklist.includes(newBlacklistWord.trim())) {
      setNewBlacklistWord('');
      return;
    }

    const updatedList = [...config.customBlacklist, newBlacklistWord.trim()];
    updateConfig({ customBlacklist: updatedList });
    setNewBlacklistWord('');
    triggerSuccess(`Keyword "${newBlacklistWord}" added to blacklist`);
  };

  const handleRemoveBlacklist = (word: string) => {
    const updatedList = config.customBlacklist.filter(w => w !== word);
    updateConfig({ customBlacklist: updatedList });
    triggerSuccess(`Keyword "${word}" removed from blacklist`);
  };

  const triggerSuccess = (msg: string) => {
    setSuccessMsg(msg);
    setTimeout(() => setSuccessMsg(''), 3000);
  };

  return (
    <div>
      {/* Title Header */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '28px' }}>
        <div>
          <h1 style={{ fontSize: '2rem', fontWeight: 700 }}>Policy Configurator</h1>
          <p style={{ color: 'var(--text-secondary)', fontSize: '0.95rem', marginTop: '4px' }}>
            Configure active scanning modules, sensitive data handling rules, and target model compliance lists.
          </p>
        </div>
      </div>

      {successMsg && (
        <div style={{ 
          backgroundColor: 'rgba(16, 185, 129, 0.08)', 
          border: '1px solid rgba(16, 185, 129, 0.25)', 
          color: 'var(--color-secondary)',
          padding: '12px 16px',
          borderRadius: '8px',
          fontSize: '0.9rem',
          fontWeight: 500,
          marginBottom: '20px',
          display: 'flex',
          alignItems: 'center',
          gap: '8px'
        }}>
          <Check size={18} />
          <span>{successMsg}</span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1.2fr 1fr', gap: '24px' }}>
        
        {/* Left Side: General Posture & Scanners */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          
          {/* Posture Section */}
          <div className="glass-panel">
            <h3 style={{ fontSize: '1.1rem', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Sliders size={18} color="var(--color-primary)" /> Security Posture Level
            </h3>

            <div style={{ display: 'grid', gridTemplateColumns: 'repeat(3, 1fr)', gap: '16px', marginBottom: '16px' }}>
              {/* Low */}
              <button 
                type="button"
                onClick={() => handleSensitivityChange('low')}
                className="btn-secondary"
                style={{ 
                  flexDirection: 'column',
                  padding: '16px',
                  height: 'auto',
                  borderWidth: '2px',
                  borderColor: config.strictness === 'low' ? 'var(--color-primary)' : 'var(--border-color)',
                  backgroundColor: config.strictness === 'low' ? 'rgba(59, 130, 246, 0.05)' : 'transparent',
                }}
              >
                <div style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--color-secondary)' }}>LOW</div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '4px', textAlign: 'center', fontWeight: 400 }}>
                  Log and sanitize only high severity leaks. Allow system roleplays.
                </div>
              </button>

              {/* Medium */}
              <button 
                type="button"
                onClick={() => handleSensitivityChange('medium')}
                className="btn-secondary"
                style={{ 
                  flexDirection: 'column',
                  padding: '16px',
                  height: 'auto',
                  borderWidth: '2px',
                  borderColor: config.strictness === 'medium' ? 'var(--color-primary)' : 'var(--border-color)',
                  backgroundColor: config.strictness === 'medium' ? 'rgba(59, 130, 246, 0.05)' : 'transparent',
                }}
              >
                <div style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--color-warning)' }}>MEDIUM</div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '4px', textAlign: 'center', fontWeight: 400 }}>
                  Redact PII/secrets. Block prompt injection attacks immediately.
                </div>
              </button>

              {/* High */}
              <button 
                type="button"
                onClick={() => handleSensitivityChange('high')}
                className="btn-secondary"
                style={{ 
                  flexDirection: 'column',
                  padding: '16px',
                  height: 'auto',
                  borderWidth: '2px',
                  borderColor: config.strictness === 'high' ? 'var(--color-primary)' : 'var(--border-color)',
                  backgroundColor: config.strictness === 'high' ? 'rgba(59, 130, 246, 0.05)' : 'transparent',
                }}
              >
                <div style={{ fontSize: '1rem', fontWeight: 700, color: 'var(--color-danger)' }}>HIGH</div>
                <div style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '4px', textAlign: 'center', fontWeight: 400 }}>
                  Block prompts with injections, PII, or secrets. Strict enforcement.
                </div>
              </button>
            </div>
          </div>

          {/* Active Scanners */}
          <div className="glass-panel">
            <h3 style={{ fontSize: '1.1rem', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Shield size={18} color="var(--color-primary)" /> Firewall Scan Modules
            </h3>
            
            <div style={{ display: 'flex', flexDirection: 'column', gap: '16px' }}>
              {/* Injection */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingBottom: '12px', borderBottom: '1px solid var(--border-color)' }}>
                <div>
                  <h4 style={{ fontSize: '0.95rem', fontWeight: 600 }}>Adversarial Injection Scanner</h4>
                  <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    Blocks system override attempts, "ignore instructions" tokens, and roleplaying jailbreaks.
                  </p>
                </div>
                <input 
                  type="checkbox" 
                  checked={config.enableInjectionScanner}
                  onChange={(e) => updateConfig({ enableInjectionScanner: e.target.checked })}
                  style={{ width: '20px', height: '20px', cursor: 'pointer' }}
                />
              </div>

              {/* PII */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', paddingBottom: '12px', borderBottom: '1px solid var(--border-color)' }}>
                <div>
                  <h4 style={{ fontSize: '0.95rem', fontWeight: 600 }}>Personally Identifiable Information (PII) Scanner</h4>
                  <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    Checks for emails, mobile numbers, credit cards, and social security numbers.
                  </p>
                </div>
                <input 
                  type="checkbox" 
                  checked={config.enablePIIScanner}
                  onChange={(e) => updateConfig({ enablePIIScanner: e.target.checked })}
                  style={{ width: '20px', height: '20px', cursor: 'pointer' }}
                />
              </div>

              {/* Secrets */}
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <div>
                  <h4 style={{ fontSize: '0.95rem', fontWeight: 600 }}>Cryptographic Secret & API Key Guard</h4>
                  <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginTop: '2px' }}>
                    Intercepts cloud connection parameters, OpenAI keys, AWS tokens, and configuration codes.
                  </p>
                </div>
                <input 
                  type="checkbox" 
                  checked={config.enableSecretScanner}
                  onChange={(e) => updateConfig({ enableSecretScanner: e.target.checked })}
                  style={{ width: '20px', height: '20px', cursor: 'pointer' }}
                />
              </div>
            </div>
          </div>

          {/* Policy Action Selector */}
          <div className="glass-panel">
            <h3 style={{ fontSize: '1.1rem', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <EyeOff size={18} color="var(--color-primary)" /> Leak Prevention Strategy
            </h3>
            
            <div style={{ display: 'flex', gap: '16px' }}>
              <button 
                onClick={() => updateConfig({ policyAction: 'sanitize' })}
                className="btn-secondary"
                style={{ 
                  flex: 1, 
                  borderWidth: '2px', 
                  borderColor: config.policyAction === 'sanitize' ? 'var(--color-primary)' : 'var(--border-color)',
                  backgroundColor: config.policyAction === 'sanitize' ? 'rgba(59, 130, 246, 0.05)' : 'transparent',
                  padding: '12px' 
                }}
              >
                <Eye size={16} color="var(--color-warning)" />
                <div style={{ textAlign: 'left' }}>
                  <div style={{ fontWeight: 600 }}>Sanitize / Mask Data</div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 400 }}>Replace sensitive details with REDACTED tags.</div>
                </div>
              </button>

              <button 
                onClick={() => updateConfig({ policyAction: 'block' })}
                className="btn-secondary"
                style={{ 
                  flex: 1, 
                  borderWidth: '2px', 
                  borderColor: config.policyAction === 'block' ? 'var(--color-primary)' : 'var(--border-color)',
                  backgroundColor: config.policyAction === 'block' ? 'rgba(59, 130, 246, 0.05)' : 'transparent',
                  padding: '12px' 
                }}
              >
                <Lock size={16} color="var(--color-danger)" />
                <div style={{ textAlign: 'left' }}>
                  <div style={{ fontWeight: 600 }}>Block Message Completely</div>
                  <div style={{ fontSize: '0.7rem', color: 'var(--text-secondary)', fontWeight: 400 }}>Drop proxy connections. Do not forward anything.</div>
                </div>
              </button>
            </div>
          </div>

        </div>

        {/* Right Side: Approved Models Registry & Custom Blacklist Keywords */}
        <div style={{ display: 'flex', flexDirection: 'column', gap: '24px' }}>
          
          {/* Approved Models Checklist */}
          <div className="glass-panel">
            <h3 style={{ fontSize: '1.1rem', marginBottom: '16px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <Check size={18} color="var(--color-primary)" /> Approved Models List
            </h3>
            <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '16px', lineHeight: '1.4' }}>
              Requests routed to models untoggled here are identified as **Shadow AI** leaks and are blocked automatically.
            </p>

            <div style={{ display: 'flex', flexDirection: 'column', gap: '10px' }}>
              {MODELS_REGISTRY.map((model) => {
                const isApproved = config.allowedModels.includes(model);
                return (
                  <div 
                    key={model} 
                    onClick={() => toggleModelApproval(model)}
                    style={{ 
                      display: 'flex', 
                      alignItems: 'center', 
                      justifyContent: 'space-between',
                      padding: '10px 14px', 
                      borderRadius: '8px', 
                      border: '1px solid var(--border-color)',
                      cursor: 'pointer',
                      backgroundColor: isApproved ? 'rgba(16, 185, 129, 0.04)' : 'rgba(0,0,0,0.1)'
                    }}
                  >
                    <span style={{ fontSize: '0.9rem', fontWeight: 500, color: isApproved ? 'var(--text-primary)' : 'var(--text-secondary)' }}>
                      {model}
                    </span>
                    <input 
                      type="checkbox" 
                      checked={isApproved}
                      onChange={() => {}} // handled by div click
                      style={{ cursor: 'pointer', pointerEvents: 'none' }}
                    />
                  </div>
                );
              })}
            </div>
          </div>

          {/* Custom Blacklist Keywords */}
          <div className="glass-panel" style={{ flex: 1, display: 'flex', flexDirection: 'column' }}>
            <h3 style={{ fontSize: '1.1rem', marginBottom: '8px', display: 'flex', alignItems: 'center', gap: '8px' }}>
              <AlertOctagon size={18} color="var(--color-warning)" /> Custom Blacklist keywords
            </h3>
            <p style={{ fontSize: '0.75rem', color: 'var(--text-secondary)', marginBottom: '16px', lineHeight: '1.4' }}>
              Add proprietary terms or corporate codes that should never leave secure environments.
            </p>

            <form onSubmit={handleAddBlacklist} style={{ display: 'flex', gap: '8px', marginBottom: '16px' }}>
              <input 
                type="text" 
                placeholder="e.g. secret_code_project_aurora"
                value={newBlacklistWord}
                onChange={(e) => setNewBlacklistWord(e.target.value)}
                style={{ fontSize: '0.85rem' }}
              />
              <button type="submit" className="btn-primary" style={{ padding: '10px 14px' }}>
                <Plus size={16} />
              </button>
            </form>

            <div style={{ display: 'flex', flexWrap: 'wrap', gap: '8px', maxHeight: '160px', overflowY: 'auto', flex: 1, alignContent: 'flex-start' }}>
              {config.customBlacklist.length === 0 ? (
                <div style={{ fontSize: '0.8rem', color: 'var(--text-muted)', width: '100%', textAlign: 'center', padding: '16px 0' }}>
                  No custom blacklisted words yet.
                </div>
              ) : (
                config.customBlacklist.map((word) => (
                  <span 
                    key={word}
                    style={{ 
                      fontSize: '0.75rem', 
                      backgroundColor: 'rgba(239, 68, 68, 0.08)',
                      color: '#f85149',
                      border: '1px solid rgba(239, 68, 68, 0.2)',
                      padding: '4px 8px',
                      borderRadius: '6px',
                      display: 'inline-flex',
                      alignItems: 'center',
                      gap: '6px'
                    }}
                  >
                    <span>{word}</span>
                    <Trash2 
                      size={12} 
                      style={{ cursor: 'pointer' }} 
                      onClick={() => handleRemoveBlacklist(word)}
                    />
                  </span>
                ))
              )}
            </div>

            <div style={{ borderTop: '1px solid var(--border-color)', paddingTop: '16px', marginTop: '16px', display: 'flex', justifyContent: 'flex-end' }}>
              <button 
                onClick={resetStats} 
                className="btn-secondary" 
                style={{ fontSize: '0.8rem', padding: '6px 12px' }}
                title="Wipe metrics tracker aggregates"
              >
                Reset Metrics Counter
              </button>
            </div>
          </div>

        </div>

      </div>
    </div>
  );
};
