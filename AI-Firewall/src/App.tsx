import { useState } from 'react';
import { FirewallProvider } from './context/FirewallContext';
import { Layout } from './components/Layout';
import { Dashboard } from './components/Dashboard';
import { Playground } from './components/Playground';
import { AIBOMExplorer } from './components/AIBOMExplorer';
import { RulesConfigurator } from './components/RulesConfigurator';
import './App.css';

function AppContent() {
  const [activeTab, setActiveTab] = useState<string>('dashboard');

  return (
    <Layout activeTab={activeTab} setActiveTab={setActiveTab}>
      {activeTab === 'dashboard' && <Dashboard />}
      {activeTab === 'playground' && <Playground />}
      {activeTab === 'aibom' && <AIBOMExplorer />}
      {activeTab === 'config' && <RulesConfigurator />}
    </Layout>
  );
}

function App() {
  return (
    <FirewallProvider>
      <AppContent />
    </FirewallProvider>
  );
}

export default App;
