const saved = key => {
  try { return localStorage.getItem(key); } catch { return null; }
};
const savedQueue = () => {
  try { const items = JSON.parse(localStorage.getItem('sbuln-remediation-queue') || '[]'); return Array.isArray(items) ? items : []; }
  catch { return []; }
};

export const model = {
  packages: [],
  scans: [],
  latestScan: null,
  report: null,
  remediationItems: savedQueue(),
  remediationPlans: {},
  remediationLoading: {},
  remediationError: null,
  remediationHistory: [],
  query: '',
  vulnerabilityQuery: '',
  vulnerabilitySeverity: '',
  vulnerabilityExploited: '',
  vulnerabilityPage: 1,
  vulnerabilityLoading: false,
  loading: false,
  loadingPhase: '',
  analyzing: false,
  analysisSeconds: 0,
  error: null,
  analysisError: null,
  activeTab: 'inventory',
  settingsOpen: false,
  preferences: {
    theme: saved('sbuln-theme') === 'dark' ? 'dark' : 'light',
    language: saved('sbuln-language') === 'en' ? 'en' : 'es',
    historyOpen: false,
  },
  get visiblePackages() {
    const query = this.query.trim().toLocaleLowerCase(this.preferences.language);
    return this.packages
      .filter(item => !query || `${item.name} ${item.version} ${item.id}`.toLocaleLowerCase(this.preferences.language).includes(query))
      .sort((a, b) => a.name.localeCompare(b.name));
  },
};
