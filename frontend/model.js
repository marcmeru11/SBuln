const saved = key => {
  try { return localStorage.getItem(key); } catch { return null; }
};

export const model = {
  packages: [],
  scans: [],
  latestScan: null,
  report: null,
  remediationItems: [],
  remediationPlans: {},
  remediationLoading: {},
  remediationError: null,
  remediationErrors: {},
  cleanupPlan: null,
  cleanupLoading: false,
  cleanupApplying: false,
  cleanupResult: null,
  remediationHistory: [],
  packagesAdding: {},
  packagesRemoving: {},
  bulkRemediationPackage: null,
  bulkRemediationStage: null,
  bulkRemediationIndex: 0,
  bulkRemediationTotal: 0,
  bulkRemediationError: null,
  remediationNotice: null,
  inventoryPage: 1,
  historyPage: 1,
  remediationPage: 1,
  remediationHistoryPage: 1,
  cleanupPage: 1,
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
