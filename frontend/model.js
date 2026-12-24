export const model = {
  packages: [],
  scans: [],
  latestScan: null,
  report: null,
  query: '',
  vulnerabilityQuery: '',
  vulnerabilityPage: 1,
  vulnerabilityLoading: false,
  loading: false,
  loadingPhase: '',
  analyzing: false,
  analysisSeconds: 0,
  error: null,
  analysisError: null,
  activeTab: 'inventory',
  get visible() {
    const query = this.query.trim().toLocaleLowerCase();
    return this.packages
      .filter(packageInfo => !query || `${packageInfo.name} ${packageInfo.version}`.toLocaleLowerCase().includes(query))
      .sort((a, b) => a.name.localeCompare(b.name));
  },
};
