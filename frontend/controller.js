import { model } from './model.js';
import { view } from './view.js';

const withTimeout = (promise, milliseconds = 20000) => Promise.race([
  promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error(`Tauri no respondió en ${Math.round(milliseconds / 1000)} s`)), milliseconds)),
]);

let searchTimer;
let pageRequest = 0;

export const controller = {
  async loadInventory() {
    model.loading = true;
    model.error = null;
    model.loadingPhase = view.t('loading');
    try {
      view.render();
      view.el('refresh').disabled = true;
      const invoke = window.__TAURI__?.core?.invoke;
      if (typeof invoke !== 'function') throw new Error(view.t('ipcError'));
      model.packages = await withTimeout(invoke('get_software'));
      try {
        const history = await withTimeout(invoke('get_scan_history'));
        model.scans = history.scans;
        model.latestScan = model.scans[0] ?? null;
      } catch (error) {
        console.warn('Historial no disponible:', error);
        model.scans = [];
        model.latestScan = null;
      }
    } catch (error) {
      model.error = error instanceof Error ? error.message : String(error);
      console.error('No se pudo cargar el inventario:', error);
    } finally {
      model.loading = false;
      model.loadingPhase = '';
      const refresh = view.el('refresh');
      if (refresh) refresh.disabled = false;
      try {
        view.renderInventory();
        view.renderHistory();
      } catch (renderError) {
        const empty = view.el('empty');
        if (empty) empty.textContent = `${view.t('error')}: ${renderError.message}`;
        console.error('Falló el render del inventario:', renderError);
      }
    }
  },

  async loadFindings(page = 1, query = model.vulnerabilityQuery) {
    const request = ++pageRequest;
    model.vulnerabilityLoading = true;
    view.renderVulnerabilities();
    try {
      const result = await window.__TAURI__.core.invoke('get_vulnerability_findings_page', {
        page, query, severity: model.vulnerabilitySeverity, exploited: model.vulnerabilityExploited,
      });
      if (request === pageRequest) {
        model.report = result;
        model.analysisError = null;
      }
    } catch (error) {
      if (request === pageRequest) {
        model.analysisError = error instanceof Error ? error.message : String(error);
        console.error('No se pudo cargar el informe:', error);
      }
    } finally {
      if (request === pageRequest) {
        model.vulnerabilityLoading = false;
        view.renderVulnerabilities();
      }
    }
  },

  async analyze() {
    model.analyzing = true;
    model.analysisError = null;
    model.analysisSeconds = 0;
    const started = Date.now();
    const timer = setInterval(() => {
      model.analysisSeconds = Math.floor((Date.now() - started) / 1000);
      view.renderAnalysisProgress();
    }, 1000);
    view.renderVulnerabilities();
    try {
      model.report = await window.__TAURI__.core.invoke('analyze_vulnerabilities');
      model.vulnerabilityPage = 1;
    } catch (error) {
      model.analysisError = error instanceof Error ? error.message : String(error);
      console.error('Falló el análisis:', error);
    } finally {
      clearInterval(timer);
      model.analyzing = false;
      view.renderVulnerabilities();
    }
  },

  setTab(tab) {
    model.activeTab = tab;
    view.renderNavigation();
  },

  bind() {
    view.applyPreferences();
    view.el('theme-select').addEventListener('change', event => {
      model.preferences.theme = event.target.value;
      localStorage.setItem('sbuln-theme', event.target.value);
      view.render();
    });
    view.el('language-select').addEventListener('change', event => {
      model.preferences.language = event.target.value;
      localStorage.setItem('sbuln-language', event.target.value);
      view.render();
    });
    view.el('nav-inventory').addEventListener('click', () => this.setTab('inventory'));
    view.el('nav-vulnerabilities').addEventListener('click', () => this.setTab('vulnerabilities'));
    view.el('nav-settings').addEventListener('click', () => this.setTab('settings'));
    view.el('refresh').addEventListener('click', () => this.loadInventory());
    view.el('analyze').addEventListener('click', () => this.analyze());
    view.el('search').addEventListener('input', event => {
      model.query = event.target.value;
      view.renderInventory();
    });
    view.el('vulnerability-search').addEventListener('input', event => {
      model.vulnerabilityQuery = event.target.value;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => this.loadFindings(1, model.vulnerabilityQuery), 250);
    });
    view.el('severity-filter').addEventListener('change', event => {
      model.vulnerabilitySeverity = event.target.value;
      this.loadFindings(1);
    });
    view.el('exploited-filter').addEventListener('change', event => {
      model.vulnerabilityExploited = event.target.value;
      this.loadFindings(1);
    });
    view.el('findings-prev').addEventListener('click', () => this.loadFindings((model.report?.page ?? 1) - 1));
    view.el('findings-next').addEventListener('click', () => this.loadFindings((model.report?.page ?? 1) + 1));
    this.loadInventory().then(() => this.loadFindings(1, model.vulnerabilityQuery));
  },
};
