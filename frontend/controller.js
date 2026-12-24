import { model } from './model.js';
import { view } from './view.js';

const timeout = (promise, milliseconds) => Promise.race([
  promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error(`Tauri no respondió en ${Math.round(milliseconds / 1000)} s`)), milliseconds)),
]);

let pageRequestId = 0;
let searchTimer;

export const controller = {
  async load() {
    const started = performance.now();
    const log = (message, detail) => console.info(`[SBuln ${Math.round(performance.now() - started)}ms] ${message}`, detail ?? '');
    model.loading = true;
    model.loadingPhase = 'Preparando';
    model.error = null;
    try {
      log('iniciando render de carga');
      view.render();
      view.el('refresh').disabled = true;
      log('render inicial completo');
      log('comprobando puente Tauri', { available: Boolean(window.__TAURI__?.core?.invoke) });
      const invoke = window.__TAURI__?.core?.invoke;
      if (typeof invoke !== 'function') {
        throw new Error('El puente IPC de Tauri no está disponible. Reinicia SBuln con ./scripts/dev-linux.sh.');
      }
      model.loadingPhase = 'Consultando dpkg';
      view.renderInventory();
      log('invocando get_software');
      const packages = await timeout(invoke('get_software'), 20000);
      log(`get_software respondió con ${Array.isArray(packages) ? packages.length : 'respuesta inválida'} paquetes`);
      if (!Array.isArray(packages)) throw new Error('Respuesta inválida de get_software: se esperaba una lista de paquetes.');
      model.packages = packages;
      model.loadingPhase = 'Cargando historial';
      view.renderInventory();
      try {
        log('invocando get_scan_history');
        const history = await timeout(invoke('get_scan_history'), 20000);
        model.scans = history.scans;
        model.latestScan = model.scans[0] ?? null;
        log(`historial recibido (${model.scans.length} escaneos)`);
      } catch (error) {
        model.scans = [];
        model.latestScan = null;
        console.warn('No se pudo cargar el historial de escaneos:', error);
      }
      model.error = null;
      model.loadingPhase = '';
      log(`carga completa en ${Math.round(performance.now() - started)} ms`);
    } catch (error) {
      model.error = error instanceof Error ? error.message : String(error);
      model.loadingPhase = '';
      log(`carga fallida tras ${Math.round(performance.now() - started)} ms`, error);
      console.error('No se pudo cargar SBuln:', error);
    } finally {
      model.loading = false;
      model.loadingPhase = '';
      try {
        const refresh = view.el('refresh');
        if (refresh) refresh.disabled = false;
        view.render();
      } catch (renderError) {
        const message = `Error al actualizar la interfaz: ${renderError instanceof Error ? renderError.message : String(renderError)}`;
        model.error = model.error ? `${model.error} · ${message}` : message;
        console.error('Falló el render final de SBuln:', renderError);
        const state = document.getElementById('state');
        const empty = document.getElementById('empty');
        if (state) state.textContent = 'Error';
        if (empty) empty.textContent = model.error;
      }
      if (!model.error) this.loadVulnerabilityPage(1, model.vulnerabilityQuery);
    }
  },
  async loadVulnerabilityPage(page = model.vulnerabilityPage, query = model.vulnerabilityQuery) {
    const requestId = ++pageRequestId;
    model.vulnerabilityLoading = true;
    model.vulnerabilityPage = page;
    view.renderVulnerabilities();
    try {
      const result = await window.__TAURI__.core.invoke('get_vulnerability_findings_page', { page, query });
      if (requestId === pageRequestId) {
        model.report = result;
        model.analysisError = null;
        if (result) model.vulnerabilityPage = result.page;
      }
    } catch (error) {
      if (requestId === pageRequestId) {
        model.analysisError = error instanceof Error ? error.message : String(error);
        console.error('No se pudo cargar la página de vulnerabilidades:', error);
      }
    } finally {
      if (requestId === pageRequestId) {
        model.vulnerabilityLoading = false;
        view.renderVulnerabilities();
      }
    }
  },
  async analyze() {
    model.analyzing = true;
    model.analysisError = null;
    model.analysisSeconds = 0;
    const startedAt = Date.now();
    const progressTimer = setInterval(() => {
      model.analysisSeconds = Math.floor((Date.now() - startedAt) / 1000);
      view.renderAnalysisProgress();
    }, 1000);
    view.renderVulnerabilities();
    view.el('analyze').disabled = true;
    try {
      model.report = await window.__TAURI__.core.invoke('analyze_vulnerabilities');
      model.vulnerabilityPage = 1;
      if (model.vulnerabilityQuery) {
        await this.loadVulnerabilityPage(1, model.vulnerabilityQuery);
      }
    } catch (error) {
      model.analysisError = error instanceof Error ? error.message : String(error);
      console.error('Falló el análisis de vulnerabilidades:', error);
    } finally {
      clearInterval(progressTimer);
      model.analysisSeconds = Math.floor((Date.now() - startedAt) / 1000);
      model.analyzing = false;
      view.renderVulnerabilities();
    }
  },
  setTab(tab) {
    model.activeTab = tab;
    view.renderNavigation();
  },
  bind() {
    view.el('search').addEventListener('input', event => {
      model.query = event.target.value;
      view.render();
    });
    view.el('refresh').addEventListener('click', () => this.load());
    view.el('analyze').addEventListener('click', () => this.analyze());
    view.el('nav-inventory').addEventListener('click', () => this.setTab('inventory'));
    view.el('nav-vulnerabilities').addEventListener('click', () => this.setTab('vulnerabilities'));
    view.el('vulnerability-search').addEventListener('input', event => {
      model.vulnerabilityQuery = event.target.value;
      model.vulnerabilityPage = 1;
      clearTimeout(searchTimer);
      searchTimer = setTimeout(() => this.loadVulnerabilityPage(1), 250);
    });
    view.el('findings-prev').addEventListener('click', () => this.loadVulnerabilityPage(model.vulnerabilityPage - 1));
    view.el('findings-next').addEventListener('click', () => this.loadVulnerabilityPage(model.vulnerabilityPage + 1));
    this.load().catch(error => console.error('Fallo al iniciar SBuln:', error));
  },
};
