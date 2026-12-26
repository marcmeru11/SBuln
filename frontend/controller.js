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
      return true;
    } catch (error) {
      model.analysisError = error instanceof Error ? error.message : String(error);
      console.error('Falló el análisis:', error);
      return false;
    } finally {
      clearInterval(timer);
      model.analyzing = false;
      view.renderVulnerabilities();
    }
  },

  async prepareRemediation(item) {
    model.remediationError = null;
    item.planError = null;
    model.remediationLoading[item.key] = true;
    view.renderRemediation();
    try {
      const pkg = model.packages.find(candidate => candidate.id === item.package_id);
      if (!pkg) throw new Error('El paquete ya no está en el inventario actual.');
      const plan = await window.__TAURI__.core.invoke('get_remediation_plan', {
        packageId: item.package_id,
        packageVersion: pkg.version,
        vulnerabilityId: item.vulnerability_id,
      });
      model.remediationPlans[item.key] = plan;
    } catch (error) {
      item.planError = error instanceof Error ? error.message : String(error);
    } finally {
      delete model.remediationLoading[item.key];
      view.renderRemediation();
    }
  },

  async addPackageFindings(packageId) {
    let added = false;
    model.packageAdding = packageId;
    view.renderVulnerabilities();
    try {
      const findings = await window.__TAURI__.core.invoke('get_package_vulnerability_findings', { packageId });
      const seen = new Set(model.remediationItems.map(item => item.key));
      for (const finding of findings.filter(item => item.package_id === packageId)) {
        const key = `${finding.package_id}|${finding.vulnerability_id}`;
        if (!seen.has(key)) { model.remediationItems.push({ ...finding, key }); seen.add(key); }
      }
      localStorage.setItem('sbuln-remediation-queue', JSON.stringify(model.remediationItems));
      view.renderRemediation();
      added = true;
    } catch (error) {
      console.error('No se pudieron añadir los hallazgos del paquete:', error);
      window.alert(error instanceof Error ? error.message : String(error));
    } finally {
      model.packageAdding = null;
      view.renderVulnerabilities();
      if (added) {
        const group = [...document.querySelectorAll('.package-group')].find(item => item.dataset.packageId === packageId);
        const button = group?.querySelector('.package-add-all');
        if (button) { button.classList.add('add-success'); button.textContent = view.t('addedTick'); setTimeout(() => { button.classList.remove('add-success'); button.textContent = view.t('addPackageFindings'); }, 1600); }
      }
    }
  },

  async toggleRemediationFinding(finding, button) {
    const key = `${finding.package_id}|${finding.vulnerability_id}`;
    const queued = model.remediationItems.some(item => item.key === key);
    if (queued) {
      model.remediationItems = model.remediationItems.filter(item => item.key !== key);
      localStorage.setItem('sbuln-remediation-queue', JSON.stringify(model.remediationItems));
      this.persistQueueButtonState(button, false);
      view.renderRemediation();
      return;
    }
    button.disabled = true; button.classList.add('is-loading'); button.textContent = view.t('addingFinding');
    try {
      model.remediationItems.push({ ...finding, key });
      localStorage.setItem('sbuln-remediation-queue', JSON.stringify(model.remediationItems));
      this.persistQueueButtonState(button, true);
      view.renderRemediation();
    } catch (error) {
      button.disabled = false; button.classList.remove('is-loading'); button.textContent = view.t('addToRemediation');
      window.alert(error instanceof Error ? error.message : String(error));
    }
  },

  persistQueueButtonState(button, added) {
    button.disabled = true; button.classList.remove('is-loading'); button.classList.add('add-success'); button.textContent = view.t(added ? 'addedTick' : 'removedTick');
    setTimeout(() => { button.disabled = false; button.classList.remove('add-success'); button.textContent = view.t(added ? 'removeFromRemediation' : 'addToRemediation'); }, 1400);
  },

  async resolveAllRemediation() {
    if (model.bulkRemediation) return;
    model.bulkRemediation = true;
    view.renderRemediation();
    try {
      for (const item of model.remediationItems) {
        if (!item.remediationResult && !model.remediationPlans[item.key]) await this.prepareRemediation(item);
      }
      const eligible = model.remediationItems.filter(item => !item.remediationResult && model.remediationPlans[item.key]?.can_apply);
      if (!eligible.length) {
        window.alert(view.t('noEligiblePlans'));
        return;
      }
      const names = eligible.map(item => model.remediationPlans[item.key].package_name).join(', ');
      if (!window.confirm(`${view.t('bulkConfirm')} (${eligible.length}): ${names}`)) return;
      for (const item of eligible) await this.executeRemediation(item, true);
    } finally {
      model.bulkRemediation = false;
      view.renderRemediation();
    }
  },

  async loadRemediationHistory() {
    try {
      model.remediationHistory = await window.__TAURI__.core.invoke('get_remediation_history');
      view.renderRemediation();
    } catch (error) {
      console.warn('Historial de remediación no disponible:', error);
    }
  },

  async executeRemediation(item, confirmed = false) {
    const plan = model.remediationPlans[item.key];
    if (!plan?.can_apply || model.remediationLoading[item.key]) return;
    const accepted = confirmed || window.confirm(`Se solicitará autorización del sistema para actualizar ${plan.package_name} a ${plan.candidate_version}.\n\nVersión instalada: ${plan.installed_version}\nCorregida desde: ${plan.fixed_version}\n\n¿Continuar?`);
    if (!accepted) return;
    model.remediationLoading[item.key] = true;
    item.remediationError = null;
    view.renderRemediation();
    try {
      const result = await window.__TAURI__.core.invoke('execute_remediation', {
        packageId: plan.package_id,
        packageName: plan.package_name,
        fixedVersion: plan.fixed_version,
        candidateVersion: plan.candidate_version,
        simulation: plan.simulation,
        installedVersion: plan.installed_version,
        vulnerabilityId: plan.vulnerability_id,
      });
      item.remediationResult = result;
      delete model.remediationPlans[item.key];
      view.renderRemediation();
      if (result.success) {
        const analysisSucceeded = await this.analyze();
        try {
          if (!analysisSucceeded) throw new Error('El nuevo análisis no terminó correctamente');
          let verification;
          let found = false;
          let complete = false;
          for (let page = 1; page <= 100; page += 1) {
            verification = await window.__TAURI__.core.invoke('get_vulnerability_findings_page', {
              page, query: item.vulnerability_id, severity: '', exploited: '',
            });
            if (!verification?.sources?.some(source => source.source === 'OSV' && source.ok)) break;
            found = verification.findings.some(finding => finding.package_id === item.package_id && finding.vulnerability_id === item.vulnerability_id);
            if (found) break;
            if (page * verification.page_size >= verification.matching_findings) { complete = true; break; }
          }
          if (verification?.sources?.some(source => source.source === 'OSV' && source.ok)) {
            item.remediationResult.verification = found ? 'still-present' : complete ? 'resolved' : 'unknown';
          } else item.remediationResult.verification = 'unknown';
        } catch { item.remediationResult.verification = 'unknown'; }
        view.renderRemediation();
      }
    } catch (error) {
      item.remediationError = error instanceof Error ? error.message : String(error);
      view.renderRemediation();
    } finally {
      delete model.remediationLoading[item.key];
      view.renderRemediation();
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
    view.el('nav-remediation').addEventListener('click', () => this.setTab('remediation'));
    view.el('nav-settings').addEventListener('click', () => this.setTab('settings'));
    view.el('clear-remediation').addEventListener('click', () => { model.remediationItems = []; localStorage.setItem('sbuln-remediation-queue', '[]'); model.remediationPlans = {}; view.renderRemediation(); });
    view.el('resolve-remediation').addEventListener('click', () => this.resolveAllRemediation());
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
    this.loadRemediationHistory();
  },
};
