import { model } from './model.js';
import { view } from './view.js';

const timeout = (promise, ms) => Promise.race([
  promise,
  new Promise((_, reject) => setTimeout(() => reject(new Error(`Tauri no respondió en ${ms / 1000} s`)), ms)),
]);

export const controller = {
  async load() {
    model.loading = true;
    model.error = null;
    view.el('refresh').disabled = true;
    try {
      view.render();
      const scan = await timeout(window.__TAURI__.core.invoke('get_software'), 20000);
      model.packages = scan.packages;
      model.latestScan = scan.summary;
      const history = await timeout(window.__TAURI__.core.invoke('get_scan_history'), 10000);
      model.scans = history.scans;
    } catch (error) {
      model.error = error instanceof Error ? error.message : String(error);
      console.error('No se pudo cargar el inventario de SBuln:', error);
    } finally {
      model.loading = false;
      view.el('refresh').disabled = false;
      view.render();
    }
  },
  bind() {
    view.el('search').addEventListener('input', event => {
      model.query = event.target.value;
      view.render();
    });
    view.el('refresh').addEventListener('click', () => this.load());
    this.load().catch(error => {
      model.loading = false;
      model.error = error instanceof Error ? error.message : String(error);
      console.error('Falló el arranque de la interfaz SBuln:', error);
      view.render();
    });
  },
};
