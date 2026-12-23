import { model } from './model.js';
export const view = {
  el: id => document.getElementById(id),
  render() {
    const scan = model.latestScan;
    const packages = model.visible;
    this.el('total').textContent = model.packages.length.toLocaleString('es');
    this.el('state').textContent = model.error ? 'Error' : model.loading ? 'Cargando' : 'Actualizado';
    this.el('time').textContent = model.error || `Última consulta · ${new Date().toLocaleTimeString('es', { hour: '2-digit', minute: '2-digit' })}`;
    this.el('changes').textContent = scan ? String(scan.added_count + scan.changed_count + scan.removed_count) : '—';
    this.el('change-detail').textContent = scan ? `${scan.added_count} nuevos · ${scan.changed_count} actualizados · ${scan.removed_count} quitados` : 'Sin comparación previa';
    this.el('count').textContent = `${packages.length.toLocaleString('es')} paquetes`;
    this.el('empty').textContent = packages.length ? '' : 'No hay paquetes que coincidan.';

    const rows = this.el('rows');
    rows.replaceChildren();
    for (const packageInfo of packages) {
      const row = document.createElement('tr');
      for (const value of ['', packageInfo.name, packageInfo.version, 'dpkg', packageInfo.id]) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      rows.append(row);
    }

    const historyRows = this.el('history-rows');
    historyRows.replaceChildren();
    for (const item of model.scans) {
      const row = document.createElement('tr');
      const values = [`#${item.id}`, new Date(item.scanned_at * 1000).toISOString().replace('T', ' ').slice(0, 19), item.package_count, item.added_count, item.changed_count, item.removed_count];
      for (const value of values) {
        const cell = document.createElement('td');
        cell.textContent = value;
        row.append(cell);
      }
      historyRows.append(row);
    }
    this.el('history-empty').textContent = model.scans.length ? '' : 'Todavía no hay escaneos guardados.';
  },
};
