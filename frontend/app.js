import { controller } from './controller.js';

window.addEventListener('error', event => {
  console.error('Error al cargar la interfaz de SBuln:', event.message, event.filename, event.lineno);
  const state = document.getElementById('state');
  const time = document.getElementById('time');
  const empty = document.getElementById('empty');
  if (state) state.textContent = 'Error de interfaz';
  if (time) time.textContent = 'No se pudo iniciar la interfaz. Revisa la consola de WebKit.';
  if (empty) empty.textContent = `Error de interfaz: ${event.message}`;
});

window.addEventListener('unhandledrejection', event => {
  console.error('Error asíncrono en SBuln:', event.reason);
});

controller.bind();
