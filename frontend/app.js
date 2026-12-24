import { controller } from './controller.js';

window.addEventListener('error', event => {
  console.error('Error de interfaz SBuln:', event.message, event.filename, event.lineno);
});

window.addEventListener('unhandledrejection', event => {
  console.error('Error asíncrono de SBuln:', event.reason);
});

controller.bind();
