'use strict';
/*
 * GARDA-IoT · Laporan & Log di dalam Wazuh Dashboard.
 *
 * Plugin server-only (tanpa bundle UI, jadi tidak perlu build OSD):
 *   GET /api/garda-reports/            halaman unduh (HTML)
 *   GET /api/garda-reports/app.js      skrip halaman (CSP OSD melarang skrip inline)
 *   GET /api/garda-reports/api/<x>     diteruskan ke layanan laporan di Raspberry Pi
 *                                      (info, preview, export) lewat Tailscale
 *   GET /api/garda-reports/healthz     cek pemasangan (tanpa login)
 *
 * Halaman memakai login Wazuh yang sama (rute OSD wajib login), dibuka dari
 * alamat Wazuh itu sendiri (https://localhost:8443 atau https://100.95.135.96).
 * Pi hanya dihubungi oleh server Wazuh; browser tidak perlu alamat :5080.
 */
const fs = require('fs');
const http = require('http');
const path = require('path');

const BASE = '/api/garda-reports';
const CFG_FILE = path.join(__dirname, '..', 'garda.json');
const ALLOWED_API = new Set(['info', 'preview', 'export']);

function loadCfg() {
  try {
    return JSON.parse(fs.readFileSync(CFG_FILE, 'utf8'));
  } catch (e) {
    return {};
  }
}

function searchOf(request) {
  const u = request.url || {};
  if (typeof u.search === 'string') return u.search;
  const href = String(u.href || '');
  const i = href.indexOf('?');
  return i >= 0 ? href.slice(i) : '';
}

function readStatic(name) {
  return fs.readFileSync(path.join(__dirname, name));
}

function proxy(piUrl, apiName, search, response, log) {
  return new Promise((resolve) => {
    let target;
    try {
      target = new URL('/api/' + apiName + search, piUrl);
    } catch (e) {
      resolve(response.custom({ statusCode: 500, body: { error: 'alamat Pi di garda.json tidak valid' } }));
      return;
    }
    const req = http.get(target, { timeout: apiName === 'export' ? 900000 : 15000 }, (res) => {
      const headers = { 'cache-control': 'no-store' };
      for (const h of ['content-type', 'content-disposition', 'content-length', 'x-garda-parts', 'x-garda-seconds']) {
        if (res.headers[h]) headers[h] = res.headers[h];
      }
      resolve(response.custom({ statusCode: res.statusCode || 502, body: res, headers }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (err) => {
      log.warn('garda-reports: Pi tidak terjangkau: ' + err.message);
      resolve(response.custom({
        statusCode: 502,
        body: { error: 'Raspberry Pi tidak terjangkau dari server Wazuh (' + err.message + '). Pastikan Pi dan Tailscale menyala.' },
      }));
    });
  });
}

class GardaReportsPlugin {
  constructor(initializerContext) {
    this.log = initializerContext.logger.get();
  }

  setup(core) {
    const router = core.http.createRouter();
    const log = this.log;
    const html = () => readStatic('page.html');
    const js = () => readStatic('app.js');

    const page = async (ctx, request, response) =>
      response.ok({ body: html(), headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });

    router.get({ path: BASE, validate: false }, page);
    router.get({ path: BASE + '/', validate: false }, page);
    router.get({ path: BASE + '/app.js', validate: false }, async (ctx, request, response) =>
      response.ok({ body: js(), headers: { 'content-type': 'application/javascript; charset=utf-8', 'cache-control': 'no-store' } }));
    router.get({ path: BASE + '/healthz', validate: false, options: { authRequired: false } }, async (ctx, request, response) =>
      response.ok({ body: 'ok\n', headers: { 'content-type': 'text/plain' } }));

    // Tiga rute tetap (tanpa parameter path) agar tidak butuh skema validasi.
    for (const name of ALLOWED_API) {
      const opts = { path: BASE + '/api/' + name, validate: false };
      const handler = async (ctx, request, response) => {
        const piUrl = loadCfg().piUrl || 'http://100.67.145.12:5080/';
        return proxy(piUrl, name, searchOf(request), response, log);
      };
      if (name === 'export') {
        // Paket besar disiapkan dulu di Pi; jangan putus karena socket diam.
        try {
          router.get(Object.assign({}, opts, { options: { timeout: { idleSocket: 900000 } } }), handler);
          continue;
        } catch (e) {
          log.warn('garda-reports: opsi timeout tidak didukung, pakai bawaan');
        }
      }
      router.get(opts, handler);
    }
    log.info('GARDA Laporan & Log siap di ' + BASE + '/');
    return {};
  }

  start() {
    return {};
  }

  stop() {}
}

exports.plugin = (initializerContext) => new GardaReportsPlugin(initializerContext);
