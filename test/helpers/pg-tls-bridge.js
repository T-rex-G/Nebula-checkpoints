'use strict';
/*
 * A TLS end for a local PostgreSQL test server that has none, with a
 * short-lived certificate of its own: scripts/alpha-db.js and the pg programs
 * accept no database URL but sslmode=verify-full.
 *
 * It answers the PostgreSQL SSLRequest itself. Both CLI and Node clients do
 * real certificate and hostname verification; only the local upstream is
 * plaintext. This proves dump, encryption and restore contracts, not a
 * provider's ownership or hosting.
 */
const { execFile } = require('node:child_process');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const tls = require('node:tls');
const { promisify } = require('node:util');

const execute = promisify(execFile);

async function tlsBridge(upstream, directory) {
  const key = path.join(directory, 'server.key');
  const cert = path.join(directory, 'server.crt');
  await execute('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
    '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1',
    '-keyout', key, '-out', cert], { timeout: 10000 });
  fs.chmodSync(key, 0o600);
  const secureContext = tls.createSecureContext({ key: fs.readFileSync(key), cert: fs.readFileSync(cert) });
  const sockets = new Set();
  function track(socket) {
    sockets.add(socket);
    socket.on('close', () => sockets.delete(socket));
    return socket;
  }
  const server = net.createServer(socket => {
    track(socket);
    socket.setTimeout(30000, () => socket.destroy());
    socket.on('error', () => socket.destroy());
    let prefix = Buffer.alloc(0);
    function negotiate(chunk) {
      prefix = Buffer.concat([prefix, chunk]);
      if (prefix.length < 8) return;
      socket.removeListener('data', negotiate);
      if (prefix.length !== 8 || prefix.readUInt32BE(0) !== 8 || prefix.readUInt32BE(4) !== 80877103) {
        socket.destroy(); return;
      }
      socket.write('S');
      const secured = track(new tls.TLSSocket(socket, { isServer: true, secureContext }));
      const database = track(net.connect({ host: upstream.hostname, port: Number(upstream.port || 5432) }));
      const close = () => { secured.destroy(); database.destroy(); };
      secured.on('error', close);
      database.on('error', close);
      secured.on('close', () => database.destroy());
      database.on('close', () => secured.destroy());
      secured.pipe(database).pipe(secured);
    }
    socket.on('data', negotiate);
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  return { cert, port: server.address().port, async close() {
    for (const socket of sockets) socket.destroy();
    await new Promise(resolve => server.close(resolve));
  } };
}

module.exports = { tlsBridge };
