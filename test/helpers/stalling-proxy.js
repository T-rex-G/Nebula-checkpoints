'use strict';
/*
 * A TCP relay in front of the PostgreSQL test service that can make the
 * network fail the way a real one does, one connection at a time:
 *
 *   - stall: from the moment the client sends bytes a predicate picks, the
 *     server's answers on that connection are held, not delivered -- the
 *     server keeps working, the client hears nothing, and its query_timeout
 *     fires. heal() delivers what was held, as a network that recovers would.
 *   - sever: the connection is cut both ways, as a lost route or a reset.
 *
 * Only loopback, only for tests; it never reads what it relays beyond the
 * predicate the test gives it.
 */
const net = require('node:net');

async function stallingProxy(targetUrl) {
  const target = new URL(targetUrl);
  const targetPort = Number(target.port || 5432);
  const targetHost = target.hostname === 'localhost' ? '127.0.0.1' : target.hostname.replace(/^\[|\]$/g, '');
  const links = new Set();
  let trigger = null;

  const server = net.createServer(client => {
    const upstream = net.connect(targetPort, targetHost);
    const link = { client, upstream, holding: false, held: [] };
    links.add(link);
    const close = () => {
      links.delete(link);
      client.destroy();
      upstream.destroy();
    };
    client.on('data', chunk => {
      if (trigger && chunk.includes(trigger.needle)) {
        const { action } = trigger;
        trigger = null;
        if (action === 'sever') return close();
        link.holding = true;
      }
      upstream.write(chunk);
    });
    upstream.on('data', chunk => {
      if (link.holding) link.held.push(chunk);
      else client.write(chunk);
    });
    client.on('error', close);
    upstream.on('error', close);
    client.on('close', close);
    upstream.on('close', close);
  });
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(0, '127.0.0.1', resolve);
  });
  const port = server.address().port;
  const url = new URL(targetUrl);
  url.hostname = '127.0.0.1';
  url.port = String(port);
  url.searchParams.set('sslmode', 'disable');

  return Object.freeze({
    url: url.toString(),
    /* Hold the server's answers on the next connection whose outgoing bytes contain this text. */
    stallOn(text) {
      trigger = { needle: Buffer.from(text, 'utf8'), action: 'stall' };
    },
    /* Deliver everything held, and stop holding. */
    heal() {
      trigger = null;
      for (const link of links) {
        link.holding = false;
        for (const chunk of link.held.splice(0)) if (!link.client.destroyed) link.client.write(chunk);
      }
    },
    /* Cut, both ways and before it reaches the server, the next connection whose outgoing bytes contain this text. */
    severOn(text) {
      trigger = { needle: Buffer.from(text, 'utf8'), action: 'sever' };
    },
    /* Connections open through the relay now. */
    get open() { return links.size; },
    async close() {
      for (const link of links) { link.client.destroy(); link.upstream.destroy(); }
      await new Promise(resolve => server.close(() => resolve()));
    }
  });
}

module.exports = { stallingProxy };
