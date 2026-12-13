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
 *   - answer: the statement reaches the server and is carried out, but what
 *     the client hears back is an error the test names, then ReadyForQuery --
 *     as when PostgreSQL commits and then reports an error ("too late to
 *     abort"), or something between the two answers for the server.
 *   - partition: as stall, and when the client then gives up and closes its
 *     socket, the server is never told: its session stays as it was left,
 *     the way a partition that drops packets leaves it.
 *
 * Only loopback, only for tests; it never reads what it relays beyond the
 * predicate the test gives it, and, for answer, the message boundaries of
 * the server's reply it replaces.
 */
const net = require('node:net');

/* A backend message: its type byte, then a length that counts itself and the body. */
function message(type, body) {
  const head = Buffer.alloc(5);
  head.write(type, 0, 'latin1');
  head.writeInt32BE(body.length + 4, 1);
  return Buffer.concat([head, body]);
}

/* An ErrorResponse with the fields given (S severity, C code, M message), each a type byte and a C string. */
function errorResponse(fields) {
  const parts = [];
  for (const [type, value] of Object.entries(fields)) parts.push(Buffer.from(type, 'latin1'), Buffer.from(String(value), 'utf8'), Buffer.alloc(1));
  parts.push(Buffer.alloc(1));
  return message('E', Buffer.concat(parts));
}

async function stallingProxy(targetUrl) {
  const target = new URL(targetUrl);
  const targetPort = Number(target.port || 5432);
  const targetHost = target.hostname === 'localhost' ? '127.0.0.1' : target.hostname.replace(/^\[|\]$/g, '');
  const links = new Set();
  let trigger = null;

  const server = net.createServer(client => {
    const upstream = net.connect(targetPort, targetHost);
    const link = { client, upstream, holding: false, held: [], partitioned: false, replacing: null };
    links.add(link);
    const close = () => {
      links.delete(link);
      client.destroy();
      /* Across a partition the server hears nothing: its socket stays open until the server ends the session itself. */
      if (link.partitioned && !upstream.destroyed) { orphans.add(upstream); return; }
      upstream.destroy();
    };
    client.on('data', chunk => {
      if (trigger && chunk.includes(trigger.needle)) {
        const { action, fields } = trigger;
        trigger = null;
        if (action === 'sever') return close();
        if (action === 'answer') link.replacing = { fields, pending: Buffer.alloc(0) };
        else {
          link.holding = true;
          link.partitioned = action === 'partition';
        }
      }
      upstream.write(chunk);
    });
    upstream.on('data', chunk => {
      if (link.replacing) return replace(link, chunk);
      if (link.holding) link.held.push(chunk);
      else client.write(chunk);
    });
    client.on('error', close);
    client.on('close', close);
    upstream.on('error', () => { orphans.delete(upstream); close(); });
    upstream.on('close', () => { orphans.delete(upstream); close(); });
  });
  const orphans = new Set();

  /* The server's reply to the chosen statement, up to its ReadyForQuery, is dropped; the client hears the error, then that ReadyForQuery. */
  function replace(link, chunk) {
    let buffer = Buffer.concat([link.replacing.pending, chunk]);
    while (buffer.length >= 5) {
      const length = buffer.readInt32BE(1);
      if (buffer.length < length + 1) break;
      const type = buffer.toString('latin1', 0, 1);
      const whole = buffer.subarray(0, length + 1);
      buffer = buffer.subarray(length + 1);
      if (type === 'Z') {
        const { fields } = link.replacing;
        link.replacing = null;
        link.client.write(Buffer.concat([errorResponse(fields), whole, buffer]));
        return;
      }
    }
    link.replacing.pending = buffer;
  }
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
    /* Let the server carry out the next statement containing this text, and answer the client with this error instead of the server's reply. */
    answerOn(text, fields) {
      trigger = { needle: Buffer.from(text, 'utf8'), action: 'answer', fields };
    },
    /* Stall the next connection whose outgoing bytes contain this text; when its client closes, leave the server's side open and silent. */
    partitionOn(text) {
      trigger = { needle: Buffer.from(text, 'utf8'), action: 'partition' };
    },
    /* Server-side sockets left open behind a partition. */
    get orphaned() { return orphans.size; },
    /* Connections open through the relay now. */
    get open() { return links.size; },
    async close() {
      for (const link of links) { link.client.destroy(); link.upstream.destroy(); }
      for (const upstream of orphans) upstream.destroy();
      await new Promise(resolve => server.close(() => resolve()));
    }
  });
}

module.exports = { stallingProxy };
