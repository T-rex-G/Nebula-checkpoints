'use strict';

/*
 * The native service, live on loopback: startup time, latency under load,
 * peak memory, and its refusal to listen anywhere but loopback.
 *
 *   cargo build --release --locked -p nv-control-plane
 *   node native/differential/control-plane-load.cjs WORKLOAD.json [--requests N] [--concurrency C]
 *
 * WORKLOAD.json is `{"text": …, "paths": […]}` as codeowners-bench.cjs
 * writes it. The service starts on 127.0.0.1 on a free port, is asked the
 * same evaluation N times with C requests in flight, and is stopped. Every
 * answer must be 200 with the same body. Synthetic input only.
 */

const fs = require('fs');
const http = require('http');
const net = require('net');
const path = require('path');
const { spawn, spawnSync } = require('child_process');

const ROOT = path.resolve(__dirname, '..', '..');
const BINARY = path.join(ROOT, 'target/release/nv-control-plane');

function option(name, fallback) {
  const index = process.argv.indexOf(name);
  return index > 0 && index + 1 < process.argv.length ? process.argv[index + 1] : fallback;
}

function freePort() {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.once('error', reject);
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

function request(port, method, route, body) {
  return new Promise((resolve, reject) => {
    const started = process.hrtime.bigint();
    const req = http.request({ host: '127.0.0.1', port, method, path: route, agent: false,
      headers: body ? { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) } : {} }, res => {
      const chunks = [];
      res.on('data', chunk => chunks.push(chunk));
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8'),
        micros: Number((process.hrtime.bigint() - started) / 1000n) }));
    });
    req.on('error', reject);
    if (body) req.write(body);
    req.end();
  });
}

function residentKib(pid) {
  const status = fs.readFileSync(`/proc/${pid}/status`, 'utf8');
  const field = name => Number((status.match(new RegExp(`^${name}:\\s+(\\d+)`, 'm')) || [])[1]);
  return { peak: field('VmHWM'), current: field('VmRSS') };
}

const percentile = (sorted, p) => sorted[Math.min(sorted.length - 1, Math.floor((p / 100) * sorted.length))];

async function main() {
  const workloadFile = process.argv[2];
  if (!workloadFile || !fs.existsSync(BINARY)) throw new Error('usage: control-plane-load.cjs WORKLOAD.json (after cargo build --release -p nv-control-plane)');
  const requests = Number(option('--requests', '2000'));
  const concurrency = Number(option('--concurrency', '16'));
  const workload = JSON.parse(fs.readFileSync(workloadFile, 'utf8'));
  const body = JSON.stringify({ contractVersion: 1, codeowners: workload.text, paths: workload.paths });

  const refused = spawnSync(BINARY, [], { env: { ...process.env, NV_NATIVE_LISTEN: '0.0.0.0:0' }, encoding: 'utf8', timeout: 10000 });

  const port = await freePort();
  const spawned = process.hrtime.bigint();
  const child = spawn(BINARY, [], { env: { ...process.env, NV_NATIVE_LISTEN: `127.0.0.1:${port}`, RUST_LOG: 'warn' }, stdio: ['ignore', 'ignore', 'pipe'] });
  let startupMicros = null;
  for (let attempt = 0; attempt < 2000 && startupMicros === null; attempt += 1) {
    try {
      const answer = await request(port, 'GET', '/healthz');
      if (answer.status === 200) startupMicros = Number((process.hrtime.bigint() - spawned) / 1000n);
    } catch {
      await new Promise(resolve => setTimeout(resolve, 1));
    }
  }
  const idle = residentKib(child.pid);

  const first = await request(port, 'POST', '/api/native/v1/codeowners/evaluate', body);
  const latencies = [];
  let mismatched = 0;
  let next = 0;
  const started = process.hrtime.bigint();
  await Promise.all(Array.from({ length: concurrency }, async () => {
    while (next < requests) {
      next += 1;
      const answer = await request(port, 'POST', '/api/native/v1/codeowners/evaluate', body);
      if (answer.status !== 200 || answer.body !== first.body) mismatched += 1;
      latencies.push(answer.micros);
    }
  }));
  const elapsedMs = Number((process.hrtime.bigint() - started) / 1000000n);
  const loaded = residentKib(child.pid);
  child.kill('SIGTERM');
  const exit = await new Promise(resolve => child.on('exit', (code, signal) => resolve({ code, signal })));
  latencies.sort((a, b) => a - b);
  console.log(JSON.stringify({
    workload: path.basename(workloadFile),
    requestBytes: Buffer.byteLength(body),
    firstStatus: first.status,
    requests: latencies.length,
    concurrency,
    mismatched,
    startupMicros,
    latencyMicros: { p50: percentile(latencies, 50), p95: percentile(latencies, 95), p99: percentile(latencies, 99), max: latencies[latencies.length - 1] },
    requestsPerSecond: Math.round(latencies.length / (elapsedMs / 1000)),
    residentKib: { idle: idle.current, afterLoad: loaded.current, peak: loaded.peak },
    gracefulExit: exit,
    nonLoopbackRefused: { status: refused.status, stderrTail: (refused.stderr || '').trim().split('\n').pop() }
  }, null, 2));
  if (first.status !== 200 || mismatched || refused.status === 0) process.exit(1);
}

main().catch(error => { console.error(error); process.exit(1); });
