'use strict';

/*
 * The public site prober (native/apps/nv-site-probe, ADR-121) as it is built, under the kernel rules written for it
 * (deploy/vps/site-probe-egress.nft), with a resolver and sites of this test's own at public addresses, all in a
 * network namespace that has loopback and nothing else: no packet can leave the machine.
 *
 *   - it reads an approved site over DNS and HTTPS, by the site's own name, with the certificate verified;
 *   - a name that leads to a metadata, private or loopback address is refused by the prober itself: the kernel, which would
 *     refuse it too, counts no packet it had to;
 *   - it answers only who has its secret, and only for what the approval names;
 *   - it does not start without each of its settings, an approval it accepts, or a secret of the least length;
 *   - its user may reach the resolver's port and public addresses' port 443, and nothing else on the machine, the
 *     plane's port and the database's included, all of which another user reaches.
 *
 * It needs root (its own, or sudo without a password), nft, unshare, perl, bash and openssl, and the built prober. Naming
 * the prober in NV_SITE_PROBE_BINARY asks for the run, as the native job of CI does: what is missing is then a failure.
 * Unasked, it takes the one in the workspace's target directory, and where something is missing it says so and is skipped.
 * The same reads are held without any of those by the crate's own tests, against a lab on loopback.
 */
const assert = require('node:assert/strict');
const { execFileSync, spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { USERS } = require('../scripts/genesis-host.js');

const ROOT = path.join(__dirname, '..');
const target = process.env.CARGO_TARGET_DIR || path.join(ROOT, 'target');
const asked = process.env.NV_SITE_PROBE_BINARY;
const binary = (asked ? [path.resolve(ROOT, asked)] : ['debug', 'release'].map(kind => path.join(target, kind, 'nv-site-probe'))).find(file => fs.existsSync(file));
const tools = ['nft', 'unshare', 'perl', 'bash', 'openssl'].every(tool => spawnSync('sh', ['-c', `command -v ${tool}`]).status === 0);

/* Runs as root in the namespace: `home` holds the certificates, the approval, the secret and the prober. */
function insideNamespace() {
  const { execFileSync: run, spawn } = require('node:child_process');
  const crypto = require('node:crypto');
  const files = require('node:fs');
  const http = require('node:http');
  const tcp = require('node:net');
  const { join } = require('node:path');
  const tls = require('node:tls');
  const [home, rules, prober, plane] = process.argv.slice(1);
  const SITE = '93.184.216.34';
  const RESOLVER = '9.9.9.9';
  const zone = { 'www.shop.com': SITE, 'metadata.shop.com': '169.254.169.254', 'inside.shop.com': '10.0.0.5', 'here.shop.com': '127.0.0.1' };

  /* Loopback up, and the addresses above on it. */
  run('perl', ['-e', `use Socket; socket(S, PF_INET, SOCK_DGRAM, 0) or die; my $n = 0;
    my $up = pack("Z16s", "lo", 0x41); ioctl(S, 0x8914, $up) or die "up: $!";
    for my $at (@ARGV) { my $add = pack("Z16 S n a4 x8", "lo:" . ++$n, AF_INET, 0, inet_aton($at)); ioctl(S, 0x8916, $add) or die "$at: $!" }`,
  SITE, RESOLVER, '169.254.169.254', '10.0.0.5']);
  run('nft', ['-D', `nv_site_resolver=${RESOLVER}`, '-f', rules]);

  const words = text => Buffer.concat([...text.split('.').map(label => Buffer.concat([Buffer.from([label.length]), Buffer.from(label)])), Buffer.from([0])]);
  const answer = question => {
    const end = question.indexOf(0, 12) + 5;
    const kind = question.readUInt16BE(end - 4);
    const name = [];
    for (let at = 12; question[at]; at += question[at] + 1) name.push(question.toString('latin1', at + 1, at + 1 + question[at]));
    const host = name.join('.');
    const data = kind === 1 && zone[host] ? Buffer.from(zone[host].split('.').map(Number))
      : kind === 16 && host === '_nebulavisory-challenge.www.shop.com' ? Buffer.concat([Buffer.from([5]), Buffer.from('token')]) : null;
    const head = Buffer.from(question.subarray(0, 12));
    head.writeUInt16BE(0x8180, 2);
    head.writeUInt16BE(data ? 1 : 0, 6);
    const record = data ? Buffer.concat([words(host), Buffer.from([0, kind, 0, 1, 0, 0, 0, 60, 0, data.length]), data]) : Buffer.alloc(0);
    const message = Buffer.concat([head, question.subarray(12, end), record]);
    return Buffer.concat([Buffer.from([message.length >> 8, message.length & 255]), message]);
  };
  const listen = (server, port, address) => new Promise(resolve => server.listen(port, address, () => resolve(server)));
  /* What the prober's user may not reach: each listens, so a connection refused is the kernel's rules at work. */
  const inside = { sitesOtherPort: [SITE, 80], metadata: ['169.254.169.254', 443], private: ['10.0.0.5', 443], database: ['10.0.0.5', 5432], here: ['127.0.0.1', 443], plane: ['127.0.0.1', 7810] };
  /* The packets the rules refused the prober's user so far. */
  const refusedPackets = () => Number(/packets (\d+)/.exec(run('nft', ['list', 'table', 'inet', 'nv_site_probe_egress'], { encoding: 'utf8' }))[1]);
  const reach = (uid, host, port) => new Promise(resolve => {
    spawn('bash', ['-c', `exec 3<>/dev/tcp/${host}/${port}`], { uid, gid: uid, timeout: 5000, stdio: 'ignore' }).on('exit', code => resolve(code === 0));
  });
  /* As nv_authority::public_read::seal makes it: both ends must agree with this one, written from its words alone. */
  const sealed = (secret, what, nonce, body) => {
    const mac = crypto.createHmac('sha256', secret).update(`${what}\n${nonce}\n`).update(body).digest();
    return crypto.createHash('sha256').update(mac).digest('hex');
  };
  const ask = (body, secret = files.readFileSync(join(home, 'secret'), 'utf8')) => new Promise((resolve, reject) => {
    const nonce = crypto.randomBytes(32).toString('base64url');
    const sent = JSON.stringify(body);
    const headers = { 'x-nv-site-probe': `${nonce}.${sealed(secret, 'ask', nonce, sent)}` };
    const request = http.request({ host: '127.0.0.1', port: 7820, path: '/v1/read', method: 'POST', headers }, response => {
      let text = '';
      response.on('data', part => { text += part; }).on('end', () => {
        if (response.statusCode === 200) assert.equal(response.headers['x-nv-site-probe'], sealed(secret, 'answer', nonce, text), 'its answer is sealed for this ask');
        resolve([response.statusCode, text && JSON.parse(text)]);
      });
    });
    request.on('error', reject).end(sent);
  });

  (async () => {
    const requests = [];
    await listen(tcp.createServer(socket => socket.once('data', chunk => socket.end(answer(chunk.subarray(2))))), 53, RESOLVER);
    await listen(tls.createServer({ key: files.readFileSync(join(home, 'site.key')), cert: files.readFileSync(join(home, 'site.pem')) }, socket => {
      socket.on('error', () => {}).once('data', chunk => {
        requests.push(chunk.toString().split('\r\n')[0]);
        socket.end('HTTP/1.1 200 OK\r\nstrict-transport-security: max-age=1\r\ncontent-length: 0\r\nconnection: close\r\n\r\n');
      });
    }).on('tlsClientError', () => {}), 443, SITE);
    for (const [address, port] of Object.values(inside)) await listen(tcp.createServer(socket => socket.end()), port, address);

    const settings = {
      NV_SITE_PUBLIC_PORT: '7820', NV_SITE_RESOLVER: RESOLVER, NV_SITE_PUBLIC_SECRET_FILE: join(home, 'secret'),
      NV_SITE_PUBLIC_APPROVAL_FILE: join(home, 'approval.json'), SSL_CERT_FILE: join(home, 'lab.pem')
    };
    const start = env => spawn(join(home, 'nv-site-probe'), [], { uid: prober, gid: prober, stdio: ['ignore', 'pipe', 'inherit'], env });
    /* How each start without what it needs ends: its code, or null for one that had to be stopped. */
    const startsWithout = {};
    for (const [what, value] of [
      ...['NV_SITE_PUBLIC_PORT', 'NV_SITE_RESOLVER', 'NV_SITE_PUBLIC_SECRET_FILE', 'NV_SITE_PUBLIC_APPROVAL_FILE'].map(name => [name, undefined]),
      ['NV_SITE_PUBLIC_PORT', '0'], ['NV_SITE_RESOLVER', 'dns.example'], ['NV_SITE_RESOLVER', '2620:fe::fe'],
      ['NV_SITE_PUBLIC_SECRET_FILE', join(home, 'short')], ['NV_SITE_PUBLIC_APPROVAL_FILE', join(home, 'refused.json')], ['SSL_CERT_FILE', join(home, 'short')]
    ]) {
      const { [what]: _without, ...rest } = settings;
      const child = start(value === undefined ? rest : { ...rest, [what]: value });
      child.stdout.resume();
      const late = setTimeout(() => child.kill('SIGKILL'), 5000);
      startsWithout[`${what}=${value === undefined ? '' : value.split('/').pop()}`] = await new Promise(resolve => child.on('exit', resolve));
      clearTimeout(late);
    }
    const child = start(settings);
    await new Promise((resolve, reject) => {
      child.stdout.on('data', chunk => { if (String(chunk).includes('listening')) resolve(); });
      child.on('exit', code => reject(new Error(`the prober ended: ${code}`)));
    });
    const seen = {
      page: await ask({ host: 'www.shop.com', read: 'page' }),
      certificate: await ask({ host: 'www.shop.com', read: 'certificate' }),
      challenge: await ask({ host: 'www.shop.com', read: 'dns_challenge' }),
      metadata: await ask({ host: 'metadata.shop.com', read: 'page' }),
      inside: await ask({ host: 'inside.shop.com', read: 'certificate' }),
      here: await ask({ host: 'here.shop.com', read: 'page' }),
      unapproved: await ask({ host: 'other.shop.com', read: 'page' }),
      stranger: await ask({ host: 'www.shop.com', read: 'page' }, 'not-the-secret-of-this-lab-at-all'),
      requests: [...requests],
      startsWithout,
      refusedByTheKernel: refusedPackets()
    };
    const reaches = async (user, places) => {
      const found = {};
      for (const [name, [address, port]] of Object.entries(places)) found[name] = await reach(user, address, port);
      return found;
    };
    seen.proberReaches = await reaches(prober, { resolver: [RESOLVER, 53], site: [SITE, 443], ...inside });
    seen.refusedThen = refusedPackets();
    seen.planeReaches = await reaches(plane, { ...inside, prober: ['127.0.0.1', 7820] });
    child.removeAllListeners('exit').on('exit', code => { console.log(JSON.stringify({ ...seen, stopped: code })); process.exit(0); });
    child.kill('SIGTERM');
  })().catch(error => { console.error(error); process.exit(1); });
}

const root = process.getuid() === 0;
assert(!asked || (tools && binary), `NV_SITE_PROBE_BINARY asks for the namespace run, and ${binary ? 'a tool it needs' : asked} is not here`);
if (!(root || asked) || !tools || !binary) {
  console.log('site prober: the namespace run needs root, nft, unshare, perl, bash, openssl and the built nv-site-probe, and is skipped');
} else {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-site-probe-ns-'));
  try {
    fs.chmodSync(home, 0o755);
    const openssl = line => execFileSync('openssl', line.split(' '), { cwd: home, stdio: 'pipe' });
    openssl('ecparam -name prime256v1 -genkey -noout -out lab.key');
    openssl('req -x509 -new -key lab.key -days 2 -subj /CN=Lab -out lab.pem');
    openssl('ecparam -name prime256v1 -genkey -noout -out site.key');
    openssl('req -new -key site.key -subj /CN=www.shop.com -out site.csr');
    fs.writeFileSync(path.join(home, 'names'), 'subjectAltName=DNS:www.shop.com');
    openssl('x509 -req -in site.csr -CA lab.pem -CAkey lab.key -set_serial 7 -days 2 -extfile names -out site.pem');
    const day = 86_400_000;
    const at = shift => new Date(Date.now() + shift).toISOString();
    fs.writeFileSync(path.join(home, 'approval.json'), JSON.stringify({
      version: 1, origin: 'https://genesis.nebulavisory.com', targets: ['www.shop.com', 'metadata.shop.com', 'inside.shop.com', 'here.shop.com'],
      purposes: ['control_proof', 'tls_certificate', 'security_headers'], notBefore: at(-day), notAfter: at(day), dailyReads: 20,
      approvedBy: 'This test', reference: 'a lab with no way out'
    }));
    fs.writeFileSync(path.join(home, 'refused.json'), '{"version":1}');
    fs.writeFileSync(path.join(home, 'short'), 'a-secret-of-less-than-32');
    fs.writeFileSync(path.join(home, 'secret'), 'a-secret-of-this-lab-of-32-letters');
    fs.copyFileSync(binary, path.join(home, 'nv-site-probe'));
    fs.chmodSync(path.join(home, 'nv-site-probe'), 0o755);

    /* A process of root's is not this user's to stop, so through sudo the limit is kept by a program of root's. */
    const [command, ...first] = [...(root ? [] : ['sudo', '-n', 'timeout', '50']), 'unshare', '-n', process.execPath];
    const run = spawnSync(command, [...first, '-e', `const [prober, plane] = [${USERS.prober}, ${USERS.plane}]; process.argv.push(prober, plane); (${insideNamespace})()`,
      home, path.join(ROOT, 'deploy', 'vps', 'site-probe-egress.nft')], { encoding: 'utf8', timeout: 60_000 });
    assert.equal(run.status, 0, `${run.stderr}\n${run.stdout}`);
    const seen = JSON.parse(run.stdout.trim().split('\n').pop());
    assert.deepEqual(seen.page, [200, { page: { status: 200, headers: [['strict-transport-security', 'max-age=1']], body: null } }]);
    assert.equal(seen.certificate[1].certificate.names[0], 'www.shop.com');
    assert.deepEqual(seen.challenge, [200, { records: [[...Buffer.from('token')]] }]);
    for (const refused of ['metadata', 'inside', 'here']) assert.deepEqual(seen[refused], [200, { unavailable: 'refused_address' }], refused);
    assert.deepEqual(seen.unapproved, [200, { unavailable: 'not_approved' }]);
    assert.deepEqual(seen.stranger, [401, '']);
    assert.deepEqual(seen.requests, ['GET / HTTP/1.1'], 'one page was asked for, and the certificate without a request');
    assert.equal(seen.refusedByTheKernel, 0, 'the prober tried nothing the kernel had to refuse: it judged each address itself');
    for (const [without, code] of Object.entries(seen.startsWithout)) assert.equal(code, 1, `the prober does not start: ${without}`);
    assert.equal(Object.keys(seen.startsWithout).length, 10);
    const inside = answered => ({ sitesOtherPort: answered, metadata: answered, private: answered, database: answered, here: answered, plane: answered });
    assert.deepEqual(seen.proberReaches, { resolver: true, site: true, ...inside(false) });
    assert(seen.refusedThen >= 6, `and the kernel counts what it refuses (${seen.refusedThen})`);
    assert.deepEqual(seen.planeReaches, { ...inside(true), prober: true }, 'another user reaches each of them, and the plane is answered');
    assert.equal(seen.stopped, 0, 'asked to stop, it ends as it should');
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

console.log('site prober namespace tests passed');
