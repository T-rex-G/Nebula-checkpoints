'use strict';

/*
 * The VPS deployment profile (deploy/vps, docs/operations/DEPLOY_VPS.md). Here: what compose.yaml may grant each
 * container, that the database and the app publish nothing, that every service is limited, that no secret is a
 * value in a committed file, and that the worker's egress rules (worker-egress.nft) hold the worker's uid and the
 * plane's port as the host has them. As root, the rules are loaded into a network namespace of the test's own and
 * shown at work: the worker reaches the plane's port and nothing else, and the other users are not matched.
 *
 * There is no YAML parser in the repository's dependencies, so compose.yaml is read by the small reader below. It
 * reads the plain block YAML the file is written in, keeps every scalar a string, and refuses anything else (anchors,
 * multi-line scalars, flow collections other than {} and [], a plain scalar holding ": "), so an edit that writes
 * the file another way fails here rather than being read wrongly.
 */
const assert = require('node:assert/strict');
const { spawnSync } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { loadTrustedProxies } = require('../apps/api/src/platform/config/config.ts');
const { USERS } = require('../scripts/genesis-host.js');
const { ENTRIES } = require('../src/config-registry');

const ROOT = path.resolve(__dirname, '..');
const DIR = path.join(ROOT, 'deploy', 'vps');
const read = name => fs.readFileSync(path.join(DIR, name), 'utf8');

function stripComment(line) {
  let quote = null;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) { if (c === quote) quote = null; continue; }
    const start = i === 0 || /\s/.test(line[i - 1]);
    if ((c === '"' || c === "'") && start) quote = c;
    else if (c === '#' && start) return line.slice(0, i);
  }
  return line;
}

function scalar(text) {
  if (text === '{}') return {};
  if (text === '[]') return [];
  if (text.startsWith('"')) return JSON.parse(text);
  if (text.startsWith("'")) {
    assert.match(text, /^'[^']*'$/, `a single-quoted scalar this reader does not read: ${text}`);
    return text.slice(1, -1);
  }
  assert(!/^[&*!|>[{%@`]/.test(text) && !/:\s/.test(text), `YAML this reader does not read: ${text}`);
  return text;
}

const KEY = /^([A-Za-z0-9_./-]+):(?:\s+(.*))?$/;
const isItem = text => text === '-' || text.startsWith('- ');

function block(lines, i, indent) {
  return isItem(lines[i].text) ? sequence(lines, i, indent) : mapping(lines, i, indent);
}

function nested(lines, i, indent) {
  if (i < lines.length && lines[i].indent > indent) return block(lines, i, lines[i].indent);
  return [null, i];
}

function mapping(lines, i, indent) {
  const out = {};
  while (i < lines.length && lines[i].indent === indent && !isItem(lines[i].text)) {
    const match = KEY.exec(lines[i].text);
    assert(match, `not a key of a mapping: ${lines[i].text}`);
    assert(!Object.hasOwn(out, match[1]), `a key given twice: ${match[1]}`);
    if (match[2] === undefined) [out[match[1]], i] = nested(lines, i + 1, indent);
    else { out[match[1]] = scalar(match[2]); i++; }
  }
  return [out, i];
}

function sequence(lines, i, indent) {
  const out = [];
  while (i < lines.length && lines[i].indent === indent && isItem(lines[i].text)) {
    const rest = lines[i].text.replace(/^-\s*/, '');
    let value;
    if (!rest) [value, i] = nested(lines, i + 1, indent);
    else if (KEY.test(rest)) {
      /* A mapping that starts on the item's own line: read it at the column its first key stands in. */
      const column = indent + lines[i].text.length - rest.length;
      lines[i] = { indent: column, text: rest };
      [value, i] = mapping(lines, i, column);
    } else { value = scalar(rest); i++; }
    out.push(value);
  }
  return [out, i];
}

function parseYaml(source) {
  const lines = [];
  for (const raw of source.split('\n')) {
    const text = stripComment(raw).trimEnd();
    if (!text.trim()) continue;
    assert(!/\t/.test(/^\s*/.exec(text)[0]), `a tab in the indentation: ${raw}`);
    lines.push({ indent: text.length - text.trimStart().length, text: text.trim() });
  }
  const [value, next] = block(lines, 0, lines[0].indent);
  assert.equal(next, lines.length, `not read from: ${lines[next] && lines[next].text}`);
  return value;
}

/* The reader reads what it should, and refuses what it does not read. */
assert.deepEqual(parseYaml('a:\n  b: "x: y"\n  c:\n    - one\n    - k: v\n      w: z\n  d: {}\n'),
  { a: { b: 'x: y', c: ['one', { k: 'v', w: 'z' }], d: {} } });
assert.deepEqual(parseYaml('a: b # a comment\n# another\nc: "d # e"\n'), { a: 'b', c: 'd # e' });
for (const refused of ['a: &x b\n', 'a: |\n  b\n', 'a: [b, c]\n', 'a: b: c\n', 'a: 1\na: 2\n', 'a:\n- b\n']) {
  assert.throws(() => parseYaml(refused), `refused: ${JSON.stringify(refused)}`);
}

const compose = parseYaml(read('compose.yaml'));
const services = compose.services;
assert.deepEqual(Object.keys(services).sort(), ['app', 'app-net', 'postgres', 'proxy']);

/* What each container may do beyond nothing: the app's host its four, the proxy its low ports, app-net its rules. */
const CAPABILITIES = { proxy: ['NET_BIND_SERVICE'], 'app-net': ['NET_ADMIN'], app: ['CHOWN', 'KILL', 'SETGID', 'SETUID'], postgres: undefined };
const bytes = text => {
  const match = /^(\d+(?:\.\d+)?)([KMG])$/.exec(text);
  assert(match, `a memory limit this test reads: ${text}`);
  return Number(match[1]) * 1024 ** ' KMG'.indexOf(match[2]);
};
let cpus = 0;
let memory = 0;
for (const [name, service] of Object.entries(services)) {
  assert(!Object.hasOwn(service, 'privileged'), `${name} names privileged`);
  for (const key of ['pid', 'ipc', 'userns_mode', 'cgroup', 'devices', 'cap_add_all', 'volumes_from']) {
    assert(!Object.hasOwn(service, key), `${name} sets ${key}`);
  }
  assert(!JSON.stringify(service).includes('docker.sock'), `${name} reaches the Docker socket`);
  assert.notEqual(service.network_mode, 'host', `${name} runs on the host's network`);
  /* Only named volumes: no path of the VPS (the Docker socket, /, /etc) is mounted into any container. */
  for (const volume of service.volumes || []) {
    const source = volume.split(':')[0];
    assert(Object.hasOwn(compose.volumes, source), `${name} mounts ${source}, which is not a named volume`);
  }
  assert.deepEqual(service.cap_drop, ['ALL'], `${name} drops every capability`);
  assert.deepEqual(service.cap_add && [...service.cap_add].sort(), CAPABILITIES[name], `${name} adds only what it needs`);
  assert(service.security_opt.includes('no-new-privileges:true'), `${name} may gain privileges`);
  assert.equal(service.read_only, 'true', `${name} has a writable root filesystem`);
  if (name !== 'proxy') assert(!service.ports && !service.expose, `${name} publishes a port`);
  const limits = service.deploy && service.deploy.resources && service.deploy.resources.limits;
  assert(limits && limits.cpus && limits.memory && limits.pids, `${name} has no cpu, memory or pids limit`);
  cpus += Number(limits.cpus);
  memory += bytes(limits.memory);
}
assert.deepEqual(services.proxy.ports, ['80:80', '443:443', '443:443/udp'], 'the proxy publishes 80 and 443 and nothing else');
/* Sized for 4 vCPU and 16 GiB with room left for the host; the app at least the 1 GiB that analysed a repository fully (NX6 13.2). */
assert(cpus <= 3.6 && memory <= 9 * 1024 ** 3, `the limits leave the host too little: ${cpus} CPUs, ${memory} bytes`);
assert(bytes(services.app.deploy.resources.limits.memory) >= 1024 ** 3, 'the app is below the measured envelope');

/* The database: PostgreSQL 17, on the internal network alone, healthy before the app starts, TLS for every client. */
assert.match(services.postgres.image, /^postgres:17(@sha256:[0-9a-f]{64})?$/);
assert.deepEqual(services.postgres.networks, ['data']);
assert.deepEqual(compose.networks.data, { internal: 'true' });
assert(services.postgres.healthcheck && services.postgres.healthcheck.test.includes('pg_isready'));
assert.deepEqual(services.postgres.volumes, ['pg_data:/var/lib/postgresql/data']);
assert(services.postgres.command.includes('ssl=on') && services.postgres.command.includes('hba_file=/etc/nv/pg_hba.conf'));
assert.deepEqual(read('pg_hba.conf').split('\n').filter(line => line && !line.startsWith('#')).map(line => line.split(/\s+/)),
  [['local', 'all', 'postgres', 'peer'], ['hostssl', 'all', 'all', 'all', 'scram-sha-256']], 'a TCP client needs TLS and a password');
assert.equal(services.app.depends_on.postgres.condition, 'service_healthy');

/* The app believes the proxy's network, and no other, about who is asking: believing none, it counted every visitor as the proxy, one stranger's flood against all. */
assert.deepEqual(loadTrustedProxies(services.app.environment.NV_TRUSTED_PROXIES, {}), compose.networks.edge.ipam.config.map(({ subnet }) => subnet));

/* The app runs in app-net's namespace, which joins both networks; the proxy reaches it there and nothing else. */
assert.equal(services.app.network_mode, 'service:app-net');
assert.deepEqual(Object.keys(services['app-net'].networks).sort(), ['data', 'edge']);
assert.deepEqual(services.proxy.networks, ['edge']);
assert.equal(services.app.depends_on['app-net'].condition, 'service_healthy', 'the worker starts only once its rules are loaded');
const environment = services.app.environment;
assert(read('Caddyfile').includes(`reverse_proxy app:${environment.PORT}\n`));
assert(services['app-net'].networks.edge.aliases.includes('app'));
/* The host hands the worker its secret in a file under /tmp, which is memory: nothing of it reaches the disk. */
assert.match(services.app.tmpfs[0], /^\/tmp:.*size=\d+m$/);
/* Each file mounted as a setting is one this release reads (src/config-registry.js), or the plane's own. */
for (const { target } of services.app.secrets.filter(secret => secret.target.startsWith('/run/secrets/env/'))) {
  const name = path.posix.basename(target);
  assert(name.startsWith('NV_NATIVE_') || ENTRIES.some(entry => entry.name === name), `the app is given ${name}, which nothing reads`);
}

/* No secret is a value in a committed file: every secret is a file under the git-ignored secrets directory. */
const SECRET = /SECRET|PASSWORD|TOKEN|PEPPER|PRIVATE_KEY|DATABASE_URL|_KEY_BASE64/;
for (const [name, service] of Object.entries(services)) {
  for (const [key, value] of Object.entries(service.environment || {})) {
    if (SECRET.test(key)) assert(key.endsWith('_FILE') && value.startsWith('/run/secrets/'), `${name} is given ${key} as a value`);
  }
}
for (const line of read('app.env.example').split('\n').filter(entry => entry && !entry.startsWith('#'))) {
  assert(!SECRET.test(line.split('=')[0]), `app.env.example names a secret: ${line}`);
}
for (const [name, secret] of Object.entries(compose.secrets)) assert(secret.file.startsWith('./secrets/'), `${name} is outside secrets/`);
const ignored = fs.readFileSync(path.join(ROOT, '.gitignore'), 'utf8').split('\n');
assert(ignored.includes('deploy/vps/secrets/') && ignored.includes('deploy/vps/app.env'), 'the secrets and app.env are git-ignored');
/* The app's image is built from the repository root, which holds the secrets, app.env and .env: its build context leaves them out. */
assert.equal(path.resolve(DIR, services.app.build.context), ROOT, 'the app is built from the repository root');
const dockerignore = fs.readFileSync(path.join(ROOT, '.dockerignore'), 'utf8').split('\n');
for (const entry of ['deploy/vps/secrets', 'deploy/vps/app.env', 'deploy/vps/.env', '**/.env', '**/.env.*', '**/*.pem', 'target', 'bin']) {
  assert(dockerignore.includes(entry), `.dockerignore leaves ${entry} in the app's build context`);
}
/* Each value the entrypoint exports is a secret file named after its variable. */
for (const entry of services.app.secrets) {
  assert.match(entry.target, /^\/run\/secrets\/(env\/[A-Z][A-Z0-9_]*|github\/[a-z.-]+|scan\/secret-key)$/, `${entry.source} lands outside env/, github/ and scan/secret-key`);
}
assert.deepEqual(services.app.entrypoint, ['/bin/sh', '/etc/nv/app-entrypoint.sh']);
/*
 * The entrypoint itself, with its directory, the owner it asks for and the host it starts put in its place: a value is
 * exported from a file only its owner may open, an empty file is left out, and a file open to anybody else, by its mode
 * or by its owner, stops the start without its value being written anywhere.
 */
{
  const secrets = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-entrypoint-'));
  const script = read('app-entrypoint.sh');
  const enter = owner => {
    const placed = script.replace('/run/secrets/env/*', `${secrets}/*`).replace('! -user root', `! -user ${owner}`).replace('exec node scripts/genesis-host.js', 'exec env');
    assert(placed.includes(secrets) && placed.includes(`! -user ${owner} `) && placed.endsWith('exec env\n'), 'the entrypoint is no longer as this test places it');
    return spawnSync('/bin/sh', ['-c', placed], { encoding: 'utf8', env: { PATH: process.env.PATH } });
  };
  try {
    fs.writeFileSync(path.join(secrets, 'NV_FIXTURE'), 'fixture-value', { mode: 0o600 });
    fs.writeFileSync(path.join(secrets, 'NV_EMPTY'), '', { mode: 0o644 });
    const started = enter(process.getuid());
    assert.equal(started.status, 0, started.stderr);
    assert.match(started.stdout, /^NV_FIXTURE=fixture-value$/m);
    assert(!started.stdout.includes('NV_EMPTY'));
    const refusal = result => {
      assert.equal(result.status, 1);
      assert.match(result.stderr, /NV_FIXTURE may be opened by others than root/);
      assert(!`${result.stdout}${result.stderr}`.includes('fixture-value'));
    };
    refusal(enter(process.getuid() + 1));
    for (const mode of [0o640, 0o604, 0o620]) {
      fs.chmodSync(path.join(secrets, 'NV_FIXTURE'), mode);
      refusal(enter(process.getuid()));
    }
  } finally {
    fs.rmSync(secrets, { recursive: true, force: true });
  }
}

/*
 * The backup (nv-backup.sh), with a docker and an age of this test's own on PATH: a dump and an encryption that both end
 * well leave one file, its owner's alone, under its own name; either one failing leaves nothing under any name, and says so.
 */
{
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'nv-backup-'));
  const program = (name, text) => fs.writeFileSync(path.join(home, name), `#!/bin/sh\n${text}\n`, { mode: 0o755 });
  const kept = path.join(home, 'kept');
  fs.mkdirSync(kept);
  const back = (docker, age, ...database) => {
    program('docker', docker);
    program('age', age);
    return spawnSync('bash', [path.join(DIR, 'nv-backup.sh'), home, kept, path.join(home, 'recipients'), ...database], { encoding: 'utf8', env: { PATH: `${home}:${process.env.PATH}` } });
  };
  try {
    for (const [docker, age] of [['printf half; exit 1', 'cat'], ['printf dump', 'cat > /dev/null; exit 1'], ['printf half; kill -9 $$', 'cat']]) {
      assert.notEqual(back(docker, age).status, 0);
      assert.deepEqual(fs.readdirSync(kept), [], 'a run that failed leaves no backup');
    }
    const whole = back('[ "$1 $2 $3 $4" = "compose exec -T postgres" ] && printf dump', '[ "$1" = -R ] && printf "sealed " && cat');
    assert.equal(whole.status, 0, whole.stderr);
    const [name] = fs.readdirSync(kept);
    assert.match(name, /^nv-\d{8}T\d{6}Z\.dump\.age$/);
    assert.deepEqual([fs.readdirSync(kept).length, fs.readFileSync(path.join(kept, name), 'utf8'), fs.statSync(path.join(kept, name)).mode & 0o777], [1, 'sealed dump', 0o600]);
    assert.match(whole.stdout, new RegExp(`${name} of nebulavisory, 11 bytes, sha256 [0-9a-f]{64}\\n$`));
    /* Another database is dumped when it is named, and the line says which; what a killed run left a day ago is gone, and a run's under way is not. */
    const [old, young] = ['20260101T000000Z', '20260102T000000Z'].map(stamp => path.join(kept, `nv-${stamp}.dump.age.partial`));
    for (const file of [old, young]) fs.writeFileSync(file, 'half');
    fs.utimesSync(old, new Date(Date.now() - 2 * 86_400_000), new Date(Date.now() - 2 * 86_400_000));
    fs.unlinkSync(path.join(kept, name));
    const moved = back('for one; do last=$one; done; printf %s "$last"', '[ "$1" = -R ] && cat', 'nebulavisory_back');
    assert.match(moved.stdout, /\.dump\.age of nebulavisory_back, 17 bytes, /, moved.stderr);
    assert.deepEqual([fs.existsSync(old), fs.existsSync(young)], [false, true]);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

/* The worker's rules hold the host's uid and port, and end by refusing whatever the one accept did not let through; and the host starts no worker without them. */
assert.equal(environment.NV_HOST_REQUIRE_WORKER_EGRESS, '1');
/* What waits for the owner's approval is on in no committed file: the keyed credential pass (ADR-120), the advisory lookups (ADR-114), an advisory feed (ADR-125), the builders that are trusted (ADR-127). Its key may lie ready. */
for (const name of ['NV_SCAN_SECRET_KEY_FILE', 'NV_DEPENDENCY_LOOKUPS', 'NV_ADVISORY_FEED_FILE', 'NV_PROVENANCE_TRUST_FILE']) {
  assert.equal(environment[name], undefined, `${name} waits for the owner's approval`);
  assert(!new RegExp(`^${name}=`, 'm').test(read('app.env.example')), `and app.env.example does not set ${name}`);
}
const rules = read('worker-egress.nft');
const uids = [...rules.matchAll(/meta skuid (\d+)/g)].map(match => Number(match[1]));
assert(uids.length === 2 && uids.every(uid => uid === USERS.worker), `the rules name the worker as ${uids}, the host as ${USERS.worker}`);
assert.equal(/ip daddr 127\.0\.0\.1 tcp dport (\d+) accept/.exec(rules)[1], environment.NV_HOST_PLANE_PORT, 'the rules allow the plane\'s port');
assert.match(rules, /accept\n\s+meta skuid \d+ counter reject\n\s+\}/);

/*
 * The public site prober (ADR-121) is in no deployment: the image neither builds nor copies it, and no committed file
 * here switches it on. Its rules hold the host's uid, refuse what they do not accept, and refuse the ranges the prober
 * itself refuses, first and last address of each.
 */
{
  const probing = /nv-site-probe|site-probe-egress|NV_SITE_PROBE=public|NV_SITE_PROBE: *["']?public/;
  const image = fs.readFileSync(path.join(DIR, '..', 'genesis', 'Dockerfile'), 'utf8');
  assert.match(image, /cargo build --locked --release -p nv-control-plane --bin nv-control-plane$/m, 'one program is built');
  /* And one is taken, with the digest of its sources: a build of the whole workspace, copied as a directory, would bring the prober without naming it. */
  assert.deepEqual(image.match(/^COPY --from=native .*$/gm), ['COPY --from=native /build/target/release/nv-control-plane /app/bin/nv-control-plane',
    'COPY --from=native /build/plane.sources /app/bin/nv-control-plane.sources']);
  for (const [name, text] of [['Dockerfile', image], ...['compose.yaml', 'app-entrypoint.sh', 'app.env.example'].map(file => [file, read(file)])]) {
    assert(!probing.test(text), `${name} has nothing of the prober`);
  }
  const egress = read('site-probe-egress.nft').replace(/^\s*#.*$/gm, '');
  const users = [...egress.matchAll(/meta skuid (\d+)/g)].map(match => Number(match[1]));
  assert(users.length === 5 && users.every(uid => uid === USERS.prober), `the rules name the prober as ${users}`);
  assert.match(egress, /accept\n\s+meta skuid \d+ counter reject\n\s+\}/);
  const source = fs.readFileSync(path.join(DIR, '..', '..', 'native', 'crates', 'nv-authority', 'src', 'address.rs'), 'utf8');
  const list = name => new RegExp(`pub const ${name}[^=]*= \\[\\n([\\s\\S]*?)\\n\\];`).exec(source)[1];
  const v4 = [...list('REFUSED_V4').matchAll(/\(v4\(([^)]+)\), v4\(([^)]+)\)\)/g)].map(match => match.slice(1).map(part => part.replaceAll(', ', '.')).join('-'));
  const hex = part => part.split(', ').map(piece => Number(piece));
  const groups = parts => { const [address] = new URL(`http://[${parts.map(part => part.toString(16)).join(':')}]`).host.slice(1).split(']'); return address; };
  const v6 = [...list('REFUSED_V6').matchAll(/\(v6\(([^)]+)\), end\(([^)]+)\)\)/g)]
    .map(([, first, last]) => `${groups([...hex(first), 0, 0, 0, 0, 0])}-${groups([...hex(last), ...Array(5).fill(0xffff)])}`);
  const held = set => new RegExp(`set ${set} \\{[^=]*= \\{([^}]*)\\}`).exec(egress)[1].split(',').map(range => range.trim());
  assert.deepEqual([v4.length, v6.length], [15, 4]);
  assert.deepEqual(held('refused_v4'), v4);
  assert.deepEqual(held('refused_v6'), v6);
}

/* compose.yaml as Docker Compose reads it, where the client is installed (it needs no daemon). */
const docker = spawnSync('docker', ['compose', '-f', path.join(DIR, 'compose.yaml'), 'config', '-q'], { encoding: 'utf8' });
if (docker.error || /not a docker command|unknown command/i.test(docker.stderr)) {
  console.log('vps deployment: Docker Compose is not installed, so its own reading of compose.yaml is skipped');
} else {
  assert.equal(docker.status, 0, docker.stderr);
}

/*
 * The rules at work, in a network namespace of this test's own (unshare -n), so nothing of this machine's firewall
 * is touched. Runs as root, inside the namespace: brings loopback up, loads the rules, listens on the plane's port
 * and the server's, and connects from each user.
 */
function insideNamespace() {
  const { execFileSync, spawn, spawnSync: run } = require('node:child_process');
  const net = require('node:net');
  const [rulesFile, planePort, serverPort, worker, server, plane] = process.argv.slice(1);
  const up = run('perl', ['-e', 'use Socket; socket(S, PF_INET, SOCK_DGRAM, 0) or die; my $r = pack("Z16s", "lo", 0x41); ioctl(S, 0x8914, $r) or die "lo: $!"']);
  if (up.status !== 0) throw new Error(`loopback: ${up.stderr}`);
  execFileSync('nft', ['-f', rulesFile]);
  const listen = port => new Promise(resolve => { const s = net.createServer(c => c.end()).listen(Number(port), '0.0.0.0', () => resolve(s)); });
  /* bash's /dev/tcp connects as the given user; this node may sit where that user cannot run it. */
  const reach = (uid, host, port) => new Promise(resolve => {
    spawn('bash', ['-c', `exec 3<>/dev/tcp/${host}/${port}`], { uid: Number(uid), gid: Number(uid), timeout: 5000 }).on('exit', code => resolve(code === 0));
  });
  (async () => {
    const listening = [await listen(planePort), await listen(serverPort)];
    const seen = {
      workerToPlane: await reach(worker, '127.0.0.1', planePort),
      workerToServer: await reach(worker, '127.0.0.1', serverPort),
      workerToAnotherLoopbackAddress: await reach(worker, '127.0.0.2', planePort),
      serverToServer: await reach(server, '127.0.0.1', serverPort),
      planeToServer: await reach(plane, '127.0.0.1', serverPort)
    };
    for (const s of listening) s.close();
    console.log(JSON.stringify(seen));
  })();
}

const tools = ['nft', 'unshare', 'perl', 'bash'].every(tool => spawnSync('sh', ['-c', `command -v ${tool}`]).status === 0);
if (process.getuid() !== 0 || !tools) {
  console.log('vps deployment: the worker egress rules need root, nft, unshare, perl and bash to run, and are skipped');
} else {
  const run = spawnSync('unshare', ['-n', process.execPath, '-e', `(${insideNamespace})()`, path.join(DIR, 'worker-egress.nft'),
    environment.NV_HOST_PLANE_PORT, environment.PORT, String(USERS.worker), String(USERS.server), String(USERS.plane)], { encoding: 'utf8', timeout: 60_000 });
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(JSON.parse(run.stdout.trim().split('\n').pop()), {
    workerToPlane: true,
    workerToServer: false,
    workerToAnotherLoopbackAddress: false,
    serverToServer: true,
    planeToServer: true
  }, 'the worker reaches the plane\'s port and nothing else; the others are not matched');
}

console.log('vps deployment tests passed');
