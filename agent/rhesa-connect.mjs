#!/usr/bin/env node
// Rhesa agent setup, v4 (https://rhesa.app/agents.md). Connects a coding agent on this computer (a Mac, or Linux:
// a server, a VM, a container) to one Rhesa product, once a person signed in to Rhesa approves it. The token goes into
// one store and nowhere else: the macOS Keychain on a Mac; on Linux the Secret Service, or with no keyring a file of
// its own (600, in a 700 folder), as the runner keeps its pairing. Never the repo, never this script's output. Node 18
// or later, no dependencies.
//
//   start --client claude-code|cursor|codex|other [--again]
//                                                  ask Rhesa for a code; prints the code and the link to open. A
//                                                  folder already set up for this client, whose token Rhesa takes,
//                                                  prints `setup: done` instead (--again asks for a code anyway)
//   wait                                           wait for the person to approve; then store and configure
//   finish                                         wait, then check, and for Claude Code install Rhesa's plugin and
//                                                  start pairing this computer with its checked runner (or say what
//                                                  it takes); once connected, run again it does what comes after the
//                                                  approval again
//   bind                                           Claude Code: once this computer is paired, allow this folder for
//                                                  this product, check this session in and take the test note (its
//                                                  tools still load only when a session starts)
//   pair                                           for any client: pair this computer with agents.md's checked
//                                                  download, started here where a browser opens (or say what it takes)
//   allow                                          once this computer is paired, allow this folder for this
//                                                  product with the installed runner (checked); never over a folder
//                                                  allowed for another product
//   check                                          call Rhesa the way the agent will, and say what Part 2 needs
//   forget                                         take this folder's token out of its store and its client
//   headers <account>                              for Claude Code's headersHelper: the Authorization header
//   proxy [--folder <path>]                        for Cursor and Codex: a local MCP server for that folder's product
//
// Each connection is one folder, one product and one token, as the person approved it. Nothing here lets a token
// answer for a folder it wasn't set up in.
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fchmodSync,
  constants as fsc,
  fstatSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir, hostname, tmpdir, userInfo } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

// Each setting under either name, Rhesa's or Merle's as it was until 28 Nov 2026: one set both ways that disagrees stops
// here, before anything is read, so a harness's MERLE_* never loses to a RHESA_* left in the shell.
for (const k of Object.keys(process.env)) {
  const old = process.env[`MERLE_${k.slice(6)}`];
  if (k.startsWith('RHESA_') && old !== undefined && old !== process.env[k]) {
    process.stderr.write(`${k} and MERLE_${k.slice(6)} disagree. Set one of them.\n`);
    process.exit(1);
  }
}

// fetch and the rest need Node 18: said plainly, before anything is read or written.
if (Number(process.versions.node.split('.')[0]) < 18) {
  process.stderr.write('This setup needs Node 18 or later.\n');
  process.exit(1);
}

const VERSION = 4;
const SERVER = 'https://app.rhesa.app';
const SERVICE = 'merle-mcp';
const CLIENTS = ['claude-code', 'cursor', 'codex', 'other'];
const MAC = process.platform === 'darwin';
/**
 * The runner's folder (rhesa-runner.mjs placesOf): a Mac's ~/Library/Application Support/Rhesa; anywhere else
 * ~/.local/state/rhesa, fixed, never $XDG_STATE_HOME. This script's own files go in its agent folder.
 */
const STATE = MAC
  ? join(homedir(), 'Library', 'Application Support', 'Rhesa')
  : join(homedir(), '.local', 'state', 'rhesa');
const HOME = join(STATE, 'agent');
const SCRIPT = fileURLToPath(import.meta.url);
const PID = /^[a-z0-9-]{2,40}$/;
/** A connection's Keychain account: the product, then the setup that made it, so two never share a token. */
const ACCOUNT = /^[a-z0-9-]{2,40}\.l-[a-f0-9]{16}$/;
const TOKEN = /^merle_[a-z0-9-]{2,40}_[a-f0-9]{64}$/;

const [cmd, ...rest] = process.argv.slice(2);
const flag = (name) => {
  const i = rest.indexOf(`--${name}`);
  return i >= 0 ? rest[i + 1] : undefined;
};
const say = (line) => process.stdout.write(`${line}\n`);
const fail = (line) => {
  process.stderr.write(`${line}\n`);
  process.exit(1);
};
const run = (file, args, opts = {}) =>
  execFileSync(file, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], ...opts }).trim();
const tryRun = (file, args, opts) => {
  try {
    return run(file, args, opts);
  } catch {
    return null;
  }
};

/**
 * Run from Rhesa's own checkout (its tests, its e2e), never as the published file: only then does --server take this
 * computer's own address. The file people download lives in Rhesa's folder, so it takes Rhesa's address alone.
 */
// Its place in the checkout, said in parts: the plugin carries this file too, and names none of the repo's folders.
const CHECKOUT =
  SCRIPT.endsWith(`/${['apps', 'owner', 'public', 'agents', 'rhesa-connect.mjs'].join('/')}`) &&
  existsSync(join(dirname(SCRIPT), '..', '..', 'package.json'));
const real = (p) => {
  try {
    return realpathSync(p);
  } catch {
    return resolve(p);
  }
};
/**
 * Rhesa's own tests: the checkout's script, with a home folder inside the system's temporary folder, as the tests and
 * the e2e make one. Only then is this computer's Rhesa taken, so a run of it can never touch the person's own
 * ~/.claude.json or Keychain.
 */
const TESTING = CHECKOUT && `${real(homedir())}/`.startsWith(`${real(tmpdir())}/`);
const LOCAL_SERVER = /^http:\/\/(?:localhost|127\.0\.0\.1)(?::[0-9]{1,5})?$/i;
/** Whether an address is one this script talks to: Rhesa's own, or this computer's while testing. */
const serverOk = (s) =>
  typeof s === 'string' && (s === SERVER || (TESTING && LOCAL_SERVER.test(s) && plainServer(s)));
/** Only Rhesa's own address. Never one a report, a page, a sentence or the agent's command line named. */
function serverOf(raw) {
  const s = raw ?? SERVER;
  if (!serverOk(s)) fail(`--server takes only ${SERVER}.`);
  return new URL(s).origin;
}
/**
 * An origin and nothing else: https, a host of letters, digits, dots and hyphens, and an optional port; http only for
 * this computer. No path, user, query or any character a shell would read, so it is safe inside the helper's command.
 */
const plainServer = (s) =>
  typeof s === 'string' &&
  /^(?:https:\/\/[a-z0-9.-]+|http:\/\/(?:localhost|127\.0\.0\.1))(?::[0-9]{1,5})?$/i.test(s);
/** One word for a POSIX shell, whatever it holds: single quotes, and each single quote inside closed and escaped. */
const sh = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;

const readJson = (file, fallback) => {
  try {
    return JSON.parse(readFileSync(file, 'utf8'));
  } catch {
    return fallback;
  }
};
/** Only the person can read it: the folder is 700, the file 600. */
function writePrivate(file, data) {
  mkdirSync(HOME, { recursive: true, mode: 0o700 });
  chmodSync(HOME, 0o700);
  // A new file beside it, renamed over: never written through a link left at its name.
  const tmp = `${file}.${process.pid}.tmp`;
  rmSync(tmp, { force: true });
  writeFileSync(tmp, `${JSON.stringify(data, null, 2)}\n`, { mode: 0o600, flag: 'wx' });
  renameSync(tmp, file);
}
/**
 * One of this script's own files (a connection, a waiting setup), read only when it is this user's, a plain file
 * reached without a link (O_NOFOLLOW, checked on the opened file) and open to nobody else; null when it isn't there.
 * Anything else throws and says why: those files say which token answers for a folder.
 */
function readOwn(file) {
  let fd;
  try {
    fd = openSync(file, fsc.O_RDONLY | fsc.O_NOFOLLOW | fsc.O_NONBLOCK);
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    if (err?.code === 'ELOOP' || err?.code === 'EMLINK')
      throw Error(`${basename(file)} is a link, not this script’s file`);
    throw err;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw Error(`${basename(file)} isn’t a file`);
    if (typeof process.getuid === 'function' && st.uid !== process.getuid())
      throw Error(`${basename(file)} belongs to another user`);
    if (st.mode & 0o077)
      throw Error(`${basename(file)} is open to others (mode ${(st.mode & 0o777).toString(8)})`);
    return JSON.parse(readFileSync(fd, 'utf8'));
  } finally {
    closeSync(fd);
  }
}
/** readOwn, with nothing for a file that can't be trusted: for lists where one bad file mustn't stop the rest. */
const readOwnOrNull = (file) => {
  try {
    return readOwn(file);
  } catch {
    return null;
  }
};

// Where a token is kept. Its connection file names the store (`store`, never the token); one from before stores were
// named is the Keychain's. Each tool gets the token on its stdin, so it never sits in a command line others can list.
const STORES = ['secret-service', 'file'];
/** Whether a command is on PATH: only to pick a store, never to run what it finds. */
const onPath = (cmd) =>
  (process.env.PATH ?? '').split(':').some((d) => {
    try {
      return !!d && statSync(join(d, cmd)).isFile();
    } catch {
      return false;
    }
  });
/**
 * The store a new connection uses: a Mac's Keychain; on Linux the person's MERLE_RUNNER_SECRETS (the runner's own
 * setting), else the Secret Service where there is one to talk to (`secret-tool` and a session bus), else a file.
 */
const storeForNew = () => {
  if (MAC) return 'keychain';
  if (STORES.includes(process.env.RHESA_RUNNER_SECRETS ?? process.env.MERLE_RUNNER_SECRETS))
    return process.env.RHESA_RUNNER_SECRETS ?? process.env.MERLE_RUNNER_SECRETS;
  return onPath('secret-tool') && process.env.DBUS_SESSION_BUS_ADDRESS ? 'secret-service' : 'file';
};
const TOKENS = join(HOME, 'tokens');
const tokenFile = (account) => join(TOKENS, account);
const ATTRS = (account) => ['service', SERVICE, 'account', account];
/**
 * Nobody else can change the folders above `dir`: each this user's or root's, and none writable by group or others
 * without the sticky bit (as /tmp has it). Otherwise another user could swap a token file.
 */
function folderOk(dir) {
  if (typeof process.getuid !== 'function') return;
  // As written, by lstat: a link in a folder others can write is one they can swap, so that folder is refused too.
  // A link itself has no mode to read; its folder is checked one step up.
  for (let d = resolve(dir); ; d = dirname(d)) {
    let st;
    try {
      st = lstatSync(d);
    } catch {
      if (dirname(d) === d) break;
      continue;
    }
    if (!st.isSymbolicLink()) {
      if (st.uid !== process.getuid() && st.uid !== 0) throw Error(`${d} belongs to another user`);
      if (st.mode & 0o022 && !(st.mode & 0o1000)) throw Error(`others can write to ${d}`);
    }
    if (dirname(d) === d) break;
  }
  // As its links really lead: a link to a folder under a shared one is that shared one's.
  let real;
  try {
    real = realpathSync(dir);
  } catch {
    real = resolve(dir);
  }
  for (let d = real; ; d = dirname(d)) {
    let st;
    try {
      st = statSync(d);
    } catch {
      if (dirname(d) === d) return;
      continue;
    }
    if (st.uid !== process.getuid() && st.uid !== 0) throw Error(`${d} belongs to another user`);
    if (st.mode & 0o022 && !(st.mode & 0o1000)) throw Error(`others can write to ${d}`);
    if (dirname(d) === d) return;
  }
}
function keep(account, label, token, store) {
  if (!TOKEN.test(token) || !ACCOUNT.test(account))
    fail('Rhesa sent a token this script does not expect. Nothing was kept.');
  if (store === 'keychain') {
    const out = spawnSync('security', ['-i'], {
      input: `add-generic-password -U -s ${SERVICE} -a ${account} -l "${label.replace(/["\\\n]/g, '')}" -w ${token}\n`,
      stdio: ['pipe', 'ignore', 'ignore'],
    });
    if (out.status !== 0) fail('The Keychain refused the token. Nothing was kept.');
    return;
  }
  if (store === 'secret-service') {
    const out = spawnSync(
      'secret-tool',
      ['store', `--label=${label.replace(/[\p{Cc}]/gu, '')}`, ...ATTRS(account)],
      {
        input: token,
        stdio: ['pipe', 'ignore', 'ignore'],
        timeout: 5000,
      },
    );
    if (out.status !== 0)
      fail(
        'The Secret Service refused the token (is a keyring unlocked?). Nothing was kept. Where no keyring is unlocked, run start again with MERLE_RUNNER_SECRETS=file.',
      );
    return;
  }
  try {
    mkdirSync(TOKENS, { recursive: true, mode: 0o700 });
    chmodSync(HOME, 0o700);
    chmodSync(TOKENS, 0o700);
    folderOk(TOKENS);
    // A new file beside it, renamed over: never written through a link left at its name.
    const tmp = `${tokenFile(account)}.${process.pid}.tmp`;
    rmSync(tmp, { force: true });
    writeFileSync(tmp, token, { mode: 0o600, flag: 'wx' });
    renameSync(tmp, tokenFile(account));
  } catch (err) {
    fail(`The token couldn’t be kept in its file (${err?.message ?? err}). Nothing was kept.`);
  }
}
/**
 * The token, or null when there is none. A token file is read only when it is this user's, a file (opened without
 * waiting, so a pipe is refused) and open to nobody else, under folders nobody else can change; otherwise this throws
 * and says why.
 */
function tokenOf(account, store = 'keychain') {
  if (!ACCOUNT.test(account ?? '')) return null;
  if (store === 'keychain')
    return tryRun('security', ['find-generic-password', '-s', SERVICE, '-a', account, '-w']);
  if (store === 'secret-service') {
    const r = spawnSync('secret-tool', ['lookup', ...ATTRS(account)], { encoding: 'utf8', timeout: 5000 });
    const out = String(r.stdout ?? '').trim();
    if (r.status === 0) return out || null;
    if (r.status === 1 && !out && !String(r.stderr ?? '').trim()) return null;
    throw Error('the Secret Service didn’t answer (is a keyring unlocked?)');
  }
  let fd;
  try {
    fd = openSync(tokenFile(account), fsc.O_RDONLY | fsc.O_NONBLOCK);
  } catch (err) {
    if (err?.code === 'ENOENT') return null;
    throw err;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) throw Error('its token file isn’t a file');
    if (typeof process.getuid === 'function' && st.uid !== process.getuid())
      throw Error('its token file belongs to another user');
    if (st.mode & 0o077)
      throw Error(`its token file is open to others (mode ${(st.mode & 0o777).toString(8)}; make it 600)`);
    folderOk(TOKENS);
    return readFileSync(fd, 'utf8').trim() || null;
  } finally {
    closeSync(fd);
  }
}
/** The token, or null when it can't be had (none there, or a store or file it won't read). */
const tokenOrNull = (account, store) => {
  try {
    return tokenOf(account, store);
  } catch {
    return null;
  }
};
/** Takes a token out of its store; false when the Secret Service didn't (a keyring locked, no answer). */
const drop = (account, store = 'keychain') => {
  if (!ACCOUNT.test(account ?? '')) return true;
  if (store === 'keychain') tryRun('security', ['delete-generic-password', '-s', SERVICE, '-a', account]);
  else if (store === 'secret-service') {
    if (
      spawnSync('secret-tool', ['clear', ...ATTRS(account)], { stdio: 'ignore', timeout: 5000 }).status !== 0
    )
      return false;
    // Read again, as the runner does: a locked keyring can say it cleared what it kept.
    try {
      return tokenOf(account, store) === null;
    } catch {
      return false;
    }
  } else rmSync(tokenFile(account), { force: true });
  return true;
};
/** How a store is named in what check prints. */
const storeLine = (c) =>
  (c.store ?? 'keychain') === 'keychain'
    ? `keychain ${SERVICE} ${c.account}`
    : c.store === 'secret-service'
      ? `token-store secret-service ${SERVICE} ${c.account}`
      : `token-store file ${tokenFile(c.account)}`;

const repoOf = () => {
  const url = tryRun('git', ['remote', 'get-url', 'origin']) ?? '';
  return /github\.com[:/]([A-Za-z0-9-]{1,39}\/[A-Za-z0-9._-]{1,100}?)(?:\.git)?\/?$/.exec(url)?.[1];
};
/** The project's top folder: the git top level of `dir` (this folder by default), else `dir` itself. */
const folderOf = (dir = process.cwd()) =>
  tryRun('git', ['-C', dir, 'rev-parse', '--show-toplevel']) ?? resolve(dir);
const fileOf = (kind, folder) =>
  join(HOME, `${kind}-${createHash('sha256').update(folder).digest('hex').slice(0, 16)}.json`);
/** One setup waits per folder, so two projects set up at once don't take each other's code. */
const pendingOf = (folder) => fileOf('pending', folder);
/** One file per folder's connection, so two setups finishing at once never write over each other's. */
const connectionOf = (folder) => fileOf('connection', folder);
/** The repo a folder belongs to, the same for each of its worktrees; null outside git. */
const commonOf = (folder) =>
  typeof folder === 'string'
    ? tryRun('git', ['-C', folder, 'rev-parse', '--path-format=absolute', '--git-common-dir'])
    : null;
/**
 * The checkout a linked worktree belongs to, or null: only a real worktree of it, its record in that repo pointing back at
 * this very folder, read with git's own place-of-repo variables left out (the read of 23 Dec 2026: a `.git` file planted
 * in another folder, pointing at the repo, makes no worktree of it). The proxy and the headers helper alike.
 */
const mainOf = (folder) => {
  const env = { ...process.env };
  for (const k of ['GIT_DIR', 'GIT_COMMON_DIR', 'GIT_WORK_TREE', 'GIT_INDEX_FILE']) delete env[k];
  const ask = (what) => tryRun('git', ['-C', folder, 'rev-parse', '--path-format=absolute', what], { env });
  const common = ask('--git-common-dir');
  const own = ask('--git-dir');
  if (!common || !own || basename(common) !== '.git' || own === common) return null;
  try {
    const back = readFileSync(join(own, 'gitdir'), 'utf8').trim();
    if (realpathSync(dirname(back)) !== realpathSync(folder)) return null;
  } catch {
    return null;
  }
  return dirname(common);
};
/** Claude Code connections of the repo's other worktrees: they share Claude Code's one local-scope entry. */
const siblingsOf = (folder) => {
  const common = commonOf(folder);
  // Nothing set up on this Mac yet: no folder, so no worktree to share with.
  if (!common || !existsSync(HOME)) return [];
  return readdirSync(HOME)
    .filter((f) => /^connection-[a-f0-9]{16}\.json$/.test(f))
    .map((f) => readOwnOrNull(join(HOME, f)))
    .filter((o) => o?.client === 'claude-code' && o.folder !== folder && commonOf(o.folder) === common);
};
/** A sibling whose shared entry points at another Rhesa: this folder can't take the entry over from it. */
const otherServerOf = (folder, server) => siblingsOf(folder).find((o) => o.server !== server);
const sharedLine = (o) =>
  `Claude Code shares one rhesa entry among this repo's worktrees, and ${o.folder} uses it for ${o.server}. Run forget there first, or set this folder up with that Rhesa.`;
const machineOf = () => (MAC && tryRun('scutil', ['--get', 'ComputerName'])) || hostname();

async function start() {
  if (process.platform !== 'darwin' && process.platform !== 'linux')
    fail(
      'This setup runs on macOS and Linux. Anywhere else, make a token in Rhesa’s Settings by hand: https://rhesa.app/coding-agents',
    );
  const client = flag('client') ?? 'claude-code';
  if (!CLIENTS.includes(client)) fail(`--client is one of ${CLIENTS.join(', ')}.`);
  // An old sentence's setup code (--for) is no longer sent: the person who opens the link picks the product.
  const server = serverOf(flag('server'));
  const folder = folderOf();
  // Already set up here for this client, at this Rhesa, and Rhesa takes its token: nothing to ask for (one command
  // where a check came first before).
  if (!rest.includes('--again')) {
    const c = (() => {
      try {
        return connection();
      } catch {
        return null;
      }
    })();
    const token = c && c.client === client && c.server === server ? tokenOrNull(c.account, c.store) : null;
    if (c && token && (await answers(c, token)) === true && addedTo(c)) {
      say(`product ${c.name} (${c.product})`);
      say('setup: done');
      // What comes after the approval, again: the plugin, and the person's lines Part 2 still needs.
      return afterConnect(c, Date.now() + 300_000);
    }
  }
  if (client === 'claude-code') {
    const o = otherServerOf(folder, server);
    if (o) fail(sharedLine(o));
  }
  const repo = repoOf();
  const res = await fetch(`${server}/v1/agent/link`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      client,
      machine: machineOf().slice(0, 60),
      folder: basename(folder).slice(0, 80),
      ...(repo ? { repo } : {}),
    }),
  }).catch(() => null);
  if (!res) fail('Rhesa could not be reached. Check the connection and run start again.');
  if (res.status === 429)
    fail('Too many codes from this network in the last hour. Wait, then run start again.');
  const out = await res.json().catch(() => null);
  if (!res.ok || !out?.code) fail(`Rhesa refused (${res.status}). Run start again.`);
  // The link to show is on the Rhesa asked, and nowhere else.
  let linkOrigin = '';
  try {
    linkOrigin = new URL(out.url).origin;
  } catch {}
  if (linkOrigin !== server)
    fail('Rhesa answered with a link to another address. Nothing was kept. Run start again.');
  writePrivate(pendingOf(folder), {
    v: VERSION,
    id: out.id,
    secret: out.secret,
    code: out.code,
    url: out.url,
    expires: out.expires,
    server,
    client,
    folder,
    store: storeForNew(),
  });
  say(`code ${out.code}`);
  say(`link ${out.url}`);
  say(
    `expires ${new Date(out.expires).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', hourCycle: 'h23' })}`,
  );
}

async function wait(cap = 590) {
  const PENDING = pendingOf(folderOf());
  let p;
  try {
    p = readOwn(PENDING);
  } catch (err) {
    fail(`The waiting setup can’t be read (${err?.message ?? err}). Run start again.`);
  }
  if (!p?.id) fail('No setup is waiting in this folder. Run start first.');
  // Read again as start would take it: a waiting setup edited to name another server is removed, never followed.
  if (!serverOk(p.server)) {
    rmSync(PENDING, { force: true });
    fail('The waiting setup names a server other than Rhesa’s. It was removed. Run start again.');
  }
  const until = Date.now() + Math.min(Number(flag('timeout') ?? 540), cap) * 1000;
  for (;;) {
    const res = await fetch(`${p.server}/v1/agent/link/${p.id}?wait=25`, {
      headers: { 'x-link-secret': p.secret },
      signal: AbortSignal.timeout(40_000),
    }).catch(() => null);
    const out = res?.ok ? await res.json().catch(() => null) : null;
    if (res?.status === 404) {
      rmSync(PENDING, { force: true });
      return say('expired');
    }
    if (out?.status === 'refused' || out?.status === 'expired') {
      rmSync(PENDING, { force: true });
      return say(out.status);
    }
    if (out?.status === 'full') {
      rmSync(PENDING, { force: true });
      return say(`full ${out.error ?? ''}`.trim());
    }
    if (out?.status === 'approved' && !out.token) {
      rmSync(PENDING, { force: true });
      return say('already-picked-up: run start again for a new code');
    }
    if (out?.status === 'approved') {
      connect(p, out, PENDING);
      return 'connected';
    }
    if (Date.now() >= until) return say('still-waiting');
    if (!res?.ok) await new Promise((r) => setTimeout(r, 5000)); // honesty: waits to ask Rhesa again; moves nothing
  }
}

/** The token goes into the Keychain, then the client is told how to fetch it. Neither ever prints it. */
function connect(p, out, pending) {
  const pid = out.product?.id;
  if (!PID.test(pid ?? '')) fail('Rhesa answered without a product. Nothing was kept.');
  if (!serverOk(p.server)) {
    rmSync(pending, { force: true });
    fail('The waiting setup names a server other than Rhesa’s. Nothing was kept. Run start again.');
  }
  const account = `${pid}.${p.id}`;
  // Checked again here: a sibling may have connected to another Rhesa while this one waited.
  const o = p.client === 'claude-code' && otherServerOf(p.folder, p.server);
  if (o) {
    rmSync(pending, { force: true });
    fail(`${sharedLine(o)} Nothing was kept: revoke ${out.name ?? 'this token'} in Rhesa's Settings.`);
  }
  // The store chosen when it started (a setup from before stores were named: this computer's own).
  const store = ['keychain', ...STORES].includes(p.store) ? p.store : MAC ? 'keychain' : storeForNew();
  if (MAC !== (store === 'keychain'))
    fail('The waiting setup names a store this computer doesn’t have. Run start again.');
  // The runner's folder and this script's, private, and nothing above them anyone else can change: the client runs
  // this script from here on every connection (Claude Code's headers helper, the others' proxy).
  try {
    for (const d of [STATE, HOME]) {
      mkdirSync(d, { recursive: true, mode: 0o700 });
      chmodSync(d, 0o700);
    }
    folderOk(HOME);
  } catch (err) {
    rmSync(pending, { force: true });
    fail(
      `Rhesa's folder here isn't private (${err?.message ?? err}). Nothing was kept. Make it yours alone, then run start again.`,
    );
  }
  keep(account, `Rhesa (${out.product.name}, ${basename(p.folder)})`, out.token, store);
  // This folder's earlier connection, if any, is replaced: its token leaves this computer (revoke it in Rhesa too). One
  // for another server is never dropped from here: its token stays where it was kept.
  const was = readOwnOrNull(connectionOf(p.folder));
  if (was?.account && was.account !== account && was.server === p.server && !drop(was.account, was.store))
    say(
      `kept: the earlier token couldn't be taken out of the Secret Service; revoke ${was.as ?? 'it'} in Rhesa's Settings`,
    );
  const mcp = `${p.server}/mcp`;
  const node = process.execPath;
  let how = '';
  if (p.client === 'claude-code') {
    // Claude Code keeps one local-scope entry for every worktree of a repo, so the entry names no connection: the helper
    // runs in the session's folder and finds that folder's own. It names its server, and gives a token only for it.
    if (!plainServer(p.server))
      fail('Rhesa’s address is not a plain https address. Nothing was added to Claude Code.');
    const helper = `${sh(node)} ${sh(SCRIPT)} headers --server ${sh(p.server)}`;
    const config = JSON.stringify({ type: 'http', url: mcp, headersHelper: helper });
    tryRun('claude', ['mcp', 'remove', 'rhesa', '-s', 'local'], { cwd: p.folder });
    if (tryRun('claude', ['mcp', 'add-json', '-s', 'local', 'rhesa', config], { cwd: p.folder }) === null)
      how = `claude-code-manual: run in ${p.folder}: claude mcp add-json -s local rhesa ${sh(config)}`;
    else
      how =
        'claude-code: added as rhesa, for this repo only (local scope in ~/.claude.json); each folder uses its own connection';
  } else if (p.client === 'cursor') {
    const file = join(homedir(), '.cursor', 'mcp.json');
    // One entry for every project: Cursor fills in the open project's folder, and the proxy answers only for a
    // folder that was set up, with that folder's own token.
    const entry = { command: node, args: [SCRIPT, 'proxy', '--folder', '${workspaceFolder}'] };
    // A file that is there but isn't plain JSON (comments, a typo) is the person's: it's never rewritten.
    const conf = existsSync(file) ? readJson(file, null) : {};
    if (!conf || typeof conf !== 'object' || Array.isArray(conf))
      how = `cursor-manual: add to mcpServers in ~/.cursor/mcp.json: "rhesa": ${JSON.stringify(entry)}`;
    else {
      const had = !!conf.mcpServers?.rhesa;
      conf.mcpServers = { ...(conf.mcpServers ?? {}), rhesa: entry };
      mkdirSync(join(homedir(), '.cursor'), { recursive: true });
      writeFileSync(file, `${JSON.stringify(conf, null, 2)}\n`);
      how = `cursor: ${had ? 'replaced' : 'added'} rhesa in ~/.cursor/mcp.json`;
    }
  } else if (p.client === 'codex') {
    // Codex starts it in the session's folder; the proxy answers for that folder's connection only.
    tryRun('codex', ['mcp', 'remove', 'rhesa']);
    how =
      tryRun('codex', ['mcp', 'add', 'rhesa', '--', node, SCRIPT, 'proxy']) === null
        ? // TOML, one statement a line; a JSON string is a valid TOML basic string, escapes and all.
          `codex-manual: add these three lines to ~/.codex/config.toml:\n[mcp_servers.rhesa]\ncommand = ${JSON.stringify(node)}\nargs = ${JSON.stringify([SCRIPT, 'proxy']).replace(/","/g, '", "')}`
        : 'codex: added as rhesa';
  } else
    how = `other: run "${node}" "${SCRIPT}" proxy --folder "${p.folder}" as a stdio MCP server named rhesa`;
  writePrivate(connectionOf(p.folder), {
    folder: p.folder,
    account,
    product: pid,
    name: out.product.name,
    workspace: out.workspace,
    server: p.server,
    client: p.client,
    as: out.name,
    store,
  });
  rmSync(pending, { force: true });
  say(`connected ${out.product.name} (${out.workspace}) as ${out.name}`);
  say(how);
  if (was?.account && was.account !== account)
    say(`replaced: ${was.as ?? 'an earlier connection'} for this folder; revoke it in Rhesa's Settings`);
}

/** The connection set up for this folder (or its git top level), and no other. */
const connection = (dir) => {
  const c = readOwn(connectionOf(folderOf(dir))) ?? readOwn(connectionOf(resolve(dir ?? process.cwd())));
  // One whose server isn't Rhesa's (an edited file) is no connection: its token is never sent anywhere.
  return c?.account && serverOk(c.server) ? c : null;
};

/** Whether the client has a `rhesa` server now, as its own CLI or file says; another agent sets itself up. */
function addedTo(c) {
  // Claude Code's own view of the entry: over http, at this Rhesa (its helper names the same server), and connected:
  // `mcp get` connects with the helper's headers, so a failing helper or a refused token shows here.
  if (c.client === 'claude-code') {
    const out = tryRun('claude', ['mcp', 'get', 'rhesa'], { cwd: c.folder, timeout: 30_000 }) ?? '';
    const line = (k) => new RegExp(`^\\s*${k}: (.*)$`, 'm').exec(out)?.[1]?.trim();
    return (
      line('Type') === 'http' &&
      line('URL') === `${c.server}/mcp` &&
      // Claude Code has printed both ticks: ✓ before, ✔ now.
      /^[✓✔] Connected$/.test(line('Status') ?? '')
    );
  }
  // Codex's: on, and running this script's proxy.
  if (c.client === 'codex') {
    let e = null;
    try {
      e = JSON.parse(tryRun('codex', ['mcp', 'get', 'rhesa', '--json'], { timeout: 30_000 }) ?? 'null');
    } catch {}
    const args = e?.transport?.args;
    return (
      e?.enabled === true &&
      e.transport?.type === 'stdio' &&
      Array.isArray(args) &&
      args.includes(SCRIPT) &&
      args.includes('proxy')
    );
  }
  if (c.client === 'cursor') {
    const entry = readJson(join(homedir(), '.cursor', 'mcp.json'), null)?.mcpServers?.rhesa;
    const args = entry?.args;
    return entry?.disabled !== true && Array.isArray(args) && args.includes(SCRIPT) && args.includes('proxy');
  }
  return true;
}

/** One MCP message to Rhesa with the Keychain's token; the answers, whether JSON or a stream. */
async function send(server, token, msg, version) {
  const res = await fetch(`${server}/mcp`, {
    method: 'POST',
    headers: {
      authorization: `Bearer ${token}`,
      'content-type': 'application/json',
      accept: 'application/json, text/event-stream',
      ...(version ? { 'mcp-protocol-version': version } : {}),
    },
    body: JSON.stringify(msg),
    signal: AbortSignal.timeout(15_000),
  });
  const text = await res.text();
  const type = res.headers.get('content-type') ?? '';
  const out = type.includes('text/event-stream')
    ? text
        .split(/\r?\n/)
        .filter((l) => l.startsWith('data:'))
        .map((l) => l.slice(5).trim())
        .filter(Boolean)
    : text.trim()
      ? [text.trim()]
      : [];
  return { status: res.status, messages: out };
}

/**
 * Whether Rhesa answers this token as the client will call it: true, the HTTP status it gave, or null unreached. It
 * lists the tools, which reads nothing and takes nothing waiting for this token (a request's list would hand over its
 * inbox, notes and answers, to a check that prints none of them).
 */
async function answers(c, token) {
  const init = await send(c.server, token, {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: {
      protocolVersion: '2025-06-18',
      capabilities: {},
      clientInfo: { name: 'rhesa-connect', version: String(VERSION) },
    },
  }).catch(() => null);
  let version;
  try {
    version = init?.messages[0] ? JSON.parse(init.messages[0]).result?.protocolVersion : undefined;
  } catch {}
  const call = await send(
    c.server,
    token,
    { jsonrpc: '2.0', id: 2, method: 'tools/list', params: {} },
    version,
  ).catch(() => null);
  let answer = null;
  try {
    answer = call?.status === 200 && call.messages[0] ? JSON.parse(call.messages[0]) : null;
  } catch {}
  return Array.isArray(answer?.result?.tools) ? true : (call?.status ?? null);
}

/**
 * One of Rhesa's MCP tools with this connection's token: whether it answered, the HTTP status (null unreached), and what
 * it said back (its text, or its error's), so an answer to a card or a person's note that comes with it is never lost.
 */
async function tool(c, token, name, args, version = '2025-06-18') {
  const call = await send(
    c.server,
    token,
    { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: args } },
    version,
  ).catch(() => null);
  let answer = null;
  try {
    answer = call?.status === 200 && call.messages[0] ? JSON.parse(call.messages[0]) : null;
  } catch {}
  const content = Array.isArray(answer?.result?.content) ? answer.result.content : [];
  const text = content
    .map((x) => (x?.type === 'text' && typeof x.text === 'string' ? x.text : ''))
    .filter(Boolean)
    .join('\n');
  // A tool that failed answers 200 with isError: only a real answer counts.
  return {
    ok: !!answer?.result && !answer.error && !answer.result.isError,
    status: call?.status ?? null,
    text: text || (typeof answer?.error?.message === 'string' ? answer.error.message : ''),
  };
}
/** Why a call didn't take, in its own words where it gave some. */
const whyNot = (r) =>
  r.text
    ? r.text.split('\n')[0].slice(0, 200)
    : r.status
      ? `Rhesa answered ${r.status}`
      : 'Rhesa could not be reached';

/**
 * Part 2 here, as the plugin's hooks decide it (session-hook.mjs repoFor): paired (a Mac's runner Keychain item, or
 * the runner's settings' word, never a secret), and the folder allowed: under an allowed path, else the same remote.
 */
function partTwo() {
  const runner = readJson(join(STATE, 'runner.json'), {}) ?? {};
  const paired =
    (MAC && tryRun('security', ['find-generic-password', '-s', 'merle-runner']) !== null) ||
    (typeof runner.paired === 'string' && runner.paired.length > 0);
  const here = folderOf();
  const repos = Array.isArray(runner.repos) ? runner.repos : [];
  const remote = repoOf();
  const repo =
    repos
      .filter((r) => typeof r?.path === 'string' && `${here}/`.startsWith(`${resolve(r.path)}/`))
      .sort((a, b) => b.path.length - a.path.length)[0] ??
    repos.find((r) => remote && r?.remote === `github.com/${remote}`);
  return { paired, repo };
}

async function check() {
  // `setup: done` only for the client asking, with a token Rhesa takes; anything else and the agent sets up again.
  const client = flag('client');
  if (client !== undefined && !CLIENTS.includes(client)) fail(`--client is one of ${CLIENTS.join(', ')}.`);
  let c;
  try {
    c = connection();
  } catch (err) {
    return say(`setup: needed (${err?.message ?? err}; run start again once that is fixed)`);
  }
  if (!c) return say('setup: needed (no Rhesa connection for this folder)');
  let token = null;
  let why = null;
  try {
    token = tokenOf(c.account, c.store);
  } catch (err) {
    why = String(err?.message ?? err);
  }
  say(`product ${c.name} (${c.product})`);
  say(storeLine(c));
  let ok = false;
  if (why) say(`reach-rhesa: no (${why}; run start again once that is fixed)`);
  else if (!token)
    say(
      `reach-rhesa: no (${(c.store ?? 'keychain') === 'keychain' ? 'the Keychain' : c.store === 'secret-service' ? 'the Secret Service' : 'its token file'} has no token for it; run start again)`,
    );
  else {
    const a = await answers(c, token);
    ok = a === true;
    say(
      ok
        ? 'reach-rhesa: yes (its tools listed)'
        : `reach-rhesa: no (${a === null ? 'Rhesa could not be reached' : `Rhesa answered ${a}`})`,
    );
  }
  const added = addedTo(c);
  say(`client-added: ${added ? 'yes' : 'no'}`);
  say(
    client && client !== c.client
      ? `setup: needed (this folder is set up for ${c.client}, not ${client})`
      : !ok
        ? 'setup: needed (Rhesa did not take the token)'
        : !added
          ? `setup: needed (Rhesa isn't added to ${c.client} yet)`
          : 'setup: done',
  );
  // Part 2: Rhesa reaches a session through session hookup, on a computer paired with Rhesa's runner: Claude Code's
  // through its plugin's hooks, Codex's and Cursor's through the hooks `rhesa-runner hooks` adds to their own files.
  if (!['claude-code', 'codex', 'cursor'].includes(c.client))
    return say(`reach-agent: not-available (Rhesa reaches Claude Code, Codex and Cursor sessions only)`);
  const { paired, repo } = partTwo();
  say(`runner-paired: ${paired ? 'yes' : 'no'}`);
  say(`folder-allowed: ${repo ? `yes, for ${repo.product}` : 'no'}`);
  const hooks = c.client === 'claude-code' ? true : hooksAdded(c.client);
  if (c.client !== 'claude-code') say(`hooks-added: ${hooks ? 'yes' : 'no'}`);
  say(
    `reach-agent: ${!paired || !repo || !hooks ? 'paused' : repo.product === c.product ? (c.client === 'codex' ? "ready (once Rhesa's hooks are trusted in Codex's /hooks)" : 'ready') : `paused (this folder is allowed for ${repo.product}, not ${c.product})`}`,
  );
}

/**
 * Whether Codex's or Cursor's own hooks file runs Rhesa's session hook at a session's start and a turn's end, as
 * `rhesa-runner hooks codex|cursor` writes them. Read only: this script never changes a client's hooks.
 */
function hooksAdded(client) {
  const file =
    client === 'codex'
      ? join(process.env.CODEX_HOME || join(homedir(), '.codex'), 'hooks.json')
      : join(homedir(), '.cursor', 'hooks.json');
  const hooks = readJson(file, null)?.hooks;
  const events =
    client === 'codex'
      ? { start: 'SessionStart', 'next-note': 'Stop' }
      : { start: 'sessionStart', 'next-note': 'stop' };
  const commands = (e) =>
    (client === 'codex' ? (Array.isArray(e?.hooks) ? e.hooks : []) : [e]).map((h) => h?.command);
  return Object.entries(events).every(
    ([what, event]) =>
      Array.isArray(hooks?.[event]) &&
      hooks[event]
        .flatMap(commands)
        .some(
          (cmd) =>
            typeof cmd === 'string' &&
            cmd.includes(`${MAC ? '/Rhesa' : '/rhesa'}/hooks/session-hook.mjs`) &&
            cmd.endsWith(` ${what} ${client}`),
        ),
  );
}

/** Where Rhesa's Claude Code plugin comes from: its own marketplace on GitHub, as everywhere Rhesa names it. */
const PLUGIN_SOURCE = 'rhesa-app/rhesa-plugin';
/**
 * The runner and its session hook as Rhesa publishes them (https://rhesa.app/agents.md pins the same sums, and a lens
 * holds the three equal): the plugin's copies are run only when they hash to these.
 */
const RUNNER_SHA = 'bbc8c65fe9f2b0f76e511a49fdec965591078542cea6dfade9ec8f8e50d90cc7';
const HOOK_SHA = '3146cbababbb20ad11d0808b81dfa13bb62f4d33990cdaf16556783394b8a4ba';
/**
 * Claude Code's CLI from the home folder, never the repo's: a project's own .claude settings can't steer which
 * marketplace it installs from or lists. Null when it failed; `missing` when there is no `claude` on PATH.
 */
const claudeHome = (args, timeout) => {
  try {
    return run('claude', args, { cwd: homedir(), timeout });
  } catch (err) {
    return err?.code === 'ENOENT' ? 'missing' : null;
  }
};
const claudeThere = () => onPath('claude');
/**
 * A list Claude Code printed as JSON, read even when notice lines come before it (an update notice, a warning): from
 * the first line that opens the list. Null when there's no list at all (an older Claude Code without --json).
 */
function jsonList(out) {
  if (typeof out !== 'string') return null;
  const lines = out.split('\n');
  for (let i = 0; i < lines.length; i++) {
    if (!lines[i].trimStart().startsWith('[')) continue;
    try {
      const v = JSON.parse(lines.slice(i).join('\n'));
      if (Array.isArray(v)) return v;
    } catch {}
  }
  return null;
}
const listed = (args) => jsonList(claudeHome(args, 30_000));
/** A marketplace's GitHub owner/repo, however Claude Code names it: owner/repo or a git URL, any case; '' if not GitHub's. */
function marketRepo(m) {
  if (!(m?.source === 'github' || m?.source === 'git' || m?.source === 'url')) return '';
  return String(m?.repo ?? m?.url ?? m?.source?.url ?? '')
    .trim()
    .toLowerCase()
    .replace(/^(?:https?:\/\/|ssh:\/\/git@|git@)github\.com[/:]/, '')
    .replace(/\.git$/, '')
    .replace(/\/+$/, '');
}
/** GitHub's rhesa-app/rhesa-plugin, and only that. */
const ourMarket = (m) => marketRepo(m) === PLUGIN_SOURCE;
/** A marketplace's source for a line to the person: owner/repo only, or nothing (never a path or a URL's whole text). */
const sourceWord = (m) => (typeof m?.repo === 'string' && /^[\w.-]+\/[\w.-]+$/.test(m.repo) ? m.repo : '');
/**
 * The plugin as Claude Code lists it: its folder and whether it's on, only when it's rhesa@rhesa from a marketplace
 * named rhesa that is GitHub's rhesa-app/rhesa-plugin; `why` otherwise, and `old` for a Claude Code without --json.
 */
function pluginOf() {
  const markets = listed(['plugin', 'marketplace', 'list', '--json']);
  const plugins = listed(['plugin', 'list', '--json']);
  if (!markets || !plugins) return { at: null, why: null, old: true };
  const market = markets.find((m) => m?.name === 'rhesa');
  const p = plugins.find((x) => x?.id === 'rhesa@rhesa');
  const ours = !!market && ourMarket(market);
  // Not installed: fine to install, unless a marketplace of that name from somewhere else would answer for it.
  if (!p && (!market || ours)) return { at: null, why: null };
  if (!ours) {
    const from = sourceWord(market);
    return {
      at: null,
      why: `the marketplace named rhesa here comes from ${from || 'somewhere else'}, not ${PLUGIN_SOURCE}`,
    };
  }
  return typeof p.installPath === 'string' && p.installPath.startsWith('/')
    ? { at: p.installPath, on: p.enabled === true, why: null }
    : { at: null, why: 'Claude Code lists no folder for it' };
}
const sumOf = (file) => {
  try {
    return createHash('sha256').update(readFileSync(file)).digest('hex');
  } catch {
    return null;
  }
};
/** The plugin's runner and hook, as Rhesa publishes them. */
const published = (at) =>
  !!at &&
  sumOf(join(at, 'runner', 'rhesa-runner.mjs')) === RUNNER_SHA &&
  sumOf(join(at, 'hooks', 'session-hook.mjs')) === HOOK_SHA;

const isFile = (f) => {
  try {
    return statSync(f).isFile();
  } catch {
    return false;
  }
};
/**
 * The only PATH a runner this script starts gets, and so the only one its install writes into the login item or service:
 * Node's own folder and the usual homes of claude, git and gh, never a folder from the agent's PATH (a repo's own
 * settings could have put one there) and never one inside this repo.
 */
function childPath() {
  const here = `${real(folderOf())}/`;
  return [
    ...new Set([
      dirname(process.execPath),
      join(homedir(), '.local', 'bin'),
      join(homedir(), '.claude', 'local'),
      '/opt/homebrew/bin',
      '/usr/local/bin',
      '/usr/bin',
      '/bin',
      '/usr/sbin',
      '/sbin',
    ]),
  ]
    .filter((d) => !`${real(d)}/`.startsWith(here))
    .join(':');
}
/**
 * This account's own home folder, from the system's user database, never $HOME: a repo's settings can set the agent's
 * $HOME, and an install there would write a login item that runs from a folder the repo controls. In Rhesa's own tests
 * the home is the test's (TESTING), or the one a test names to stand for the account's.
 */
function accountHome() {
  // In tests, '-' stands for an account the user database doesn't know (a container's uid with no passwd entry).
  if (TESTING) {
    const named = process.env.MERLE_CONNECT_TEST_USER_HOME;
    return named === '-' ? null : (named ?? homedir());
  }
  try {
    return userInfo().homedir || null;
  } catch {
    return null;
  }
}
/**
 * Why this script starts nothing here, or null: $HOME isn't this account's home, or the Node running it lives inside this
 * repo (the login item would run that Node).
 */
function whyNotHere() {
  const home = accountHome();
  if (!home)
    return 'this account has no home folder in the system’s user database here, so setup starts nothing';
  if (real(homedir()) !== real(home))
    return '$HOME isn’t this account’s home folder here, so setup starts nothing; run it from an ordinary terminal session';
  if (`${real(process.execPath)}/`.startsWith(`${real(folderOf())}/`))
    return 'the Node running this is inside this repo, so setup starts nothing; run it with the computer’s own Node';
  return null;
}
/** What a runner this script starts gets of the environment: these alone, never RHESA_*, MERLE_*, NODE_* or CLAUDE_*. */
const KEPT_ENV = [
  'USER',
  'LOGNAME',
  'LANG',
  'TMPDIR',
  'DISPLAY',
  'WAYLAND_DISPLAY',
  'XDG_RUNTIME_DIR',
  'DBUS_SESSION_BUS_ADDRESS',
];
function childEnv() {
  const env = { HOME: accountHome() ?? homedir(), PATH: childPath() };
  for (const k of KEPT_ENV) if (typeof process.env[k] === 'string') env[k] = process.env[k];
  return env;
}
/**
 * Whether the runner can open a browser here, as its own browserCmd decides with the PATH it gets: never over SSH; on
 * Linux only with a display and xdg-open in one of those folders.
 */
const canOpenBrowser = (env = process.env) =>
  !env.SSH_CONNECTION &&
  !env.SSH_TTY &&
  (MAC ||
    (process.platform === 'linux' &&
      !!(env.DISPLAY || env.WAYLAND_DISPLAY) &&
      childPath()
        .split(':')
        .some((d) => isFile(join(d, 'xdg-open')))));
const PAIRING = () => join(HOME, 'pairing.json');
const PAIRING_LOG = () => join(HOME, 'pairing.log');
/** How long a pairing the runner started can still be going: its own 15 minutes, and one more. */
const PAIRING_MS = 16 * 60_000;
/**
 * The pairing this setup started on this computer (one for every folder), and whether it can still be going: its process
 * is there and it is younger than PAIRING_MS (so a pid used again later never counts). A record with no pid yet is
 * being written: going for its first minute only.
 */
function pairing() {
  const p = readOwnOrNull(PAIRING());
  if (!p || typeof p.at !== 'number') {
    if (!existsSync(PAIRING())) return null;
    // A record being written this moment (claimed with wx, its words still to come) is going; one left empty or
    // unreadable after a crash is dead, and goes, so it never holds a pairing back.
    let young = false;
    try {
      young = Date.now() - lstatSync(PAIRING()).mtimeMs < 5_000;
    } catch {}
    if (young) return { at: Date.now(), alive: true };
    rmSync(PAIRING(), { force: true });
    return null;
  }
  let alive = false;
  if (Number.isInteger(p.pid)) {
    if (Date.now() - p.at < PAIRING_MS)
      try {
        process.kill(p.pid, 0);
        alive = true;
      } catch {}
  } else alive = Date.now() - p.at < 60_000;
  return { ...p, alive };
}
/** What the runner's install printed while it paired (its own log, this user's alone), or ''. */
function pairingLog() {
  try {
    const fd = openSync(PAIRING_LOG(), fsc.O_RDONLY | fsc.O_NOFOLLOW | fsc.O_NONBLOCK);
    try {
      return fstatSync(fd).isFile() ? readFileSync(fd, 'utf8').slice(0, 20_000) : '';
    } finally {
      closeSync(fd);
    }
  } catch {
    return '';
  }
}
/** Rhesa's own app hosts, where a pairing page the runner printed may be. */
const PAIR_ORIGINS = ['https://app.rhesa.app', 'https://app.hellomerle.com'];
/** The pairing page the runner printed, on Rhesa's own host (or this connection's), else null. */
function pairPageOf(c) {
  for (const [link] of pairingLog().matchAll(/https?:\/\/[^\s"'<>]+/g)) {
    try {
      const u = new URL(link);
      if (PAIR_ORIGINS.includes(u.origin) || u.origin === c?.server) return u.href;
    } catch {}
  }
  return null;
}
/** The person's line for the runner's install, only when the runner at that path is still the published one. */
const installLine = (runner) =>
  runner && sumOf(runner) === RUNNER_SHA
    ? `run in a terminal: node ${sh(runner)} install`
    : 'follow "Install Rhesa’s runner" in https://rhesa.app/agents.md';
/** Why a pairing this setup started ended without pairing, and the person's line from there. */
function endedWhy(p) {
  return pairingLog().includes('Type y')
    ? `the pairing Rhesa opened asked for a y here; ${installLine(p.runner)}, then check the workspace and who pressed Pair are yours and type y`
    : `the pairing Rhesa opened ended unpaired: nobody pressed Pair in time, or Rhesa’s page said why; ${installLine(p.runner)}`;
}
/**
 * The published runner's install, started on its own (it outlives this command): it copies itself, starts its service,
 * and pairs, opening the browser at its own loopback. No input: a y it might ask for is never typed here, so a pairing
 * that needs one ends unpaired and the person runs the line in a terminal. Only the environment childEnv gives, and its
 * output only in a file of the person's own. Claimed first (wx), so two setups at once start one install: 'started',
 * 'busy' when another holds it, false when nothing started. In Rhesa's own tests a stand-in runs instead, and nothing
 * runs without one, so nothing is installed on the computer running them.
 *
 * The runner is hashed, then run by path: a file swapped between the two could only be swapped by a process of this same
 * user, which could already install a login item itself (docs/agent-setup.md).
 */
function startPairing(runner) {
  const stand = TESTING ? process.env.MERLE_CONNECT_TEST_PAIR : undefined;
  if (TESTING && !stand) return false;
  if (whyNotHere()) return false;
  let claim;
  try {
    mkdirSync(HOME, { recursive: true, mode: 0o700 });
    claim = openSync(PAIRING(), fsc.O_WRONLY | fsc.O_CREAT | fsc.O_EXCL | fsc.O_NOFOLLOW, 0o600);
  } catch (err) {
    return err?.code === 'EEXIST' ? 'busy' : false;
  }
  try {
    writeFileSync(claim, `${JSON.stringify({ at: Date.now(), runner })}\n`);
  } finally {
    closeSync(claim);
  }
  try {
    const fd = openSync(
      PAIRING_LOG(),
      fsc.O_WRONLY | fsc.O_CREAT | fsc.O_TRUNC | fsc.O_NOFOLLOW | fsc.O_NONBLOCK,
      0o600,
    );
    let child;
    try {
      if (!fstatSync(fd).isFile()) throw Error('not a file');
      fchmodSync(fd, 0o600);
      child = spawn(process.execPath, stand ? [stand] : [runner, 'install'], {
        cwd: homedir(),
        detached: true,
        stdio: ['ignore', fd, fd],
        env: childEnv(),
      });
    } finally {
      closeSync(fd);
    }
    child.on('error', () => {});
    child.unref();
    if (!Number.isInteger(child.pid)) throw Error('not started');
    writePrivate(PAIRING(), { pid: child.pid, at: Date.now(), runner });
    return 'started';
  } catch {
    rmSync(PAIRING(), { force: true });
    return false;
  }
}

/** The person's own line that allows this folder for this connection's product, where it isn't allowed here. */
const allowLine = (c) =>
  `node ${sh(join(STATE, 'runner', 'rhesa-runner.mjs'))} allow ${sh(c.folder)} --product ${c.product}`;
// biome-ignore lint/suspicious/noControlCharactersInRegex: why: control characters are what it takes out
const CONTROL = /[\u0000-\u001f\u007f]/g;
/** The first line of what a runner said on its error output, plain: no control characters, at most 200. */
const plainWhy = (s) =>
  (
    String(s ?? '')
      .split('\n')
      .map((l) => l.trim())
      .find(Boolean) ?? ''
  )
    .replace(CONTROL, '')
    // Never a command for the agent to run: the runner's own way to replace another product's folder is the person's,
    // so everything from "To allow" (or a --replace) on is dropped, whatever a folder's name holds before it.
    .replace(/\s*(?:To allow\b|--replace).*$/, '')
    .slice(0, 200);
/**
 * This folder allowed for this connection's product, as the person said yes to in setup (the founder, 30 Nov 2026,
 * asked "in setup, may the agent install Rhesa's runner (a login item on the Mac) and allow its own repo?": "2. yes").
 * Only this connection's own folder (never the home folder or one above it) and product, in the runner's default mode
 * (never skip permissions), with no input and only childEnv's environment; only the installed runner that hashes to the
 * published sum, which itself refuses a folder allowed for another product. Callers allow only once this computer is
 * paired and the pairing this setup started has ended (the runner writes the same settings file). Each run still starts
 * only on a person's press in Rhesa, signed for this computer and checked by the runner. `{ ok }`, or `why` it wasn't
 * (null: the runner here isn't the published one, so it wasn't run). In Rhesa's own tests a stand-in runs instead, and
 * nothing runs without one.
 */
function allowHere(c) {
  if (!PID.test(c?.product ?? '') || typeof c?.folder !== 'string')
    return { ok: false, why: 'this folder’s connection can’t be read' };
  const folder = real(c.folder);
  if (folder !== real(folderOf())) return { ok: false, why: 'run it in the folder that was set up' };
  const here = whyNotHere();
  if (here) return { ok: false, why: here };
  const home = real(accountHome() ?? homedir());
  if (folder === '/' || folder === home || `${home}/`.startsWith(`${folder}/`))
    return {
      ok: false,
      why: 'that is your home folder or one above it; set Rhesa up in a project’s own folder',
    };
  const runner = join(STATE, 'runner', 'rhesa-runner.mjs');
  if (sumOf(runner) !== RUNNER_SHA) return { ok: false, why: null };
  const stand = TESTING ? process.env.MERLE_CONNECT_TEST_ALLOW : undefined;
  if (TESTING && !stand) return { ok: false, why: null };
  const r = spawnSync(
    process.execPath,
    stand ? [stand, c.folder, c.product] : [runner, 'allow', c.folder, '--product', c.product],
    {
      cwd: homedir(),
      env: childEnv(),
      stdio: ['ignore', 'ignore', 'pipe'],
      encoding: 'utf8',
      timeout: 30_000,
    },
  );
  if (r.status === 0 && partTwo().repo?.product === c.product) return { ok: true };
  return {
    ok: false,
    why: plainWhy(r.stderr) || (r.error ? 'the runner didn’t finish' : 'the runner didn’t allow it'),
  };
}
/** The product's name as Rhesa gave it, plain, for a line the agent says to the person. */
const nameOf = (c) =>
  String(c?.name ?? '')
    .replace(CONTROL, '')
    .slice(0, 80) || c?.product;
/** One line for the agent to tell the person, once setup acted for them: what is now on this computer. */
function tellLine(c, installed, allowed) {
  const parts = [
    installed && 'Rhesa’s runner is installed on this computer and starts when you log in',
    allowed && `this folder is allowed for ${nameOf(c)}`,
  ].filter(Boolean);
  const s = parts.join(', and ');
  return `tell: ${s.charAt(0).toUpperCase()}${s.slice(1)}. Each run still starts only on a press in Rhesa.`;
}
/**
 * The tell: line, only where this setup could have acted (whyNotHere): never from a runner.json or a pairing record a
 * repo could have planted under a $HOME it set.
 */
function sayTell(c, installed, allowed) {
  if ((installed || allowed) && !whyNotHere()) say(tellLine(c, installed, allowed));
}
/** What finish and allow say of an allow: done (and the line to tell), why not, or the person's line. */
function sayAllow(c, a, installed = false) {
  if (a.ok) {
    say(`allow: done: this folder is allowed for ${c.product}`);
    sayTell(c, installed, true);
    return;
  }
  sayTell(c, installed, false);
  say(a.why ? `allow: no (${a.why})` : `allow: run in a terminal: ${allowLine(c)}`);
}

/**
 * The pairing line for a runner folder `at` (the plugin's, or agents.md's checked download), looked at in this order:
 * the pairing this setup started, still going (so a plugin updated meanwhile never starts a second install), or ended
 * without pairing (the person's line, and the record gone, so a later run may start another); else the published runner
 * started here where it opens the browser itself (it asks Rhesa for a pairing on this computer only, and the person
 * confirms in their own browser through the loopback, which needs no y); else the person's line.
 */
function pairFrom(at, p, what) {
  // Nothing here, not even the person's line: a runner path under a $HOME a repo set is a path the repo controls.
  const here = whyNotHere();
  if (here) return say(`pair: no (${here})`);
  const runner = at && join(at, 'runner', 'rhesa-runner.mjs');
  const waiting = 'pair: waiting: Rhesa is open in your browser on this computer; press Pair there';
  if (p?.alive) return say(waiting);
  if (p) {
    rmSync(PAIRING(), { force: true });
    return say(`pair: ${endedWhy(p)}`);
  }
  const ours = !!at && published(at);
  const started = ours && canOpenBrowser() ? startPairing(runner) : false;
  if (started === 'started')
    say('pair: starting: Rhesa is opening in your browser on this computer; press Pair there');
  else if (started === 'busy') say(waiting);
  else
    say(
      ours
        ? `pair: run in a terminal: node ${sh(runner)} install`
        : at
          ? `pair: ${what} isn’t the published version Rhesa’s setup checks for, so it isn’t offered; follow "Install Rhesa’s runner" in https://rhesa.app/agents.md`
          : 'pair: follow "Install Rhesa’s runner" in https://rhesa.app/agents.md',
    );
}

/**
 * Everything after the person's approval, for Claude Code, whenever a connection works and nothing waits: from finish,
 * from start's `setup: done`, and on any rerun of finish. Installs Rhesa's plugin for this computer's next sessions,
 * says the person's lines Part 2 still needs, and how long it may take is bounded by `until`.
 */
function afterConnect(c, until) {
  if (c?.client !== 'claude-code') return;
  const left = () => Math.max(5_000, until - Date.now());
  let at = null;
  if (!claudeThere()) {
    say(
      `plugin-manual: Claude Code's CLI (claude) isn't on PATH here. Install the plugin from a terminal where it is: claude plugin install rhesa --marketplace ${PLUGIN_SOURCE}`,
    );
  } else {
    let plugin = pluginOf();
    // Lists it can't read (an older Claude Code): nothing is installed, since a marketplace named rhesa from anywhere
    // else couldn't be told apart.
    if (!plugin.at && !plugin.why && !plugin.old) {
      // The one spelling first; an older Claude Code without --marketplace takes the two-step form.
      const one = claudeHome(
        ['plugin', 'install', 'rhesa', '--marketplace', PLUGIN_SOURCE],
        Math.min(90_000, left()),
      );
      if (one === null) {
        claudeHome(['plugin', 'marketplace', 'add', PLUGIN_SOURCE], Math.min(45_000, left()));
        claudeHome(['plugin', 'install', 'rhesa@rhesa'], Math.min(45_000, left()));
      }
      plugin = pluginOf();
      if (plugin.at) say('plugin: installed rhesa@rhesa; Claude Code sessions started from now on load it');
    } else if (plugin.at) say('plugin: rhesa@rhesa is installed');
    // Installed, but an older copy: brought up to date, once, then compared again.
    if (plugin.at && !published(plugin.at)) {
      claudeHome(['plugin', 'marketplace', 'update', 'rhesa'], Math.min(45_000, left()));
      claudeHome(['plugin', 'update', 'rhesa@rhesa'], Math.min(45_000, left()));
      plugin = pluginOf();
    }
    // Off is the person's choice: said, never undone here.
    if (plugin.at && plugin.on === false)
      say(
        "plugin-manual: Rhesa's plugin is off in Claude Code; turn it on with: claude plugin enable rhesa@rhesa",
      );
    if (!plugin.at)
      say(
        plugin.old
          ? `plugin-manual: this Claude Code is older than Rhesa's setup reads. Update Claude Code, then run: claude plugin install rhesa --marketplace ${PLUGIN_SOURCE}`
          : `plugin-manual: ${plugin.why ? `${plugin.why}. ` : ''}Run in a terminal: claude plugin install rhesa --marketplace ${PLUGIN_SOURCE}`,
      );
    at = plugin.at;
  }
  const { paired, repo } = partTwo();
  const p = pairing();
  if (!paired) pairFrom(at, p, 'the plugin’s runner');
  // Paired by the install this setup started, now ended: said once (tell), and the record done with.
  const installed = paired && !!p && !p.alive;
  // This folder, for this product: allowed here once this computer is paired and that install has ended (bind does it
  // then, if it isn't yet); the person's line only where the runner here isn't the published one.
  if (!repo) {
    if (!paired || p?.alive)
      say(`allow: after pairing: bind allows this folder for ${c.product} once this computer is paired`);
    else sayAllow(c, allowHere(c), installed);
  } else if (installed) sayTell(c, true, false);
  if (installed) rmSync(PAIRING(), { force: true });
  say('next: bind');
}

/**
 * Wait, then check, in one command that fits Claude Code's ten minutes: the approval waits at most seven, the rest has
 * the remainder. Rerun once connected (nothing waiting), it does what comes after again, so a step that failed can.
 */
async function finish() {
  const until = Date.now() + 570_000;
  const folder = folderOf();
  if (existsSync(pendingOf(folder))) {
    if ((await wait(420)) !== 'connected') return;
    await check();
  } else {
    let c = null;
    try {
      c = connection();
    } catch {}
    if (!c) return say('setup: needed (nothing waits and no Rhesa connection for this folder; run start)');
    await check();
  }
  let c = null;
  try {
    c = connection();
  } catch {}
  afterConnect(c, until);
}

/** What pairing still takes, for bind to say: the page the runner opened, or the person's line. Never bare. */
function pairHint(c, p) {
  if (p?.alive) {
    const page = pairPageOf(c);
    return page ? `open ${page} and press Pair` : installLine(p.runner);
  }
  const at = claudeThere() ? pluginOf().at : null;
  return at && published(at)
    ? installLine(join(at, 'runner', 'rhesa-runner.mjs'))
    : 'follow "Install Rhesa’s runner" in https://rhesa.app/agents.md';
}

const SESSION_ID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
/** A session's short id in Rhesa, as the session hook makes it. */
const shortOf = (id) => id.replaceAll('-', '').slice(0, 8).toLowerCase();
const pause = (ms) => new Promise((r) => setTimeout(r, ms)); // honesty: waits to look again; moves nothing
/** The note Rhesa's Send a test note sends begins with these words (core's AGENT_SETUP.testNote; a lens holds them). */
const TEST_NOTE = 'Test from Rhesa.';
/** How notes come out of the session hook when more than one comes at once (session-hook.mjs). */
const NOTE_SEPARATOR = '\n\n---\n\n';
/** The note id in the part of the hook's words that is the test note, or null. */
function testNoteId(words) {
  for (const part of String(words ?? '').split(NOTE_SEPARATOR))
    if (part.includes(TEST_NOTE)) return /\bn-[a-z]{8}\b/.exec(part)?.[0] ?? null;
  return null;
}
/** Said once the session is checked in: what this session has, and what a new one gets. */
const RESTART_LINE =
  'Rhesa is connected. New sessions get its tools; to have them in this conversation, run `claude --continue`.';

/**
 * Claude Code: once this computer is paired and the folder allowed, check the session this runs in in, as its
 * SessionStart hook would, through the runner's own installed session hook and the runner's token (never this
 * connection's); post_update with that session, which asks Rhesa to tie this token to it; then wait for the person's test
 * note and acknowledge it. This session has no Rhesa tools and no note waiter of its own until it starts again: bind
 * says so, and that a restart is optional. Best effort: it checks in the session whose id Claude Code puts in this
 * command's environment, so the main session runs it (agents.md), never a subagent. Nothing here sends a note: only a
 * signed-in person does.
 */
async function bind() {
  let c = null;
  try {
    c = connection();
  } catch (err) {
    fail(`This folder’s connection can’t be read (${err?.message ?? err}). Run start again.`);
  }
  if (!c) fail('No Rhesa connection for this folder. Run start first.');
  if (c.client !== 'claude-code')
    return say(
      'bind: not-available (Claude Code only; Codex and Cursor take their hooks when a session starts)',
    );
  const sid = process.env.CLAUDE_CODE_SESSION_ID ?? '';
  if (!SESSION_ID.test(sid))
    return say(
      'bind: not-available (no Claude Code session id here; a new session in this folder checks in on its own)',
    );
  const token = tokenOrNull(c.account, c.store);
  if (!token) fail('This folder’s token can’t be read. Run start again.');
  const short = shortOf(sid);
  // An acknowledgement a run before couldn't send: the same note's id, sent again first.
  const ACK = join(HOME, `ack-${short}.json`);
  const owed = readOwnOrNull(ACK);
  if (typeof owed?.id === 'string' && /^n-[a-z]{8}$/.test(owed.id)) {
    const ack = await tool(c, token, 'post_update', {
      state: 'finished',
      doing: `Test received ${owed.id}`,
      session: short,
    });
    if (ack.ok) {
      rmSync(ACK, { force: true });
      say(`acknowledged ${owed.id}`);
      if (ack.text) say(`rhesa: ${ack.text}`);
      return say(RESTART_LINE);
    }
    return say(`acknowledge: no (${whyNot(ack)}); run bind again`);
  }
  // The whole command fits Claude Code's ten minutes: the wait for a note ends in time to stop its waiter cleanly.
  const until = Date.now() + Math.min(Number(flag('timeout') ?? 520), 520) * 1000;
  let allowTried = false;
  let allowed = false;
  for (;;) {
    const { paired, repo } = partTwo();
    if (repo && repo.product !== c.product)
      return say(`bind: paused (this folder is allowed for ${repo.product}, not ${c.product})`);
    const p = pairing();
    if (paired && repo) {
      // What setup did for the person, said once: the install it started, the folder it allowed.
      const installed = !!p;
      rmSync(PAIRING(), { force: true });
      sayTell(c, installed, allowed);
      break;
    }
    // The pairing this setup started ended without pairing: the person's line, each time bind looks (the record stays
    // until finish runs again or it pairs).
    if (!paired && p && !p.alive) return say(`still-waiting: pair (${endedWhy(p)})`);
    // Paired, and that install has ended: this folder allowed for this product, once (allowHere). Where it can't be,
    // why, or the person's line, said now rather than waited out.
    if (paired && !repo && !allowTried && !p?.alive) {
      allowTried = true;
      const a = allowHere(c);
      if (a.ok) {
        allowed = true;
        continue;
      }
      if (a.why) say(`allow: no (${a.why})`);
      return say(
        a.why
          ? 'still-waiting: allow (once that is fixed: rhesa-connect allow, then bind again)'
          : `still-waiting: allow (run in a terminal: ${allowLine(c)})`,
      );
    }
    if (Date.now() >= until)
      return say(
        paired
          ? `still-waiting: allow (run in a terminal: ${allowLine(c)})`
          : `still-waiting: pair (${pairHint(c, p)})`,
      );
    await pause(3000);
  }
  const hook = join(STATE, 'hooks', 'session-hook.mjs');
  if (!existsSync(hook))
    return say('bind: no (the runner’s session hook isn’t here; run the runner’s install again)');
  // Only the hook Rhesa publishes runs here (in Rhesa's own tests, a stand-in when they say so).
  if (sumOf(hook) !== HOOK_SHA && !(TESTING && process.env.MERLE_CONNECT_TEST_HOOK === '1'))
    return say(
      'bind: no (the installed hook isn’t the published one; update with the pair line finish gives, or follow "Install Rhesa’s runner" in https://rhesa.app/agents.md)',
    );
  const started = spawnSync(process.execPath, [hook, 'start'], {
    cwd: c.folder,
    input: JSON.stringify({
      session_id: sid,
      cwd: c.folder,
      hook_event_name: 'SessionStart',
      source: 'startup',
    }),
    encoding: 'utf8',
    timeout: 30_000,
  });
  let context = '';
  try {
    context = JSON.parse(
      String(started.stdout ?? '')
        .trim()
        .split('\n')
        .pop() ?? '',
    )?.hookSpecificOutput?.additionalContext;
  } catch {}
  if (typeof context !== 'string' || !context.includes(`as session ${short} `))
    return say(
      'bind: no (Rhesa didn’t check this session in; it may be unhooked, in Rhesa or on this computer)',
    );
  const tied = await tool(c, token, 'post_update', {
    state: 'finished',
    doing: 'Rhesa setup: connected',
    session: short,
  });
  if (!tied.ok) return say(`bind: no (${whyNot(tied)})`);
  // Rhesa took the update; it ties the token to the session only when the token's maker paired this computer.
  say(`checked-in ${short}`);
  if (tied.text) say(`rhesa: ${tied.text}`);
  const left = until - Date.now();
  if (left < 10_000) {
    say('test: still-waiting (run bind again to wait for the test note)');
    return say(RESTART_LINE);
  }
  // The hook's own waiter, as the plugin runs it at a turn's end: it takes a note for this session only, checked and
  // logged as every note, and exits 2 with its words. Never killed: when the time is up its pid file names another, and it
  // ends at its next look, as a newer waiter would end it.
  const mine = join(STATE, 'sessions', `wait-${short}.pid`);
  const started_at = Date.now();
  const got = await new Promise((done) => {
    const w = spawn(process.execPath, [hook, 'wait'], { cwd: c.folder, stdio: ['pipe', 'ignore', 'pipe'] });
    let words = '';
    w.stderr.on('data', (d) => {
      words += d;
    });
    const end = () => {
      try {
        writeFileSync(mine, 'ended', { mode: 0o600 });
      } catch {}
    };
    const t = setTimeout(end, left); // honesty: ends the wait for a note at its next look; moves nothing
    w.on('close', (code) => {
      clearTimeout(t);
      done({ code, words: words.trim() });
    });
    w.on('error', () => done({ code: null, words: '' }));
    w.stdin.end(
      JSON.stringify({ session_id: sid, cwd: c.folder, hook_event_name: 'Stop', stop_hook_active: false }),
    );
  });
  if (got.code !== 2) {
    // Ended on its own before its time: why, as far as this computer can tell.
    if (Date.now() - started_at < left - 1_000) {
      const { paired, repo } = partTwo();
      const why = !paired
        ? 'this computer isn’t paired any more'
        : !repo
          ? 'this folder isn’t allowed any more'
          : readOwnOrNull(join(STATE, 'sessions', `${short}.json`))?.unhooked
            ? 'this session is unhooked here; /rhesa hookup undoes it'
            : 'the session hook stopped without a note';
      say(`test: no (${why})`);
    } else
      say(
        'test: still-waiting (no test note yet. Press Send a test note in Rhesa, then run bind again. A note that never comes can mean the person who made this token didn’t pair this computer.)',
      );
    return say(RESTART_LINE);
  }
  say('note:');
  say(got.words);
  const id = testNoteId(got.words);
  if (id) {
    writePrivate(ACK, { id, at: Date.now() });
    const ack = await tool(c, token, 'post_update', {
      state: 'finished',
      doing: `Test received ${id}`,
      session: short,
    });
    if (ack.ok) {
      rmSync(ACK, { force: true });
      say(`acknowledged ${id}`);
      if (ack.text) say(`rhesa: ${ack.text}`);
    } else say(`acknowledge: no (${whyNot(ack)}); run bind again to send it`);
  }
  if (!id || got.words.split(NOTE_SEPARATOR).length > 1)
    say(
      'answer: a note from the person besides the test. Tell them here what you’ll do about it: this session has no Rhesa tools until it starts again.',
    );
  return say(RESTART_LINE);
}

function forget() {
  const folder = folderOf();
  let c;
  try {
    c = readOwn(connectionOf(folder));
  } catch (err) {
    fail(`This folder’s connection can’t be read (${err?.message ?? err}).`);
  }
  if (!c?.account) fail('No Rhesa connection for this folder.');
  if (!drop(c.account, c.store))
    fail(
      'The Secret Service didn’t take the token out (is a keyring unlocked?). Nothing changed. Run forget again.',
    );
  rmSync(connectionOf(folder), { force: true });
  // Claude Code's entry is shared by the repo's worktrees: it goes only with the last of them.
  if (c.client === 'claude-code' && !siblingsOf(folder).length)
    tryRun('claude', ['mcp', 'remove', 'rhesa', '-s', 'local'], { cwd: folder });
  say(`forgotten: ${c.as ?? c.product}. Revoke its token in Rhesa's Settings too.`);
}

/**
 * Claude Code's headers helper: the token of the folder Claude Code runs it in, and only for this connection's Rhesa,
 * twice over: the server the helper names, and the address Claude Code is about to call (it passes the entry's URL as
 * CLAUDE_CODE_MCP_SERVER_URL), so an entry whose URL was changed gets nothing. Anything else prints nothing.
 */
function headers() {
  const want = flag('server');
  const dest = process.env.CLAUDE_CODE_MCP_SERVER_URL;
  let c = null;
  try {
    // In a worktree of its own (a run Rhesa continued there, R-574), the repo's own checkout's connection, as the proxy
    // finds it: Claude Code shares the repo's one local-scope entry among its worktrees, and a resumed run starts in its
    // worktree, not the repo its first session started in (R-616 on the founder's Mac, 23 Dec 2026: no Rhesa tools).
    const main = mainOf(folderOf());
    c = connection() ?? (main ? connection(main) : null);
  } catch {}
  const ours = c?.client === 'claude-code' && want && c.server === want && dest === `${c.server}/mcp`;
  const token = ours ? tokenOrNull(c.account, c.store) : null;
  if (!token) fail('No Rhesa connection for Claude Code in this folder. Run the setup in it.');
  process.stdout.write(`${JSON.stringify({ Authorization: `Bearer ${token}` })}\n`);
}

/** A stdio MCP server for clients without a headers helper: each line in, one POST to Rhesa, its answers out. */
async function proxy() {
  // A folder the client couldn't fill in (an unexpanded ${...}) counts as none: the session's own folder is used.
  const given = flag('folder');
  let c = null;
  try {
    const dir = given && !given.includes('${') ? given : undefined;
    // In a worktree of its own (a Codex run Rhesa started, docs/runner.md), the repo's own checkout's connection.
    const main = mainOf(folderOf(dir));
    c = connection(dir) ?? (main ? connection(main) : null);
  } catch {}
  const server = serverOf(c?.server);
  let version;
  let queue = Promise.resolve();
  const lines = createInterface({ input: process.stdin });
  lines.on('line', (line) => {
    if (!line.trim()) return;
    queue = queue.then(async () => {
      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        return;
      }
      const token = c && tokenOrNull(c.account, c.store);
      const answer = (message) =>
        msg.id !== undefined &&
        process.stdout.write(
          `${JSON.stringify({ jsonrpc: '2.0', id: msg.id, error: { code: -32000, message } })}\n`,
        );
      if (!c) return answer('This folder isn’t connected to Rhesa. Run the setup in it.');
      if (!token) return answer('No Rhesa token kept for this folder. Run the setup again.');
      const out = await send(server, token, msg, version).catch(() => null);
      if (!out) return answer('Rhesa could not be reached.');
      if (out.status === 401)
        return answer('Rhesa refused the token. It may have been revoked: run the setup again.');
      if (out.status >= 400) return answer(`Rhesa answered ${out.status}.`);
      for (const m of out.messages) {
        if (msg.method === 'initialize') version = JSON.parse(m).result?.protocolVersion ?? version;
        process.stdout.write(`${m}\n`);
      }
    });
  });
}

/**
 * This folder allowed for this connection's product (allowHere), for any client, once this computer is paired: the one
 * way agents.md lets the agent allow a folder. Never over a folder allowed for another product, which stays the person's.
 */
function allowCmd() {
  let c = null;
  try {
    c = connection();
  } catch (err) {
    fail(`This folder’s connection can’t be read (${err?.message ?? err}). Run start again.`);
  }
  if (!c) fail('No Rhesa connection for this folder. Run start first.');
  // Before anything is read: under a $HOME a repo set, its runner.json could claim the folder is allowed.
  const here = whyNotHere();
  if (here) return say(`allow: no (${here})`);
  const { paired, repo } = partTwo();
  if (repo)
    return say(
      repo.product === c.product
        ? `allow: done: this folder is allowed for ${c.product}`
        : `allow: no (this folder is allowed for ${repo.product}, not ${c.product}; changing that is the person’s own)`,
    );
  const p = pairing();
  if (!paired || p?.alive)
    return say('allow: after pairing (pair this computer with Rhesa first, then run allow again)');
  // Paired by the install this setup started: said with the allow (tell), and the record done with.
  sayAllow(c, allowHere(c), !!p);
  if (p) rmSync(PAIRING(), { force: true });
}

/**
 * For any client, after agents.md's checked download (`$M/download`): pairs this computer as finish does for Claude
 * Code's plugin, starting that runner's install only when it and its hook hash to the published sums.
 */
function pairCmd() {
  // Before anything is read: under a $HOME a repo set, its runner.json could claim a pairing that never happened.
  const here = whyNotHere();
  if (here) return say(`pair: no (${here})`);
  const p = pairing();
  if (partTwo().paired) {
    say('pair: done: this computer is paired with Rhesa');
    // Paired by the install this setup started, now ended: said once (tell); allow then says the folder.
    if (p && !p.alive) {
      sayTell(null, true, false);
      rmSync(PAIRING(), { force: true });
    }
    return;
  }
  pairFrom(join(STATE, 'download'), p, 'the downloaded runner');
}

const commands = { start, wait, finish, bind, check, forget, headers, proxy, allow: allowCmd, pair: pairCmd };
if (!commands[cmd])
  fail(
    `rhesa-connect v${VERSION}: start, wait, finish, bind, pair, allow, check, forget, headers or proxy. See https://rhesa.app/agents.md`,
  );
await commands[cmd]();
