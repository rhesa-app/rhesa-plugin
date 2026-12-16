#!/usr/bin/env node
/**
 * The pause gate (docs/sessions.md, Pause): Claude Code's PreToolUse hook, before every tool of every session.
 *
 * While the session's own pause file is on this Mac (written only by the Rhesa runner, from a Pause the person who
 * paired the Mac pressed in Rhesa), it refuses the tool: `permissionDecision: "deny"`, so the tool never runs.
 * - The first refusal of a pause asks Claude to end its turn in one line. Its turn then ends as any turn does, so the
 *   session's Stop hooks run and its waiting hook is there to wake it with a note after Resume.
 * - Any later refusal of the same pause also says `continue: false`, which ends the turn whatever Claude wanted next.
 * Tried on Claude Code 2.1.325 (15 Nov 2026): `continue: false` alone still runs the tool and ends the turn after it,
 * and its turn ends without the Stop hooks; deny alone with that reason, Claude ended its turn after one refusal and
 * the Stop hooks ran. Not paused, it prints nothing and the tool goes on as it would have.
 *
 * Its only answer is deny: it never allows or asks, so it can't approve a tool call or change one. It looks at one
 * local file, asks nothing of Rhesa, the network or the Keychain, and loads nothing it doesn't need, so it adds no wait
 * to a tool call. A pause file it can't look at counts as paused. Each refused tool is a line in the runner's log here.
 *
 * Its paths are the runner's (rhesa-runner.mjs HOME and LOG); tests/install/pause.test.ts holds them equal.
 */
import { createHash } from 'node:crypto';
import {
  appendFileSync,
  closeSync,
  constants,
  fstatSync,
  linkSync,
  mkdirSync,
  openSync,
  readFileSync,
  readSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

// Each setting under either name, Rhesa's or Merle's as it was until 28 Nov 2026: one set both ways that disagrees stops
// here, before anything is read, so a harness's MERLE_* never loses to a RHESA_* left in the shell. Run as the gate, it
// refuses the tool, as a pause would: exit 1 would only be a warning, and the tool would run. Imported (the runner,
// session-hook.mjs), it leaves the stop to the file that imported it.
const asGate = !!process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
for (const k of Object.keys(process.env)) {
  const old = process.env[`MERLE_${k.slice(6)}`];
  if (k.startsWith('RHESA_') && old !== undefined && old !== process.env[k]) {
    const why = `${k} and MERLE_${k.slice(6)} disagree. Set one of them.`;
    if (!asGate) break;
    const deny = { hookEventName: 'PreToolUse', permissionDecision: 'deny', permissionDecisionReason: why };
    process.stdout.write(`${JSON.stringify({ hookSpecificOutput: deny })}\n`);
    process.stderr.write(`${why}\n`);
    process.exit(2);
  }
}

/**
 * The runner's folder and logs on this system, as rhesa-runner.mjs placesOf has them (a test holds them equal): a Mac's
 * ~/Library, else ~/.local/state/rhesa (fixed, never $XDG_STATE_HOME). Its own copy, so this hook imports nothing but
 * Node's own.
 */
export function placesOf(platform = process.platform, _env = process.env, home = homedir()) {
  if (platform === 'darwin')
    return {
      home: join(home, 'Library', 'Application Support', 'Rhesa'),
      logs: join(home, 'Library', 'Logs', 'Rhesa'),
    };
  return {
    home: join(home, '.local', 'state', 'rhesa'),
    logs: join(home, '.local', 'state', 'rhesa', 'logs'),
  };
}
export const HOME = process.env.RHESA_RUNNER_HOME ?? process.env.MERLE_RUNNER_HOME ?? placesOf().home;
export const LOG =
  process.env.RHESA_RUNNER_LOG ?? process.env.MERLE_RUNNER_LOG ?? join(placesOf().logs, 'runner.jsonl');
const SESSION_ID = /^[A-Za-z0-9-]{8,64}$/;

/**
 * Whether this session is paused here: its pause file is there. Only looked at, never opened, so nothing put in its
 * place can hold a tool call up. One that is there but can't be looked at counts as paused too.
 */
export function pausedHere(session, agent) {
  if (typeof session !== 'string' || !SESSION_ID.test(session)) return false;
  try {
    statSync(join(HOME, 'sessions', agent ? `${session}.${agent}.paused` : `${session}.paused`));
    return true;
  } catch (err) {
    // Not there, or no sessions folder for it to be in: not paused. Anything else in the way: paused.
    return err?.code !== 'ENOENT' && err?.code !== 'ENOTDIR';
  }
}

/**
 * Whether this is the pause's first refusal: true once, when its marker is made (O_EXCL, so only one call can). The
 * runner takes the marker away with each new pause and each resume. One it can't make counts as a later refusal.
 */
const firstRefusal = (session, agent) => {
  try {
    closeSync(
      openSync(join(HOME, 'sessions', agent ? `${session}.${agent}.held` : `${session}.held`), 'wx', 0o600),
    );
    return true;
  } catch {
    return false;
  }
};

/** Polite refusals a helper gets under the session's own pause, before its turn is ended for it. */
const HELPER_POLITE = 3;
/**
 * Under the session's own pause, a helper's refusal is polite (deny alone) its first few times, then ends its turn: a
 * helper that ignores "end your turn" can't keep the session making model calls (the security lens). Each counted
 * marker counts only for this pause: it holds this pause's stamp (pauseStamp), and one holding another is from a pause
 * before, so it is made again (taken away, then made new, never following a link put in its place). Never by times: a
 * wall clock that steps back after the pause was written (a virtual machine's clock set again) made this pause's own
 * markers look older than it, and the helper's refusals stayed polite.
 */
const helperPolite = (session, agent) => {
  const stamp = pauseStamp(session);
  for (let k = 1; k <= HELPER_POLITE; k++) {
    const marker = join(HOME, 'sessions', `${session}.${agent}.${k}.held`);
    if (stampOf(marker) === stamp) continue;
    const tmp = `${marker}.${process.pid}.tmp`;
    try {
      rmSync(tmp, { force: true });
      writeFileSync(tmp, stamp, { mode: 0o600, flag: 'wx' });
      rmSync(marker, { force: true });
      // Linked in whole, so another of its calls never reads a marker half made.
      linkSync(tmp, marker);
      return true;
    } catch (err) {
      // Another of its calls made this one first (two tools at once): this one takes the next, never a harder refusal.
      if (err?.code === 'EEXIST') continue;
      return false; // one it can't make counts as spent: refusing harder is the safe way
    } finally {
      try {
        rmSync(tmp, { force: true });
      } catch {} // a folder put where its file goes: the count already said what it says
    }
  }
  return false;
};
/**
 * A small regular file of its own, read from one open descriptor: never through a link, never waiting on a FIFO put in
 * its place, never more than `max` bytes; its stat and bytes, or null for anything else.
 */
const readSmall = (at, max) => {
  let fd;
  try {
    fd = openSync(at, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > max) return null;
    const buf = Buffer.alloc(max + 1);
    const n = readSync(fd, buf, 0, max + 1, 0);
    return n > max ? null : { st, bytes: buf.subarray(0, n) };
  } catch {
    return null;
  } finally {
    if (fd !== undefined)
      try {
        closeSync(fd);
      } catch {}
  }
};
/**
 * This pause as the disk holds it: the file the runner wrote for it (a new one each pause, renamed into place) and its
 * words, as a hash. One that can't be read has the stamp "", so the count goes on as it would.
 */
const pauseStamp = (session) => {
  const r = readSmall(join(HOME, 'sessions', `${session}.paused`), 4096);
  return r ? createHash('sha256').update(`${r.st.dev}:${r.st.ino}:`).update(r.bytes).digest('hex') : '';
};
/** What a marker holds (a stamp is 64 hex characters: anything longer is no stamp); null when it can't be read. */
const stampOf = (marker) => readSmall(marker, 64)?.bytes.toString('utf8') ?? null;

const WHY =
  'Paused from Rhesa by the person who paired this Mac. No tool runs until they press Resume on this session in Rhesa, under Agents.';
/** What Claude Code reads back at the first refusal: the tool refused, and end the turn now. */
export const FIRST = {
  hookSpecificOutput: {
    hookEventName: 'PreToolUse',
    permissionDecision: 'deny',
    permissionDecisionReason: `${WHY} Don’t try another tool: end your turn now in one line.`,
  },
};
/** At any later refusal: the tool refused and the turn over, whatever Claude wanted next. */
export const PAUSED = {
  continue: false,
  stopReason: 'Paused from Rhesa.',
  hookSpecificOutput: {
    hookEventName: 'PreToolUse',
    permissionDecision: 'deny',
    permissionDecisionReason: WHY,
  },
};

function main() {
  let input = {};
  try {
    const v = JSON.parse(readFileSync(0, 'utf8'));
    if (v && typeof v === 'object') input = v;
  } catch {}
  const session = input.session_id;
  // Inside a teammate or a subagent (Claude Code's `agent_id`): its own pause file too, by its row key (event.mjs subOf),
  // so one teammate is held while the session's thread and the others go on. The session's pause holds
  // them all.
  const agent =
    typeof input.agent_id === 'string' && input.agent_id
      ? `sub-${createHash('sha256')
          .update(`${session}:${input.agent_id.slice(0, 200)}`)
          .digest('hex')
          .slice(0, 8)}`
      : null;
  const held = pausedHere(session) ? null : agent && pausedHere(session, agent) ? agent : undefined;
  if (held === undefined) return;
  // Each its own first refusal: the thread's marker is the session's, a teammate's its own, so a teammate held by the
  // session's pause never spends the thread's polite one (steer coverage 2.5). Under the session's pause a helper's are
  // counted for that pause (helperPolite).
  const first = !agent ? firstRefusal(session, null) : held === agent ? firstRefusal(session, agent) : false;
  try {
    // A folder of a test's own never writes this Mac's own log (the P0 of 22 Nov): its line needs a log of its own.
    if (
      (process.env.RHESA_RUNNER_HOME ?? process.env.MERLE_RUNNER_HOME) !== undefined &&
      (process.env.RHESA_RUNNER_LOG ?? process.env.MERLE_RUNNER_LOG) === undefined
    )
      throw 0;
    mkdirSync(dirname(LOG), { recursive: true });
    const tool = String(input.tool_name ?? '')
      .replace(/[^\w.:-]/g, '')
      .slice(0, 64);
    appendFileSync(
      LOG,
      `${JSON.stringify({ at: new Date().toISOString(), event: 'paused tool', session, ...(held ? { agent: held } : {}), tool, first })}\n`,
      { mode: 0o600 },
    );
  } catch {} // the pause holds even when its line can't be written: refusing is the safe way
  // Inside a teammate held by its own pause, a deny alone: `continue: false` there was never tried on Claude Code and
  // could end the session's own turn, which goes on while one teammate is held.
  // Under its own pause, a helper's refusal is always a deny alone; under the session's, a deny alone a few times first.
  // The deny is decided here whatever the count does: a count that throws is the harder refusal, never no answer.
  let polite = false;
  try {
    polite = first || (agent ? held === agent || helperPolite(session, agent) : false);
  } catch {}
  process.stdout.write(`${JSON.stringify(polite ? FIRST : PAUSED)}\n`);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) main();
