#!/usr/bin/env node
/**
 * After a tool (Claude Code's PostToolUse and PostToolUseFailure, every tool), when the person types (UserPromptSubmit),
 * or when Claude waits for them (the idle_prompt notification): if this session was waiting at the Mac on a permission
 * prompt (session-hook.mjs `waiting` left its marker), that prompt is over, so Rhesa stops showing it waiting. After a
 * tool, only the tool the prompt asked about counts: another one finishing alongside it doesn't. After a tool, too, a
 * prompt for exactly that call still waiting on Today (session-hook.mjs `ran`) was answered on the computer itself.
 *
 * Runs after every tool, so it loads nothing unless the marker is there: one look at a file, then out. Only then does it
 * load the session hook and tell Rhesa, with a short timeout. After post_update it also tells Rhesa where an agent's ask
 * was made (askedHere), and after any tool an ask it couldn't tell it of (bindAgain). It decides nothing about any tool,
 * and prints one thing only: a note of the person's, when the runner left word that one waits for this very session or
 * helper (session-hook.mjs `betweenNote`, R-238), so it is read before the agent's next step.
 */
import { readdirSync, readFileSync, statSync } from 'node:fs';
import { homedir } from 'node:os';
import { join, resolve } from 'node:path';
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
const HOME = process.env.RHESA_RUNNER_HOME ?? process.env.MERLE_RUNNER_HOME ?? placesOf().home;
/** Rhesa's own app hosts, as rhesa-runner.mjs PROD_URLS: hellomerle.com's, and rhesa.app's during the move. */
export const PROD_URLS = ['https://app.hellomerle.com', 'https://app.rhesa.app'];
/**
 * This Mac's own folder only with Rhesa's own app hosts: a hook run for any other Rhesa (a test) with no folder of its
 * own writes nothing (the P0 of 22 Nov; rhesa-runner.mjs homeRefusal).
 */
const OFF =
  (process.env.RHESA_RUNNER_HOME ?? process.env.MERLE_RUNNER_HOME) === undefined &&
  (process.env.RHESA_URL ?? process.env.MERLE_URL) !== undefined &&
  !PROD_URLS.includes(process.env.RHESA_URL ?? process.env.MERLE_URL);
const SESSION_ID = /^[A-Za-z0-9-]{8,64}$/;

async function main() {
  let input = {};
  try {
    const v = JSON.parse(readFileSync(0, 'utf8'));
    if (v && typeof v === 'object') input = v;
  } catch {}
  const session = input.session_id;
  if (typeof session !== 'string' || !SESSION_ID.test(session)) return;
  // After post_update, by any name it is installed under, or ask under Rhesa's own two names only: tell Rhesa where the
  // ask was made (session-hook.mjs askedHere), beside ending a prompt, never before it, so a slow Rhesa can't hold the
  // hook past its five seconds.
  const asked =
    input.hook_event_name === 'PostToolUse' &&
    /^mcp__(?:[A-Za-z0-9_-]+__post_update|(?:rhesa|plugin_rhesa_rhesa)__ask)$/.test(
      String(input.tool_name ?? ''),
    )
      ? import('./session-hook.mjs').then((h) => h.askedHere(input)).catch(() => 0)
      : null;
  let marker = true;
  try {
    statSync(join(HOME, 'sessions', `${session}.waiting`));
  } catch {
    marker = false;
  }
  const afterTool = input.hook_event_name === 'PostToolUse' || input.hook_event_name === 'PostToolUseFailure';
  // A prompt for this very call still on Today (session-hook.mjs `ran`): the person answered it on the computer.
  // And an ask Rhesa wasn't told of when it was made (session-hook.mjs `bindAgain`): told again now.
  let prompts = false;
  let asks = false;
  let note = false;
  if (afterTool)
    try {
      const names = readdirSync(join(HOME, 'sessions'));
      prompts = names.some((n) => n.startsWith(`${session}.prompt-`));
      asks = names.some((n) => n.startsWith(`${session}.ask-`));
      // Whose it is, the hook it loads says: the session's own never goes to a helper, nor a helper's to another.
      note =
        input.hook_event_name === 'PostToolUse' &&
        names.some((n) => n.startsWith(`${session}.`) && n.endsWith('.note'));
    } catch {}
  await Promise.all([
    asked,
    marker ? import('./session-hook.mjs').then((h) => h.answered(input, !afterTool)) : null,
    asks ? import('./session-hook.mjs').then((h) => h.bindAgain(input)) : null,
    prompts ? import('./session-hook.mjs').then((h) => h.ran(input)) : null,
    note ? import('./session-hook.mjs').then((h) => h.betweenNote(input)) : null,
  ]);
}

// A hook that fails says nothing: the session goes on, and its next check-in clears what Rhesa shows.
if (!OFF && process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url))
  main().then(
    () => process.exit(0),
    () => process.exit(0),
  );
