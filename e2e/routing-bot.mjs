/**
 * Routing-lab Mineflayer bot for VeloAuth 1.6.4 (PR #94).
 *
 * Usage:
 *   node e2e/routing-bot.mjs TCP_HOST PORT USERNAME FAKE_HOST A|B|AUTH
 *       [--recovery] [--wait-seconds N]
 *
 * The TCP connection always targets TCP_HOST:PORT; FAKE_HOST is sent only in the
 * Minecraft handshake, so the proxy sees the requested virtual host without DNS.
 * The bot registers a fresh account with a per-process random password, then
 * asserts the expected NanoLimbo join marker.
 *
 * AUTH means: stay connected on the auth server for --wait-seconds (default 12) and
 * assert neither backend marker arrived. --recovery prints AUTH_REACHED after
 * registration and then waits up to 45 s for the expected marker (A or B).
 *
 * Exit code 0 and "ROUTING PASS ..." on success; 1 with a transcript on failure.
 */

import { randomBytes } from 'node:crypto';
import mineflayer from 'mineflayer';

// Throwaway lab account only, never printed. Upper, lower, digit and symbol keep
// it inside VeloAuth's default 8-72 character password policy.
const PASSWORD = `Lab${randomBytes(16).toString('hex')}A1!`;
// NanoLimbo 1.13.0 maps 1.20.4 to its V1_20_3 protocol. In this lab, Velocity
// 4.3.1 server switches to that backend intermittently fail with a configuration-
// state packet decode error. 1.20.2 is the closest NanoLimbo-supported version
// whose transfers are stable, so it is the lab default (override with
// VELOAUTH_BOT_VERSION for diagnosis).
const BOT_VERSION = process.env.VELOAUTH_BOT_VERSION || '1.20.2';
const AUTH_PROMPT_TIMEOUT_MS = 30_000;
const REGISTER_TIMEOUT_MS = 20_000;
const MARKER_TIMEOUT_MS = 30_000;
const RECOVERY_TIMEOUT_MS = 45_000;
const GLOBAL_TIMEOUT_MS = 150_000;

const MARKER_A = 'LAB_A';
const MARKER_B = 'LAB_B';
// Word-boundary regex literals keep LAB_AUTH from matching the LAB_A marker.
const MARKER_PATTERNS = { A: /\bLAB_A\b/, B: /\bLAB_B\b/ };

function markerPatternFor(value) {
  switch (value) {
    case 'A':
      return MARKER_PATTERNS.A;
    case 'B':
      return MARKER_PATTERNS.B;
    default:
      return null;
  }
}

function usage(message) {
  console.error(`routing-bot: ${message}`);
  console.error('usage: node e2e/routing-bot.mjs TCP_HOST PORT USERNAME FAKE_HOST A|B|AUTH [--recovery] [--wait-seconds N]');
  process.exit(2);
}

const argv = process.argv.slice(2);
if (argv.length < 5) usage('missing arguments');
const [tcpHost, portArg, username, fakeHost, expect] = argv;
const port = Number(portArg);
if (!tcpHost || !Number.isInteger(port) || port < 1 || port > 65535) usage('invalid TCP host/port');
if (!/^[A-Za-z0-9_]{1,16}$/.test(username)) usage('username must be 1-16 ASCII letters/digits/underscore');
if (!fakeHost) usage('fakeHost must not be empty');
if (!['A', 'B', 'AUTH'].includes(expect)) usage('expect must be A, B or AUTH');

let recovery = false;
let waitSeconds = 12;
const extraArgv = argv.slice(5)[Symbol.iterator]();
for (const arg of extraArgv) {
  if (arg === '--recovery') {
    recovery = true;
  } else if (arg === '--wait-seconds') {
    const { done, value } = extraArgv.next();
    if (done || !/^\d+$/.test(value)) usage('--wait-seconds requires a non-negative integer');
    waitSeconds = Number(value);
    if (waitSeconds > 120) usage('--wait-seconds must be <= 120');
  } else {
    usage(`unknown argument: ${arg}`);
  }
}
if (recovery && expect === 'AUTH') usage('--recovery cannot be combined with expect=AUTH (recovery waits for A or B)');

const expectedMarker = expect === 'A' ? MARKER_A : expect === 'B' ? MARKER_B : null;
const expectedPattern = markerPatternFor(expect);
const transcript = [];
let finished = false;
let connected = false;
let authReached = false;
let registered = false;
let markerSeen = false;
let kickReason = null;
let endReason = null;

const bot = mineflayer.createBot({
  host: tcpHost,
  port,
  username,
  fakeHost,
  auth: 'offline',
  version: BOT_VERSION,
  checkTimeoutInterval: 60_000,
});

function finish(ok, reason) {
  if (finished) return;
  finished = true;
  const label = `[${expect}/${username}]`;
  if (ok) {
    console.log(`ROUTING PASS ${label} ${reason}`);
    process.exit(0);
  }
  console.error(`ROUTING FAIL ${label} ${reason}`);
  console.error('--- transcript ---');
  for (const line of transcript) console.error(`  ${line}`);
  console.error('--- end transcript ---');
  if (kickReason !== null) console.error(`kicked: ${JSON.stringify(kickReason)}`);
  if (endReason !== null) console.error(`ended: ${JSON.stringify(endReason)}`);
  process.exit(1);
}

function note(line) {
  transcript.push(line);
  if (transcript.length > 400) transcript.shift();
}

function hasMarker(pattern) {
  return pattern !== null && transcript.some((line) => pattern.test(line));
}

function fail(reason) {
  finish(false, reason);
}

bot.on('login', () => {
  connected = true;
  note('[login]');
});
bot.on('spawn', () => note('[spawn]'));
bot.on('error', (error) => {
  if (!finished) fail(`bot error: ${error.message}`);
});
bot.on('kicked', (reason) => {
  kickReason = reason;
  if (!finished) fail('kicked by proxy');
});
bot.on('end', (reason) => {
  endReason = reason;
  if (!finished) fail('connection ended');
});
bot.on('messagestr', (message) => {
  if (typeof message !== 'string') return;
  note(message);
  if (/\/register|\/login/i.test(message) && !authReached) {
    authReached = true;
    console.log('AUTH_REACHED');
  }
  if (/registered successfully/i.test(message)) registered = true;
  if (expectedMarker && hasMarker(expectedPattern)) markerSeen = true;
});

function waitFor(description, timeoutMs, predicate) {
  return new Promise((resolve, reject) => {
    if (predicate()) {
      resolve();
      return;
    }
    const timer = setTimeout(() => {
      bot.removeListener('messagestr', onMessage);
      bot.removeListener('error', onError);
      reject(new Error(`timed out after ${timeoutMs}ms waiting for: ${description}`));
    }, timeoutMs);
    function cleanup() {
      clearTimeout(timer);
      bot.removeListener('messagestr', onMessage);
      bot.removeListener('error', onError);
    }
    function onMessage() {
      if (predicate()) {
        cleanup();
        resolve();
      }
    }
    function onError(error) {
      cleanup();
      reject(new Error(`connection failed while waiting for ${description}: ${error.message}`));
    }
    bot.on('messagestr', onMessage);
    bot.on('error', onError);
  });
}

function delay(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function run() {
  await waitFor('protocol login', AUTH_PROMPT_TIMEOUT_MS, () => connected);
  await waitFor('auth instructions', AUTH_PROMPT_TIMEOUT_MS, () => authReached);

  note('/register [password redacted]');
  bot.chat(`/register ${PASSWORD} ${PASSWORD}`);
  await waitFor('registration success', REGISTER_TIMEOUT_MS, () => registered || markerSeen);
  if (expect === 'AUTH' && !registered) fail('registration did not succeed while staying on auth');

  if (expect === 'AUTH') {
    const startedAt = Date.now();
    await delay(waitSeconds * 1000);
    if (!connected) fail(`disconnected after ${Date.now() - startedAt}ms of auth waiting`);
    if (hasMarker(MARKER_PATTERNS.A) || hasMarker(MARKER_PATTERNS.B)) fail('a backend marker appeared while expecting AUTH');
    finish(true, `stayed on auth for ${waitSeconds}s; no backend marker`);
    return;
  }

  if (recovery) {
    await waitFor(`${expect} marker after recovery`, RECOVERY_TIMEOUT_MS, () => markerSeen);
  } else {
    await waitFor(`${expect} marker`, MARKER_TIMEOUT_MS, () => markerSeen);
  }
  finish(true, `landed on ${expect} (${expectedMarker})`);
}

setTimeout(() => fail('global bot timeout'), GLOBAL_TIMEOUT_MS).unref();

run().catch((error) => fail(error.message));
