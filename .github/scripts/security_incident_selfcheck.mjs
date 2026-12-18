import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import test from 'node:test';

// Exercise the actual reviewed workflow, not a second implementation of its
// incident logic. This runs only in existing read-only source-validation jobs.
const workflow = readFileSync(new URL('../workflows/security.yml', import.meta.url), 'utf8');
const jobs = workflow.split('\n  security-incident:\n');
assert.equal(jobs.length, 2, 'exactly one security incident job is required');
const job = jobs[1].split(/\n  [A-Za-z0-9_-]+:/, 1)[0];
const conditions = [...job.matchAll(/^    if: (.+)$/gm)].map((match) => match[1]);
assert.equal(conditions.length, 1, 'one job-level event boundary is required');
const allowed = new Function('github', 'always', 'return (' + conditions[0] + ');');
const scriptParts = job.split('          script: |\n');
assert.equal(scriptParts.length, 2, 'one actual incident script is required');
const script = scriptParts[1].split('\n').map((line) => {
  if (!line.trim()) return '';
  assert.ok(line.startsWith('            '), 'unexpected incident script indentation');
  return line.slice(12);
}).join('\n');
const AsyncFunction = Object.getPrototypeOf(async function () {}).constructor;
const execute = new AsyncFunction('github', 'context', 'core', 'process', script);
const marker = '<!-- security-scan-incident:v1 -->';
const incident = () => ({ number: 17, body: marker, state: 'open' });

async function runIncident({ gate = 'success', current = 'a'.repeat(40), issues = [] } = {}) {
  const calls = [], warnings = [];
  const listForRepo = () => {};
  const github = {
    rest: {
      git: {
        async getRef(request) {
          assert.equal(request.ref, 'heads/main');
          return { data: { object: { sha: current } } };
        },
      },
      issues: {
        listForRepo,
        async create(request) { calls.push({ method: 'create', request }); },
        async createComment(request) { calls.push({ method: 'comment', request }); },
        async update(request) { calls.push({ method: 'update', request }); },
      },
    },
    async paginate(method, request) {
      assert.equal(method, listForRepo);
      assert.equal(request.state, 'open');
      assert.equal(request.per_page, 100);
      return issues;
    },
  };
  const context = { repo: { owner: 'fixture-owner', repo: 'fixture-repo' }, sha: 'a'.repeat(40), runId: 41 };
  await execute(github, context, { warning: (message) => warnings.push(message) }, { env: { GATE_RESULT: gate } });
  return { calls, warnings, context };
}

test('actual event boundary admits only exact-main push/schedule/dispatch and requires always()', () => {
  for (const event_name of ['push', 'schedule', 'workflow_dispatch', 'pull_request', 'pull_request_target', 'workflow_run']) {
    for (const ref of ['refs/heads/main', 'refs/heads/feature', 'refs/pull/42/merge']) {
      const expected = ref === 'refs/heads/main' && ['push', 'schedule', 'workflow_dispatch'].includes(event_name);
      assert.equal(allowed({ event_name, ref }, () => true), expected, event_name + ' ' + ref);
      assert.equal(allowed({ event_name, ref }, () => false), false);
    }
  }
});

test('successful exact-main scan closes only the existing durable incident with its proof comment', async () => {
  const result = await runIncident({ issues: [incident(), { number: 19, body: 'unrelated' }] });
  assert.deepEqual(result.calls.map((call) => call.method), ['comment', 'update']);
  assert.equal(result.calls[0].request.issue_number, 17);
  assert.match(result.calls[0].request.body, /Resolved by successful security gate on exact main/);
  assert.ok(result.calls[0].request.body.includes(result.context.sha));
  assert.equal(result.calls[1].request.issue_number, 17);
  assert.equal(result.calls[1].request.state, 'closed');
  assert.equal(result.calls[1].request.state_reason, 'completed');
});

test('successful exact-main scan with no incident performs no mutation', async () => {
  assert.deepEqual((await runIncident()).calls, []);
});

test('failed exact-main scan creates one actionable incident and never closes it', async () => {
  const result = await runIncident({ gate: 'failure' });
  assert.deepEqual(result.calls.map((call) => call.method), ['create']);
  assert.ok(result.calls[0].request.body.includes(marker));
  assert.ok(result.calls[0].request.body.includes(result.context.sha));
  assert.match(result.calls[0].request.body, /Do not bypass the security gate/);
});

test('failed existing incident is updated with evidence rather than duplicated or closed', async () => {
  const result = await runIncident({ gate: 'failure', issues: [incident()] });
  assert.deepEqual(result.calls.map((call) => call.method), ['comment']);
  assert.match(result.calls[0].request.body, /remains failed on exact main/);
});

test('cancelled/skipped/timed-out/unknown aggregate cannot resolve an incident', async () => {
  for (const gate of ['cancelled', 'skipped', 'timed_out', '', 'unknown']) {
    const result = await runIncident({ gate, issues: [incident()] });
    assert.deepEqual(result.calls.map((call) => call.method), ['comment']);
    assert.match(result.calls[0].request.body, /remains failed/);
  }
});

test('a stale SHA is refused before any issue mutation even after a successful scan', async () => {
  for (const gate of ['success', 'failure']) {
    const result = await runIncident({ gate, current: 'b'.repeat(40), issues: [incident()] });
    assert.deepEqual(result.calls, []);
    assert.equal(result.warnings.length, 1);
    assert.match(result.warnings[0], /current main/);
  }
});

test('duplicate active incidents fail closed and PR marker lookalikes are ignored', async () => {
  await assert.rejects(() => runIncident({ issues: [incident(), { ...incident(), number: 18 }] }), /Duplicate active security incidents/);
  const result = await runIncident({ issues: [{ ...incident(), pull_request: {} }] });
  assert.deepEqual(result.calls, []);
});
