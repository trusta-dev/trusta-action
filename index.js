// Trusta GitHub Action — no dependencies, uses native fetch (Node 20+)

const core = require('@actions/core');

async function run() {
  const apiUrl = (core.getInput('api_url') || 'https://api.trusta.dev').replace(/\/$/, '');
  const projectId = core.getInput('project_id');
  const repoUrlInput = core.getInput('repo_url');

  const secret = process.env['TRUSTA_COLLECTOR_SECRET'];
  if (!secret) {
    core.setFailed('TRUSTA_COLLECTOR_SECRET environment variable is not set.');
    return;
  }

  if (!projectId) {
    core.setFailed('project_id input is required.');
    return;
  }

  // Auto-detect repo URL from GitHub Actions context
  const repoUrl =
    repoUrlInput ||
    (process.env['GITHUB_REPOSITORY']
      ? `https://github.com/${process.env['GITHUB_REPOSITORY']}`
      : null);

  const runId = process.env['GITHUB_RUN_ID'] ?? 'unknown';
  const sha = process.env['GITHUB_SHA'] ?? 'unknown';
  const ref = process.env['GITHUB_REF_NAME'] ?? process.env['GITHUB_REF'] ?? 'unknown';
  const workflow = process.env['GITHUB_WORKFLOW'] ?? 'unknown';
  const actor = process.env['GITHUB_ACTOR'] ?? 'unknown';
  const observedAt = new Date().toISOString();
  const sourceRef = `run-${runId}`;

  const headers = {
    'Content-Type': 'application/json',
    Authorization: `Bearer ${secret}`,
  };

  // 1. Heartbeat — marks the collector as live
  try {
    core.info('Sending heartbeat to Trusta...');
    const heartbeatRes = await fetch(
      `${apiUrl}/ingest/evidence`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          projectId,
          evidenceType: 'signal_detection',
          sourceType: 'github_actions',
          sourceRef,
          observedAt,
          payload: { type: 'heartbeat', runId, actor },
        }),
      },
    );

    if (!heartbeatRes.ok) {
      const text = await heartbeatRes.text().catch(() => '');
      core.warning(`Heartbeat request failed (${heartbeatRes.status}): ${text}`);
    } else {
      core.info('Heartbeat sent.');
    }
  } catch (err) {
    core.warning(`Heartbeat request error: ${err instanceof Error ? err.message : String(err)}`);
  }

  // 2. Build provenance evidence
  try {
    core.info('Sending build provenance evidence to Trusta...');
    const payload = {
      runId,
      sha,
      ref,
      workflow,
      actor,
      ...(repoUrl ? { repoUrl } : {}),
    };

    const evidenceRes = await fetch(
      `${apiUrl}/ingest/evidence`,
      {
        method: 'POST',
        headers,
        body: JSON.stringify({
          projectId,
          evidenceType: 'build_provenance',
          sourceType: 'github_actions',
          sourceRef,
          observedAt,
          payload,
        }),
      },
    );

    if (!evidenceRes.ok) {
      const text = await evidenceRes.text().catch(() => '');
      core.warning(`Evidence ingest failed (${evidenceRes.status}): ${text}`);
    } else {
      const data = await evidenceRes.json();
      core.info(`Build evidence recorded (id: ${data?.record?.id ?? 'unknown'}).`);
    }
  } catch (err) {
    core.warning(`Evidence ingest error: ${err instanceof Error ? err.message : String(err)}`);
  }

  core.info(`Trust profile: https://app.trusta.dev`);
}

run().catch((err) => {
  core.setFailed(`Trusta action failed: ${err instanceof Error ? err.message : String(err)}`);
});
