// Run every service test in turn with the same profile: node run-all.mjs --profile load
import { spawn } from 'node:child_process';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
const passthrough = process.argv.slice(2);
if (passthrough.includes('--help') || passthrough.includes('-h')) {
  console.log('Usage: node run-all.mjs [--profile smoke|load|million|stress] [--amount N] [--allow-remote]\nRuns ingest, otlp, query, usage, alerting, control and users in order, then prints which ones reported failures.');
  process.exit(0);
}
const steps = ['ingest', 'otlp', 'query', 'usage', 'alerting', 'control', 'users'];
const outcome = {};
for (const step of steps) {
  console.log(`\n######## ${step} ########`);
  const code = await new Promise((resolve) => {
    spawn(process.execPath, [join(here, `${step}.mjs`), ...passthrough], { stdio: 'inherit' }).on('exit', resolve);
  });
  outcome[step] = code === 0 ? 'ok' : `exit ${code}`;
}
console.log('\n######## summary ########');
for (const [step, result] of Object.entries(outcome)) console.log(`${step.padEnd(10)} ${result}`);
process.exitCode = Object.values(outcome).every((r) => r === 'ok') ? 0 : 1;
