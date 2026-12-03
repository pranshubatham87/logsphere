// Alerting service: list rules and destinations, plus create/delete churn of one rule per connection.
import { parseArgs, helpAndExit, loadState, tenantsFor, assertLocal, run, bearer, rid } from './lib.mjs';

const args = parseArgs(process.argv.slice(2));
if (args.help) helpAndExit('Usage: node alerting.mjs [options]\nGET alerts and destinations, and create followed by delete of a rule (the per-project rule quota is 50, deletes keep it bounded). Default connections: 12.');

const state = loadState();
assertLocal(state, args);
const tenants = tenantsFor(state, args);

const requests = tenants.flatMap((tenant) => {
  const headers = { 'content-type': 'application/json', ...bearer(tenant.pat) };
  const ruleBody = () => JSON.stringify({
    name: `churn-${rid()}`, enabled: false, window_seconds: 300,
    condition: { field: 'level', operator: 'equals', value: 'ERROR' },
    threshold: { operator: 'greater_than', value: 1000 }, severity: 'warning', cooldown_seconds: 600, destination_ids: [],
  });
  return [
    { method: 'GET', path: `/v1/projects/${tenant.project_id}/alerts`, headers },
    { method: 'GET', path: `/v1/projects/${tenant.project_id}/destinations`, headers },
    { method: 'POST', path: `/v1/projects/${tenant.project_id}/alerts`, headers,
      setupRequest(req) { req.body = ruleBody(); return req; },
      onResponse(status, body, context) { try { context.ruleId = status === 201 ? JSON.parse(body).id : undefined; } catch { context.ruleId = undefined; } } },
    { method: 'DELETE', path: '/v1/alerts/00000000-0000-0000-0000-000000000000', headers,
      setupRequest(req, context) {
        if (!context.ruleId) { req.method = 'GET'; req.path = `/v1/projects/${tenant.project_id}/alerts`; }
        else req.path = `/v1/alerts/${context.ruleId}`;
        return req;
      } },
  ];
});

await run('alerting', args, { url: state.urls.alerting, connections: 12, requests });
