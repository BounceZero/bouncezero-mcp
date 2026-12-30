#!/usr/bin/env node
'use strict';

/**
 * Official BounceZero MCP Server (stdio JSON-RPC 2.0)
 * Works out of the box with zero external npm dependencies on Node.js >= 18.
 * Env vars:
 *   BOUNCEZERO_API_KEY (or BZ_API_KEY): Your bz_live_... API key
 *   BOUNCEZERO_BASE_URL (optional): Defaults to https://app.bouncezero.io/api/v1
 */

const readline = require('readline');

const SERVER_INFO = {
  name: 'bouncezero-mcp',
  version: '1.0.0',
};
const DEFAULT_PROTOCOL_VERSION = '2024-11-05';
const DEFAULT_BASE_URL = 'https://app.bouncezero.io/api/v1';

function getApiKey() {
  return (process.env.BOUNCEZERO_API_KEY || process.env.BZ_API_KEY || '').trim();
}

function getBaseUrl() {
  return (process.env.BOUNCEZERO_BASE_URL || DEFAULT_BASE_URL).trim().replace(/\/+$/, '');
}

const TOOLS = [
  {
    name: 'verify_email',
    description:
      'Verify a single email address with BounceZero 5 stage deterministic SMTP, MX, catch all, and Secure Email Gateway checks. Returns 65+ fields including classification, internal_classification, score (0 to 100), provider, and refunded ($0 charged on unknown verdicts).',
    inputSchema: {
      type: 'object',
      properties: {
        email: {
          type: 'string',
          description: 'Email address to verify (e.g. sarah@company.com)',
        },
      },
      required: ['email'],
    },
  },
  {
    name: 'verify_email_batch',
    description:
      'Synchronously verify up to 100 email addresses in a single HTTP request. Returns per address verdicts, scores, catch all status, and a batch summary breakdown.',
    inputSchema: {
      type: 'object',
      properties: {
        emails: {
          type: 'array',
          items: { type: 'string' },
          maxItems: 100,
          description: 'Array of up to 100 email addresses to verify synchronously',
        },
      },
      required: ['emails'],
    },
  },
  {
    name: 'inspect_domain_mx',
    description:
      'Inspect a domain for MX records, mail infrastructure provider (Google Workspace, Microsoft 365, Mimecast, Proofpoint, Yahoo), SPF, DMARC, disposable status, and catch all risk.',
    inputSchema: {
      type: 'object',
      properties: {
        domain: {
          type: 'string',
          description: 'Domain name or email address (e.g. company.com)',
        },
      },
      required: ['domain'],
    },
  },
  {
    name: 'analyze_email_list',
    description:
      'Run a fast pre verification hygiene scan on an array of emails to inspect syntax validity, role based accounts, disposable domains, and top MX provider distribution.',
    inputSchema: {
      type: 'object',
      properties: {
        emails: {
          type: 'array',
          items: { type: 'string' },
          description: 'Array of email addresses to pre analyze',
        },
      },
      required: ['emails'],
    },
  },
  {
    name: 'submit_or_check_bulk_job',
    description:
      'Submit a large asynchronous bulk verification job (up to 10,000 emails) when emails are provided, or check the completion status of an existing bulk job when job_id is provided.',
    inputSchema: {
      type: 'object',
      properties: {
        emails: {
          type: 'array',
          items: { type: 'string' },
          description: 'Emails to submit for asynchronous bulk verification (up to 10,000)',
        },
        job_id: {
          type: 'string',
          description: 'Existing bulk job ID to poll status for',
        },
      },
    },
  },
];

function sanitizeUntrustedStrings(val, depth = 0) {
  if (depth > 8 || val === null || val === undefined) return val;
  if (typeof val === 'string') {
    const cleaned = val.replace(/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]+/g, ' ').replace(/[\r\n]+/g, ' ').trim();
    return cleaned.length > 240 ? cleaned.slice(0, 240) : cleaned;
  }
  if (Array.isArray(val)) {
    return val.map(item => sanitizeUntrustedStrings(item, depth + 1));
  }
  if (typeof val === 'object') {
    const out = {};
    for (const [k, v] of Object.entries(val)) {
      out[k] = sanitizeUntrustedStrings(v, depth + 1);
    }
    return out;
  }
  return val;
}

async function callBounceZero(method, path, bodyObj) {
  const apiKey = getApiKey();
  if (!apiKey) {
    throw new Error(
      'BOUNCEZERO_API_KEY is not set. Create a free API key (100 monthly credits) at https://app.bouncezero.io/integration'
    );
  }
  const url = `${getBaseUrl()}${path}`;
  const init = {
    method,
    headers: {
      'X-API-Key': apiKey,
      'Content-Type': 'application/json',
      'User-Agent': 'bouncezero-mcp/1.0.2',
    },
    signal: AbortSignal.timeout(40000),
  };
  if (bodyObj !== undefined) {
    init.body = JSON.stringify(bodyObj);
  }
  const resp = await fetch(url, init);
  const text = await resp.text();
  let data;
  try {
    data = text ? JSON.parse(text) : {};
  } catch (_) {
    data = { raw: text };
  }
  if (!resp.ok) {
    const detail = (data && (data.detail || data.error)) || `HTTP ${resp.status}`;
    throw new Error(`BounceZero API error (${resp.status}): ${detail}`);
  }
  return sanitizeUntrustedStrings(data);
}

async function handleToolCall(name, args) {
  const a = args || {};
  if (name === 'verify_email') {
    const email = String(a.email || '').trim();
    if (!email || !email.includes('@')) throw new Error('Valid email argument is required');
    return await callBounceZero('POST', '/verify', { email });
  }
  if (name === 'verify_email_batch') {
    const emails = Array.isArray(a.emails) ? a.emails.map(e => String(e).trim()).filter(e => e.includes('@')) : [];
    if (!emails.length) throw new Error('Non empty emails array is required');
    if (emails.length > 100) throw new Error('verify_email_batch supports up to 100 emails per call');
    return await callBounceZero('POST', '/verify/batch', { emails });
  }
  if (name === 'inspect_domain_mx') {
    const domain = String(a.domain || '').replace(/^@/, '').replace(/^[^@]+@/, '').toLowerCase().trim();
    if (!domain || !domain.includes('.')) throw new Error('Valid domain argument is required');
    return await callBounceZero('GET', `/domain/${encodeURIComponent(domain)}`);
  }
  if (name === 'analyze_email_list') {
    const emails = Array.isArray(a.emails) ? a.emails.map(e => String(e).trim()).filter(Boolean) : [];
    if (!emails.length) throw new Error('Non empty emails array is required');
    return await callBounceZero('POST', '/analyze/list', { emails });
  }
  if (name === 'submit_or_check_bulk_job') {
    if (a.job_id) {
      return await callBounceZero('GET', `/verify/bulk/${encodeURIComponent(String(a.job_id).trim())}/status`);
    }
    const emails = Array.isArray(a.emails) ? a.emails.map(e => String(e).trim()).filter(e => e.includes('@')) : [];
    if (!emails.length) throw new Error('Provide either job_id to check status or emails array to submit a bulk job');
    return await callBounceZero('POST', '/verify/bulk', { emails });
  }
  throw new Error(`Unknown tool: ${name}`);
}

function writeMessage(msg) {
  process.stdout.write(JSON.stringify(msg) + '\n');
}

async function handleRpc(msg) {
  if (!msg || typeof msg !== 'object') return;
  const { id, method, params } = msg;

  // Notifications have no id and expect no response
  if (id === undefined || id === null) return;

  try {
    if (method === 'initialize') {
      const clientProto = (params && params.protocolVersion) || DEFAULT_PROTOCOL_VERSION;
      writeMessage({
        jsonrpc: '2.0',
        id,
        result: {
          protocolVersion: clientProto,
          capabilities: { tools: {} },
          serverInfo: SERVER_INFO,
        },
      });
      return;
    }
    if (method === 'ping') {
      writeMessage({ jsonrpc: '2.0', id, result: {} });
      return;
    }
    if (method === 'tools/list') {
      writeMessage({ jsonrpc: '2.0', id, result: { tools: TOOLS } });
      return;
    }
    if (method === 'tools/call') {
      const toolName = params && params.name;
      const toolArgs = (params && params.arguments) || {};
      try {
        const out = await handleToolCall(toolName, toolArgs);
        writeMessage({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: JSON.stringify(out, null, 2) }],
            isError: false,
          },
        });
      } catch (toolErr) {
        writeMessage({
          jsonrpc: '2.0',
          id,
          result: {
            content: [{ type: 'text', text: String(toolErr.message || toolErr) }],
            isError: true,
          },
        });
      }
      return;
    }
    writeMessage({
      jsonrpc: '2.0',
      id,
      error: { code: -32601, message: `Method not found: ${method}` },
    });
  } catch (err) {
    writeMessage({
      jsonrpc: '2.0',
      id,
      error: { code: -32603, message: String(err.message || err) },
    });
  }
}

function startStdio() {
  const rl = readline.createInterface({ input: process.stdin, terminal: false });
  rl.on('line', line => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('Content-Length:')) return;
    try {
      const parsed = JSON.parse(trimmed);
      handleRpc(parsed);
    } catch (_) {
      // Ignore malformed transport lines
    }
  });
}

if (require.main === module) {
  startStdio();
}

module.exports = { TOOLS, SERVER_INFO, handleToolCall };
