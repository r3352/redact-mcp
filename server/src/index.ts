#!/usr/bin/env node
/**
 * Redact MCP Server v2
 * Auto-obfuscates sensitive client data during pentesting.
 * Registers 8 tools for obfuscation, deobfuscation, proxy requests, file reading,
 * mapping management, and audit log access.
 *
 * v2 adds: NER-based entity detection, JSONL audit logging, 7 new pattern types.
 */

import { Server } from '@modelcontextprotocol/sdk/server/index.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
} from '@modelcontextprotocol/sdk/types.js';
import { readFile } from 'node:fs/promises';
import { MappingEngine } from './mapping-engine.js';
import { checkReadPath, policyFromEnv } from './path-policy.js';
import type { MappingType } from './fake-generator.js';

const DATA_DIR = process.env.REDACT_DATA_DIR || process.env.CLAUDE_PLUGIN_DATA || './data';

const READ_PATH_POLICY = policyFromEnv();

const engine = new MappingEngine(DATA_DIR);

const server = new Server(
  { name: 'redact-server', version: '2.0.0' },
  {
    capabilities: { tools: {} },
    instructions: `REDACTION MODE IS ACTIVE. You MUST follow these rules for the ENTIRE session:

1. NEVER use curl, fetch, Bash HTTP commands, or WebFetch for requests to target systems. ALWAYS use redact_proxy_request instead — it makes the real request and auto-obfuscates the response before you see it.

2. NEVER use the Read tool for client data files, configs, or logs. ALWAYS use redact_read_file instead — it auto-obfuscates file contents. redact_read_file is for engagement data. It refuses the operator's own credential stores, and it is not a way to reach a path the host would otherwise gate.

3. When the user pastes text containing potential sensitive data (IPs, hostnames, emails, API keys, credentials, names, organizations, locations), IMMEDIATELY pass it through redact_obfuscate BEFORE analyzing or echoing it.

4. NEVER output real/unredacted sensitive values in your responses. You should only ever see and work with the obfuscated replacements (e.g., 198.51.100.x, target-N.example.com, user-N@example.com, [REDACTED_KEY_N]).

5. Use redact_deobfuscate ONLY when the user explicitly asks to generate a final client deliverable or export a report.

6. These rules apply automatically. No user configuration is needed. Do not ask the user whether to redact — just do it.

DETECTION CAPABILITIES: This server uses both regex patterns AND AI-based Named Entity Recognition (NER) to detect sensitive data. NER catches person names, organization names, and locations even outside structured JSON contexts. Audit logging (when enabled via REDACT_AUDIT_LOG=true) records all redaction operations for compliance review.`,
  }
);

// ─── List Tools ────────────────────────────────────────────────

server.setRequestHandler(ListToolsRequestSchema, async () => ({
  tools: [
    {
      name: 'redact_obfuscate',
      description: 'Takes raw text and returns an obfuscated version with all detected PII replaced by consistent fake values. Uses regex + AI-based NER detection. Use this to sanitize any pasted text, command output, or data before analysis.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          text: { type: 'string', description: 'Raw text to obfuscate' },
        },
        required: ['text'],
      },
    },
    {
      name: 'redact_deobfuscate',
      description: 'Reverses obfuscation — replaces all fake values back with the original real values. Use this when generating final reports or deliverables for the client.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          text: { type: 'string', description: 'Obfuscated text to restore' },
        },
        required: ['text'],
      },
    },
    {
      name: 'redact_proxy_request',
      description: 'Makes a real HTTP request to the target, then obfuscates the entire response before returning it. Use this INSTEAD of curl/fetch for all pentest HTTP requests. The URL, headers, and body are deobfuscated first (in case you\'re using already-obfuscated values), then the real request is made, and the response is fully sanitized.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          url: { type: 'string', description: 'Target URL (can contain obfuscated or real values)' },
          method: { type: 'string', description: 'HTTP method (GET, POST, PUT, DELETE, etc.)', default: 'GET' },
          headers: {
            type: 'object',
            description: 'Request headers as key-value pairs',
            additionalProperties: { type: 'string' },
          },
          body: { type: 'string', description: 'Request body (for POST/PUT/PATCH)' },
          followRedirects: { type: 'boolean', description: 'Follow HTTP redirects', default: true },
        },
        required: ['url'],
      },
    },
    {
      name: 'redact_read_file',
      description: 'Reads a file from disk and returns its content with all detected PII obfuscated. Use this INSTEAD of the Read tool for any client data files, config files, or logs that may contain sensitive information. The server refuses a path that resolves into a credential store (SSH keys, cloud credentials, keyrings, browser profiles, shell history), because the obfuscation engine cannot sanitize those formats. When REDACT_ALLOWED_ROOTS is set, the server also refuses a path outside those roots.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          path: { type: 'string', description: 'Absolute path to the file to read. The server resolves symlinks and applies its read policy to the canonical path.' },
          encoding: { type: 'string', description: 'File encoding', default: 'utf-8' },
        },
        required: ['path'],
      },
    },
    {
      name: 'redact_add_mapping',
      description: 'Manually add a specific real→fake mapping. Use this when you know a specific value should be redacted (e.g., a client company name, internal hostname).',
      inputSchema: {
        type: 'object' as const,
        properties: {
          real: { type: 'string', description: 'The real/sensitive value to map' },
          fake: { type: 'string', description: 'The fake replacement value' },
          type: {
            type: 'string',
            description: 'Category of the value',
            enum: [
              'hostname', 'ipv4', 'ipv6', 'email', 'person_name', 'phone',
              'ssn', 'credit_card', 'api_key', 'jwt', 'bearer', 'aws_key',
              'organization', 'location', 'private_key', 'connection_string',
              'generic_secret', 'mac_address', 'street_address', 'custom',
            ],
            default: 'custom',
          },
        },
        required: ['real', 'fake'],
      },
    },
    {
      name: 'redact_remove_mapping',
      description: 'Remove a mapping by its real value. Use this to undo a false positive detection.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          real: { type: 'string', description: 'The real value whose mapping should be removed' },
        },
        required: ['real'],
      },
    },
    {
      name: 'redact_show_mappings',
      description: 'Display all current real→fake mappings, grouped by type. Shows what is currently being redacted.',
      inputSchema: {
        type: 'object' as const,
        properties: {},
      },
    },
    {
      name: 'redact_audit_log',
      description: 'View recent audit log entries showing what was redacted and when. Requires REDACT_AUDIT_LOG=true environment variable to be set.',
      inputSchema: {
        type: 'object' as const,
        properties: {
          count: { type: 'number', description: 'Number of recent entries to return (default: 20)', default: 20 },
        },
      },
    },
  ],
}));

// ─── Call Tool ──────────────────────────────────────────────────

server.setRequestHandler(CallToolRequestSchema, async (request) => {
  const { name, arguments: args } = request.params;

  switch (name) {
    case 'redact_obfuscate': {
      const text = args?.text as string;
      if (!text) return { content: [{ type: 'text', text: 'Error: text parameter is required' }] };
      const result = await engine.obfuscate(text, 'obfuscate');
      return { content: [{ type: 'text', text: result }] };
    }

    case 'redact_deobfuscate': {
      const text = args?.text as string;
      if (!text) return { content: [{ type: 'text', text: 'Error: text parameter is required' }] };
      const result = engine.deobfuscate(text);
      return { content: [{ type: 'text', text: result }] };
    }

    case 'redact_proxy_request': {
      const rawUrl = args?.url as string;
      if (!rawUrl) return { content: [{ type: 'text', text: 'Error: url parameter is required' }] };

      const method = (args?.method as string || 'GET').toUpperCase();
      const rawHeaders = (args?.headers as Record<string, string>) || {};
      const rawBody = args?.body as string | undefined;
      const followRedirects = args?.followRedirects !== false;

      // Deobfuscate inputs (in case Claude is using already-obfuscated values)
      const url = engine.deobfuscate(rawUrl, 'proxy_request');
      const headers: Record<string, string> = {};
      for (const [k, v] of Object.entries(rawHeaders)) {
        headers[engine.deobfuscate(k, 'proxy_request')] = engine.deobfuscate(v, 'proxy_request');
      }
      const body = rawBody ? engine.deobfuscate(rawBody, 'proxy_request') : undefined;

      try {
        const fetchOptions: RequestInit = {
          method,
          headers,
          redirect: followRedirects ? 'follow' : 'manual',
        };
        if (body && !['GET', 'HEAD'].includes(method)) {
          fetchOptions.body = body;
        }

        const response = await fetch(url, fetchOptions);
        const responseBody = await response.text();

        // Build raw-ish response representation
        const responseHeaders: string[] = [];
        response.headers.forEach((value, key) => {
          responseHeaders.push(`${key}: ${value}`);
        });

        const rawResponse = [
          `HTTP/${response.status} ${response.statusText}`,
          ...responseHeaders,
          '',
          responseBody,
        ].join('\n');

        // Obfuscate the entire response
        const obfuscatedResponse = await engine.obfuscate(rawResponse, 'proxy_request');

        return { content: [{ type: 'text', text: obfuscatedResponse }] };
      } catch (err) {
        const errorMsg = err instanceof Error ? err.message : String(err);
        const obfuscatedError = await engine.obfuscate(errorMsg, 'proxy_request');
        return { content: [{ type: 'text', text: `Error making request: ${obfuscatedError}` }] };
      }
    }

    case 'redact_read_file': {
      const path = args?.path as string;
      if (!path) return { content: [{ type: 'text', text: 'Error: path parameter is required' }] };

      const encoding = (args?.encoding as BufferEncoding) || 'utf-8';

      // Resolve symlinks and apply the read policy before touching the file.
      // The read uses the canonical path the policy approved, not the argument.
      const decision = await checkReadPath(path, READ_PATH_POLICY);
      if (!decision.allowed) {
        return { content: [{ type: 'text', text: `Error reading file: ${decision.reason}` }] };
      }

      try {
        const content = await readFile(decision.canonicalPath, encoding);
        const obfuscated = await engine.obfuscate(content, 'file_read');
        return { content: [{ type: 'text', text: obfuscated }] };
      } catch (err) {
        const errorMsg = err instanceof Error ? err.message : String(err);
        return { content: [{ type: 'text', text: `Error reading file: ${errorMsg}` }] };
      }
    }

    case 'redact_add_mapping': {
      const real = args?.real as string;
      const fake = args?.fake as string;
      if (!real || !fake) return { content: [{ type: 'text', text: 'Error: real and fake parameters are required' }] };

      const type = (args?.type as MappingType) || 'custom';
      const mapping = engine.addManualMapping(real, fake, type);
      return { content: [{ type: 'text', text: `Mapping added: "${mapping.real}" → "${mapping.fake}" (type: ${mapping.type})` }] };
    }

    case 'redact_remove_mapping': {
      const real = args?.real as string;
      if (!real) return { content: [{ type: 'text', text: 'Error: real parameter is required' }] };

      const removed = engine.removeMapping(real);
      if (removed) {
        return { content: [{ type: 'text', text: `Mapping removed for: "${real}"` }] };
      }
      return { content: [{ type: 'text', text: `No mapping found for: "${real}"` }] };
    }

    case 'redact_show_mappings': {
      const mappings = engine.getMappings();
      if (mappings.length === 0) {
        return { content: [{ type: 'text', text: 'No mappings registered yet.' }] };
      }

      // Group by type
      const grouped = new Map<string, Array<{ real: string; fake: string; source: string }>>();
      for (const m of mappings) {
        const group = grouped.get(m.type) || [];
        group.push({ real: m.real, fake: m.fake, source: m.source });
        grouped.set(m.type, group);
      }

      const lines: string[] = [`## Redaction Mappings (${mappings.length} total)\n`];
      for (const [type, items] of grouped) {
        lines.push(`### ${type} (${items.length})`);
        for (const item of items) {
          const sourceTag = item.source === 'manual' ? ' [manual]' : '';
          lines.push(`  ${item.real} → ${item.fake}${sourceTag}`);
        }
        lines.push('');
      }

      return { content: [{ type: 'text', text: lines.join('\n') }] };
    }

    case 'redact_audit_log': {
      const count = (args?.count as number) || 20;
      const logger = engine.getAuditLogger();

      if (!logger.isEnabled()) {
        return { content: [{ type: 'text', text: 'Audit logging is disabled. Set REDACT_AUDIT_LOG=true to enable.' }] };
      }

      const entries = await logger.getRecentEntries(count);
      if (entries.length === 0) {
        return { content: [{ type: 'text', text: 'No audit log entries found.' }] };
      }

      const lines: string[] = [`## Audit Log (last ${entries.length} entries)\n`];
      for (const entry of entries) {
        lines.push(`### ${entry.timestamp} — ${entry.operation}`);
        lines.push(`Input: ${entry.inputLength} chars → Output: ${entry.outputLength} chars`);
        if (entry.detections.length > 0) {
          lines.push(`Detections (${entry.detections.length}):`);
          for (const d of entry.detections) {
            lines.push(`  [${d.source}] ${d.type}: "${d.value}" → "${d.fake}"`);
          }
        } else {
          lines.push('No detections');
        }
        lines.push('');
      }

      return { content: [{ type: 'text', text: lines.join('\n') }] };
    }

    default:
      return { content: [{ type: 'text', text: `Unknown tool: ${name}` }] };
  }
});

// ─── Start Server ──────────────────────────────────────────────

async function main() {
  await engine.init();
  const transport = new StdioServerTransport();
  await server.connect(transport);
  console.error('[redact] MCP server v2 started');
}

main().catch((err) => {
  console.error('[redact] Fatal error:', err);
  process.exit(1);
});
