/**
 * Path policy for redact_read_file.
 *
 * The server tells the client agent to route every file read through
 * redact_read_file. That makes the tool a sink which untrusted content can
 * reach: a prompt injection inside a proxied HTTP response, a scraped page, or
 * a pasted capture can name the path. The host's own Read permission rules do
 * not apply to an MCP tool argument, so this module is the only gate.
 *
 * Two controls:
 *
 *   1. A deny list of credential stores, on by default. The obfuscation engine
 *      is regex and NER based. It cannot sanitize an SSH private key, a
 *      keychain, or a browser profile, so reading one through this tool leaks
 *      raw secret material into the model context. That defeats the product's
 *      own guarantee.
 *
 *   2. An allow list of roots, off by default. Set REDACT_ALLOWED_ROOTS for any
 *      deployment where the caller is not the same user as the server process,
 *      for example a shared container or a non-stdio transport. Without it the
 *      tool reads any path the process can reach.
 *
 * Every check runs on the canonical path, after symlink resolution, so a
 * symlink cannot hop out of a root and `..` cannot walk past the deny list.
 */

import { realpath, stat } from 'node:fs/promises';
import { delimiter, isAbsolute, resolve, sep } from 'node:path';
import { homedir } from 'node:os';

/** Default ceiling on file size, in bytes. NER over a larger file stalls the server. */
const DEFAULT_MAX_FILE_BYTES = 10 * 1024 * 1024;

export interface PathPolicyOptions {
  /** Canonical roots a read must stay inside. Empty means no root restriction. */
  allowedRoots?: string[];
  /** Skip the credential-store deny list. */
  allowSensitivePaths?: boolean;
  /** Reject a file larger than this many bytes. */
  maxFileBytes?: number;
}

export type PathDecision =
  | { allowed: true; canonicalPath: string; sizeBytes: number }
  | { allowed: false; reason: string };

interface DenyRule {
  /** Human-readable name used in the denial message. */
  name: string;
  /** Match against the canonical path, already normalized to forward slashes. */
  test: (canonical: string, segments: string[], base: string) => boolean;
}

/**
 * Credential stores and secret caches that belong to the operator, not to the
 * engagement. Each rule reads the canonical path.
 */
function buildDenyRules(): DenyRule[] {
  const home = homedir();

  /** True when the canonical path sits in `<home>/<...rel>` or below it. */
  const underHome = (canonical: string, ...rel: string[]): boolean => {
    const target = resolve(home, ...rel);
    return canonical === target || canonical.startsWith(target + sep);
  };

  /** True when any path segment equals one of `names`. */
  const hasSegment = (segments: string[], ...names: string[]): boolean =>
    segments.some((s) => names.includes(s));

  return [
    {
      name: 'SSH keys and known hosts',
      test: (c, segs) => underHome(c, '.ssh') || hasSegment(segs, '.ssh'),
    },
    {
      name: 'SSH private key file',
      test: (_c, _segs, base) =>
        /^id_(rsa|dsa|ecdsa|ed25519|xmss)(-sk)?$/.test(base) || base === 'authorized_keys',
    },
    {
      name: 'AWS credentials',
      test: (c, segs) => underHome(c, '.aws') || hasSegment(segs, '.aws'),
    },
    {
      name: 'Google Cloud credentials',
      test: (c, segs) =>
        underHome(c, '.config', 'gcloud') || hasSegment(segs, 'gcloud'),
    },
    {
      name: 'Azure credentials',
      test: (c, segs) => underHome(c, '.azure') || hasSegment(segs, '.azure'),
    },
    {
      name: 'Kubernetes credentials',
      test: (c, segs) => underHome(c, '.kube') || hasSegment(segs, '.kube'),
    },
    {
      name: 'Docker registry credentials',
      test: (c) => underHome(c, '.docker', 'config.json'),
    },
    {
      name: 'GnuPG keyring',
      test: (c, segs) => underHome(c, '.gnupg') || hasSegment(segs, '.gnupg'),
    },
    {
      name: 'macOS keychain',
      test: (c, segs) => hasSegment(segs, 'Keychains') || c.endsWith('.keychain-db'),
    },
    {
      name: 'GitHub CLI token',
      test: (c) => underHome(c, '.config', 'gh'),
    },
    {
      name: 'Claude credentials',
      test: (_c, _segs, base) => base === '.credentials.json' || base === '.claude.json',
    },
    {
      name: 'package registry or FTP credentials',
      test: (_c, _segs, base) =>
        ['.netrc', '_netrc', '.npmrc', '.pypirc', '.gem/credentials', '.git-credentials'].includes(
          base
        ),
    },
    {
      name: 'shell or REPL history',
      test: (_c, _segs, base) =>
        /^\.(bash|zsh|sh|ksh|fish|python|node_repl|psql|mysql|rediscli|irb|lesshst)_?history$/.test(
          base
        ),
    },
    {
      name: 'browser profile',
      test: (c, segs) =>
        underHome(c, 'Library', 'Application Support', 'Google', 'Chrome') ||
        underHome(c, 'Library', 'Application Support', 'Firefox') ||
        underHome(c, 'Library', 'Application Support', 'BraveSoftware') ||
        underHome(c, 'Library', 'Safari') ||
        underHome(c, '.mozilla') ||
        underHome(c, '.config', 'google-chrome') ||
        underHome(c, '.config', 'chromium') ||
        hasSegment(segs, 'Cookies', 'Login Data', 'cookies.sqlite', 'logins.json'),
    },
    {
      name: 'system password or privilege database',
      test: (c) => {
        // macOS resolves /etc and /var to /private/etc and /private/var, so the
        // canonical path carries that prefix. Check both forms.
        const forms = c.startsWith('/private/') ? [c, c.slice('/private'.length)] : [c];
        return forms.some(
          (p) =>
            [
              '/etc/shadow',
              '/etc/gshadow',
              '/etc/master.passwd',
              '/etc/sudoers',
              '/etc/security/opasswd',
              '/etc/krb5.keytab',
            ].includes(p) || p.startsWith('/etc/sudoers.d' + sep)
        );
      },
    },
    {
      name: 'process memory or kernel interface',
      test: (c) => c === '/proc/self/environ' || /^\/proc\/\d+\/(environ|mem|maps)$/.test(c),
    },
  ];
}

const DENY_RULES = buildDenyRules();

/** Reads policy from the environment. */
export function policyFromEnv(env: NodeJS.ProcessEnv = process.env): PathPolicyOptions {
  const rawRoots = env.REDACT_ALLOWED_ROOTS?.trim();
  const allowedRoots = rawRoots
    ? rawRoots
        .split(delimiter)
        .map((r) => r.trim())
        .filter(Boolean)
    : [];

  const rawMax = env.REDACT_MAX_FILE_BYTES?.trim();
  const parsedMax = rawMax ? Number.parseInt(rawMax, 10) : NaN;
  const maxFileBytes =
    Number.isFinite(parsedMax) && parsedMax > 0 ? parsedMax : DEFAULT_MAX_FILE_BYTES;

  return {
    allowedRoots,
    allowSensitivePaths: env.REDACT_ALLOW_SENSITIVE_PATHS === 'true',
    maxFileBytes,
  };
}

/** Expands a leading `~` and resolves the path against the working directory. */
function toAbsolute(input: string): string {
  let p = input;
  if (p === '~') {
    p = homedir();
  } else if (p.startsWith('~/') || p.startsWith('~' + sep)) {
    p = resolve(homedir(), p.slice(2));
  }
  return isAbsolute(p) ? resolve(p) : resolve(process.cwd(), p);
}

/**
 * Resolves symlinks as far as the filesystem allows.
 *
 * `realpath` fails when the file does not exist. The policy must still decide on
 * a canonical path, so this walks up to the deepest existing ancestor, resolves
 * that, and re-appends the remainder. A symlinked parent directory therefore
 * cannot hide a target from the deny list or from the root check.
 */
async function canonicalize(absolutePath: string): Promise<string> {
  try {
    return await realpath(absolutePath);
  } catch {
    // Fall through to the ancestor walk.
  }

  const parts = absolutePath.split(sep);
  const trailing: string[] = [];

  while (parts.length > 1) {
    trailing.unshift(parts.pop() as string);
    const ancestor = parts.join(sep) || sep;
    try {
      const realAncestor = await realpath(ancestor);
      return resolve(realAncestor, ...trailing);
    } catch {
      continue;
    }
  }

  return absolutePath;
}

/** True when `canonical` is `root` or sits below it. */
function isInsideRoot(canonical: string, root: string): boolean {
  if (root === sep) return true;
  const trimmed = root.endsWith(sep) ? root.slice(0, -1) : root;
  return canonical === trimmed || canonical.startsWith(trimmed + sep);
}

/**
 * Decides whether redact_read_file may read `requestedPath`.
 *
 * Returns the canonical path on success. The caller must read that path, not the
 * requested one, so the bytes come from the location the policy approved.
 */
export async function checkReadPath(
  requestedPath: string,
  options: PathPolicyOptions = {}
): Promise<PathDecision> {
  if (typeof requestedPath !== 'string' || requestedPath.length === 0) {
    return { allowed: false, reason: 'path must be a non-empty string' };
  }

  if (requestedPath.includes('\0')) {
    return { allowed: false, reason: 'path contains a NUL byte' };
  }

  const canonical = await canonicalize(toAbsolute(requestedPath));

  if (!options.allowSensitivePaths) {
    const segments = canonical.split(sep).filter(Boolean);
    const base = segments[segments.length - 1] ?? '';
    for (const rule of DENY_RULES) {
      if (rule.test(canonical, segments, base)) {
        return {
          allowed: false,
          reason:
            `path resolves into a credential store the obfuscation engine cannot sanitize ` +
            `(${rule.name}). Set REDACT_ALLOW_SENSITIVE_PATHS=true to override.`,
        };
      }
    }
  }

  const roots = options.allowedRoots ?? [];
  if (roots.length > 0) {
    const canonicalRoots = await Promise.all(roots.map((r) => canonicalize(toAbsolute(r))));
    const inside = canonicalRoots.some((root) => isInsideRoot(canonical, root));
    if (!inside) {
      return {
        allowed: false,
        reason: `path is outside REDACT_ALLOWED_ROOTS (${canonicalRoots.join(delimiter)})`,
      };
    }
  }

  let info;
  try {
    info = await stat(canonical);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return { allowed: false, reason: message };
  }

  if (info.isDirectory()) {
    return { allowed: false, reason: 'path is a directory, not a file' };
  }

  if (!info.isFile()) {
    // A FIFO, socket, or character device either blocks the read or never ends it.
    return { allowed: false, reason: 'path is not a regular file' };
  }

  const maxBytes = options.maxFileBytes ?? DEFAULT_MAX_FILE_BYTES;
  if (info.size > maxBytes) {
    return {
      allowed: false,
      reason: `file is ${info.size} bytes, over the ${maxBytes}-byte limit. Raise REDACT_MAX_FILE_BYTES to read it.`,
    };
  }

  return { allowed: true, canonicalPath: canonical, sizeBytes: info.size };
}
