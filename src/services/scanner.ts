import { connect as tlsConnect } from 'node:tls';
import { eq } from 'drizzle-orm';
import type { Db } from '../db/client.js';
import { findingsBeforeScan } from '../db/finding-history.js';
import {
  makeXssInjectionClass,
  makeSstiInjectionClass,
  makeSqliInjectionClass,
  makeLfiInjectionClass,
  makeCrlfInjectionClass,
  saveEvidence,
  guardedFetchText,
  type InjectionClass,
  type XssConfirmImpl,
  type BodyFetchImpl,
} from './active-scanner.js';
import { disallowedPrefixes, discoverLinks } from './discovery.js';
import { runAccessControlChecks, type Identity, type HeaderedFetchImpl } from './access-control.js';
import { hostCapFor, ProgramsService, type EnumeratedHost, type Scope } from './programs.js';
import { findDisallowedAddress, isDisallowedAddress } from './ssrf-guard.js';
import {
  DEFAULT_DRAIN_TIMING,
  makeSsrfProbe,
  makeUnavailableSsrfProbe,
  type CollaboratorClient,
  type DrainTiming,
  type SsrfOutcome,
  type SsrfProbe,
} from './ssrf-probe.js';
import {
  detectHeaderFindings,
  detectTlsFindings,
  extractVersionBanner,
  parsePageDocument,
  NO_TLS_FINDING,
  type HeaderFinding,
  type TlsFinding,
  type TlsInfo,
  type VersionBanner,
  findingInstanceKey,
} from './passive-checks.js';
import { probeHost, type GraphqlFetch } from './graphql.js';
import {
  scans,
  scanTargets,
  findings,
  type ScanTargetStatus,
  type FindingSeverity,
  type FindingConfidence,
  type ScanMode,
  type InjectionAttempt,
} from '../db/schema.js';

export { detectHeaderFindings, detectTlsFindings, extractVersionBanner, parsePageDocument, NO_TLS_FINDING };
export { isDisallowedAddress };
export type { HeaderFinding, TlsFinding, TlsInfo, VersionBanner };

export class ScanValidationError extends Error {}

const MAX_URLS = 100;

export type Scan = typeof scans.$inferSelect;
export type ScanTarget = typeof scanTargets.$inferSelect;
export type Finding = typeof findings.$inferSelect;
export type ScanWithTargets = Scan & {
  // `isNew` is derived, never stored: see `findingIdentity`.
  targets: (ScanTarget & { findings: (Finding & { isNew: boolean })[] })[];
  findingsBySeverity: Record<FindingSeverity, number>;
};

export type StartScanOptions = {
  // Draws this scan's targets from the program's host inventory in addition to
  // any submitted URLs. Omitted, the scan is a legacy URL-only one.
  programId?: number;
  name?: string;
  userAgent?: string;
  mode?: 'passive' | 'active';
  confirmAuthorized?: boolean;
  authorizationNote?: string;
  // Access-control (IDOR) identities to replay across, and the identity-ownership
  // attestation gating them. Identities are ephemeral scan inputs — held only for
  // the run and never persisted. Access-control checks run in active mode only; in
  // passive mode identities are ignored.
  identities?: Identity[];
  confirmIdentitiesAuthorized?: boolean;
};

function defaultScanName(now: Date): string {
  const pad = (n: number): string => String(n).padStart(2, '0');
  return `Scan ${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())} ${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;
}

function isAllowedUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.protocol === 'http:' || parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

function dedupe(urls: string[]): string[] {
  return Array.from(new Set(urls));
}

// The form of a URL used only to decide whether two strings name the same
// target. `https://example.com` and `https://example.com/` are one address, and
// the inventory stores the first form while an operator's address bar yields
// the second; comparing them raw books the host twice. Parsing failures fall
// back to the original string — those URLs are rejected as invalid anyway.
function sameTargetKey(raw: string): string {
  try {
    return new URL(raw).href;
  } catch {
    return raw;
  }
}

function lowercaseHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key.toLowerCase()] = value;
  });
  return out;
}

function withTimeout(fetchImpl: BodyFetchImpl, timeoutMs: number): BodyFetchImpl {
  return (url) => {
    let timer: ReturnType<typeof setTimeout> | undefined;
    const timedOut = new Promise<never>((_resolve, reject) => {
      timer = setTimeout(() => reject(new Error(`fetch timed out after ${timeoutMs}ms`)), timeoutMs);
    });
    return Promise.race([fetchImpl(url), timedOut]).finally(() => clearTimeout(timer));
  };
}

// What makes two findings "the same standing defect" across scans: the target (in its
// `sameTargetKey` form), the category, and whatever names the instance — injection
// point, CVE, the cookie name for per-cookie checks, and for SSRF the tier, so an `oob` → `internal-read` upgrade is new.
// Never the payload: SSRF fires a fresh token every scan. Module-private, covered
// through `getScan`.
type FindingIdentityFields = Pick<Finding, 'category' | 'injectionPoint' | 'cveId' | 'explanation' | 'structuredEvidence'>;

function findingIdentity(targetUrl: string, finding: FindingIdentityFields): string {
  let tier = '';
  if (finding.category === 'ssrf' && finding.structuredEvidence !== null) {
    try {
      const evidence = JSON.parse(finding.structuredEvidence) as { kind?: string; tier?: string };
      if (evidence.kind === 'ssrf') tier = evidence.tier ?? '';
    } catch {
      // Unparseable evidence names no tier; the rest of the identity still holds.
    }
  }
  return JSON.stringify([
    sameTargetKey(targetUrl),
    finding.category,
    finding.injectionPoint ?? '',
    finding.cveId ?? '',
    tier,
    findingInstanceKey(finding.category, finding.explanation),
  ]);
}

// Module-private: the only caller is `getScan`, and it is covered through that
// public seam rather than directly.
function summarizeFindingsBySeverity(rows: { severity: FindingSeverity }[]): Record<FindingSeverity, number> {
  const summary: Record<FindingSeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const row of rows) {
    // `severity` is a compile-time cast over a plain text column, so a row can carry
    // a value outside the union. `hasOwn`, not `in`: `in` walks the prototype chain,
    // so a severity of `constructor` or `toString` would slip past and corrupt the block.
    if (Object.hasOwn(summary, row.severity)) summary[row.severity] += 1;
  }
  return summary;
}

export type TlsCheckImpl = (hostname: string, port: number) => Promise<TlsInfo>;

function defaultTlsCheck(hostname: string, port: number, timeoutMs: number): Promise<TlsInfo> {
  return new Promise((resolve, reject) => {
    const socket = tlsConnect({ host: hostname, port, servername: hostname, timeout: timeoutMs }, () => {
      const version = socket.getProtocol();
      const cert = socket.getPeerCertificate();
      socket.end();

      if (version === null || !cert.valid_to) {
        reject(new Error(`unable to read TLS info for ${hostname}:${port}`));
        return;
      }
      resolve({ version, certExpiresAt: new Date(cert.valid_to) });
    });

    socket.on('error', reject);
    socket.on('timeout', () => {
      socket.destroy();
      reject(new Error(`TLS handshake to ${hostname}:${port} timed out`));
    });
  });
}

export type FetchImpl = (url: string, init: RequestInit) => Promise<Response>;

export type OsvMatch = { cveId: string };
export type OsvCheckImpl = (banner: VersionBanner) => Promise<OsvMatch | null>;

export async function defaultOsvCheck(banner: VersionBanner): Promise<OsvMatch | null> {
  const response = await fetch('https://api.osv.dev/v1/query', {
    method: 'POST',
    // OSV.dev has no "Generic" ecosystem — sending one 400s the whole query. A
    // version + package name with the ecosystem omitted is a valid query for
    // software OSV can't place in a package ecosystem (e.g. a server banner).
    body: JSON.stringify({ version: banner.version, package: { name: banner.software } }),
  });
  if (!response.ok) throw new Error(`OSV.dev query failed with status ${response.status}`);

  const data = (await response.json()) as { vulns?: { id: string }[] };
  const first = data.vulns?.[0];
  return first !== undefined ? { cveId: first.id } : null;
}

export type PendingFinding = {
  category: string;
  severity: FindingSeverity;
  confidence: FindingConfidence;
  cveId?: string;
  explanation?: string;
};

export type LlmEnrichment = { explanation: string; suggestedFix: string };
// The id is a synthetic per-call discriminator (f0, f1, ...), not stored anywhere —
// it exists so a short, reordered, or truncated LLM response can still be matched
// back to the finding it belongs to instead of relying on array position.
export type EnrichmentRequest = PendingFinding & { id: string };
export type LlmEnrichmentResult = LlmEnrichment & { id: string };
export type LlmEnrichImpl = (findingsToEnrich: EnrichmentRequest[]) => Promise<LlmEnrichmentResult[]>;

// Mirrors defaultOsvCheck's approach: a raw call against the provider's HTTP API
// rather than pulling in `@anthropic-ai/sdk` as a dependency, keeping runtime deps
// minimal per the coding-standards skill. Structured tool-use asks the model to
// return one { id, explanation, suggestedFix } tuple per finding it can address;
// a short or reordered response is matched back to findings by id, not position.
async function defaultLlmEnrich(findingsToEnrich: EnrichmentRequest[]): Promise<LlmEnrichmentResult[]> {
  const response = await fetch('https://api.anthropic.com/v1/messages', {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      'x-api-key': process.env.ANTHROPIC_API_KEY ?? '',
      'anthropic-version': '2023-06-01',
    },
    body: JSON.stringify({
      model: 'claude-sonnet-5',
      max_tokens: 1024,
      tools: [
        {
          name: 'submit_finding_enrichment',
          description:
            'Submit a plain-English explanation and suggested fix for each finding, echoing back the id given for each one.',
          input_schema: {
            type: 'object',
            properties: {
              enrichments: {
                type: 'array',
                items: {
                  type: 'object',
                  properties: {
                    id: { type: 'string' },
                    explanation: { type: 'string' },
                    suggestedFix: { type: 'string' },
                  },
                  required: ['id', 'explanation', 'suggestedFix'],
                },
              },
            },
            required: ['enrichments'],
          },
        },
      ],
      tool_choice: { type: 'tool', name: 'submit_finding_enrichment' },
      messages: [
        {
          role: 'user',
          content: `Explain each of these security scan findings in plain English and suggest a fix. Echo back each finding's "id" in your response. Findings: ${JSON.stringify(findingsToEnrich)}`,
        },
      ],
    }),
  });
  if (!response.ok) throw new Error(`Anthropic API call failed with status ${response.status}`);

  const data = (await response.json()) as {
    content?: { type: string; input?: { enrichments?: LlmEnrichmentResult[] } }[];
  };
  const toolUse = data.content?.find((block) => block.type === 'tool_use');
  const enrichments = toolUse?.input?.enrichments;
  if (enrichments === undefined) throw new Error('Anthropic API did not return structured enrichment output');

  return enrichments;
}

// Same-origin discovery bounds, per the roadmap: depth-2, 25 discovered pages per
// operator-submitted root, regardless of how much depth remains.
// One bounding mechanism, two uses: a per-target allowance for extra HTTP requests
// (robots.txt and the exposed-file probes) and the per-root cap on discovered pages.
// They bound different resources and so hold different limits, but issue 022 asked
// for a single helper rather than a second hand-rolled counter, and 014's inline
// counter is retrofitted onto it here.
class Budget {
  #remaining: number;

  constructor(limit: number) {
    this.#remaining = limit;
  }

  // Returns false once exhausted; callers skip the work rather than throwing.
  tryConsume(): boolean {
    if (this.#remaining <= 0) return false;
    this.#remaining -= 1;
    return true;
  }
}

// Bounds how many wrapped tasks run at once. Used to cap concurrent browser contexts
// during active scanning independently of the target batch size: passive work on the
// same scan keeps running at full width while at most `limit` confirmations are live.
class Semaphore {
  #available: number;
  readonly #waiters: (() => void)[] = [];

  constructor(limit: number) {
    this.#available = limit;
  }

  async run<T>(task: () => Promise<T>): Promise<T> {
    if (this.#available > 0) {
      this.#available -= 1;
    } else {
      await new Promise<void>((resolve) => this.#waiters.push(resolve));
    }
    try {
      return await task();
    } finally {
      const next = this.#waiters.shift();
      if (next !== undefined) next();
      else this.#available += 1;
    }
  }
}

// Probing is bounded by content shape, not just status: a site that answers every
// unknown path with a 200 SPA shell would otherwise report an exposed .env on every
// target. Each probe therefore names what the real file looks like. `/server-status`
// and `security.txt` carry shape tests too, which the issue's table did not require,
// because that same SPA shell would otherwise trip them.
const EXPOSED_FILE_PROBES: {
  path: string;
  category: string;
  severity: FindingSeverity;
  matches: (body: string) => boolean;
  explanation: string;
}[] = [
  {
    path: '/.git/HEAD',
    category: 'exposed-git-directory',
    severity: 'critical',
    matches: (body) => /^ref:\s/.test(body.trimStart()),
    explanation: 'A .git directory is served, exposing the repository and its history.',
  },
  {
    path: '/.env',
    category: 'exposed-env-file',
    severity: 'critical',
    matches: (body) => /^[A-Z_][A-Z0-9_]*=/m.test(body),
    explanation: 'A .env file is served, typically exposing credentials and secrets.',
  },
  {
    path: '/server-status',
    category: 'exposed-server-status',
    severity: 'medium',
    matches: (body) => /server status/i.test(body),
    explanation: 'The Apache server-status page is publicly reachable, revealing live request data.',
  },
  {
    path: '/.well-known/security.txt',
    category: 'security-txt-present',
    severity: 'info',
    // Contact is the one mandatory field in RFC 9116.
    matches: (body) => /^contact:/im.test(body),
    explanation: 'A security.txt is published, giving researchers a documented disclosure route.',
  },
];

const MAX_DISCOVERY_DEPTH = 2;
const MAX_DISCOVERED_PER_ROOT = 25;

// Discovery only parses HTML, and #concurrency of these bodies sit in memory at
// once, so a body is read only when the server says it is HTML, and only up to
// MAX_HTML_BYTES — a 500 MB octet-stream target is never buffered. A read that
// fails mid-stream (socket dropped) degrades to "no links found"; that catch is
// deliberately around the stream read alone, so a programming error elsewhere —
// e.g. reading a body something upstream already consumed — still surfaces
// instead of silently turning discovery off.
const MAX_HTML_BYTES = 2 * 1024 * 1024;

// robots.txt is parsed for Disallow prefixes and scanned for a version banner, and
// both of those are linear in its length — so an attacker-controlled robots.txt is
// worker time an attacker controls. 64 KiB is far more than any real one needs.
const MAX_ROBOTS_BYTES = 64 * 1024;

async function readBoundedText(response: Response, maxBytes: number): Promise<string> {
  const body = response.body;
  if (body === null) return '';

  const reader = body.getReader();
  const decoder = new TextDecoder();
  let html = '';
  let bytes = 0;

  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value === undefined) continue;

      bytes += value.byteLength;
      if (bytes > maxBytes) {
        html += decoder.decode(value.subarray(0, value.byteLength - (bytes - maxBytes)));
        break;
      }
      html += decoder.decode(value, { stream: true });
    }
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.warn(`body read failed: ${message}`);
  } finally {
    void reader.cancel().catch(() => {});
  }

  return html;
}

async function readHtmlBody(response: Response): Promise<string> {
  const contentType = response.headers.get('content-type') ?? '';
  if (!/^\s*(text\/html|application\/xhtml\+xml)\b/i.test(contentType)) return '';

  return readBoundedText(response, MAX_HTML_BYTES);
}

// Scoped to a single #runScan call, not the instance: discovery bookkeeping (depth,
// root, per-root count, and which URLs are already a target) only makes sense for the
// scan currently running, mirroring how cveCache/llmCache are scan-scoped.
type DiscoveryContext = {
  // The program this scan belongs to, if any, and its scope lists. With them,
  // the crawl may cross to any in-scope host and every host it sees lands in
  // the inventory; without them it stays on the submitted origin.
  programId: number | null;
  scope: Scope | null;
  // One time for the whole run, stamped on every host the crawl records. Fixed
  // here rather than read per page so that one scan reads as one run in the
  // inventory, however many pages it happened to walk.
  discoveredAt: Date;
  // Disallow prefixes per origin, fetched once per run and shared by every page
  // that links there. A scoped crawl crosses hosts, and a robots.txt speaks only
  // for the origin it came from, so the linking page's copy cannot answer for
  // them. Null means the host must not be crawled at all — its address is one
  // the SSRF guard refuses.
  robotsByOrigin: Map<string, Promise<string[] | null>>;
  // Keyed by `sameTargetKey`, not by the raw string. A target's URL is whatever
  // the operator submitted or the inventory resolved (`https://example.com`),
  // while a discovered link has been through `new URL()` and comes back
  // normalised (`https://example.com/`). Comparing them raw let a root page
  // linking to `/` book itself a second time.
  seenUrls: Set<string>;
  // Origins already probed for GraphQL this run: probing is once per host, not once
  // per page, and the check-and-add below has no await between them.
  graphqlProbedOrigins: Set<string>;
  depthOf: Map<number, number>;
  rootOf: Map<number, number>;
  discoveredCount: Map<number, Budget>;
};

const CVE_FINDING_CATEGORY = 'known-vulnerability';
// The schema being public is the defect, whatever it contains, so severity never
// rises with `mutationsExposed`; the oracle can't fire by accident, so definitive.
const GRAPHQL_INTROSPECTION_FINDING = {
  category: 'graphql-introspection',
  severity: 'low',
  confidence: 'definitive',
} as const satisfies Pick<PendingFinding, 'category' | 'severity' | 'confidence'>;
// A version-string match doesn't prove a fix wasn't backported, so CVE findings stay
// `possible` confidence (per the PRD) rather than `definitive`. Severity isn't reported
// by a bare OSV.dev match in this v1 integration, so every match is treated as `high` —
// a known, matched CVE is a serious signal even without a parsed CVSS score.
const CVE_FINDING_SEVERITY: FindingSeverity = 'high';

export class ScannerService {
  readonly #db: Db;
  readonly #fetchImpl: FetchImpl;
  readonly #tlsCheckImpl: TlsCheckImpl;
  readonly #osvCheckImpl: OsvCheckImpl;
  readonly #llmEnrichImpl: LlmEnrichImpl;
  readonly #timeoutMs: number;
  readonly #maxExtraRequests: number;
  readonly #concurrency: number;
  readonly #defaultUserAgent: string;
  // The XSS strategy, reached through the InjectionClass interface. Built from the
  // injected confirmer so tests keep mocking confirmation at the same boundary.
  readonly #xssClass: InjectionClass;
  // The fetch-based injection classes (SSTI, SQLi, LFI): each confirms by comparing an
  // injected response body against a baseline, so they share one content fetcher rather
  // than the browser. Kept separate from #xssClass because they run under a different
  // concurrency budget — the wider passive fetch budget, not the browser cap.
  readonly #oracleClasses: InjectionClass[];
  // Caps concurrent browser contexts during active scanning, independent of the
  // target batch size — passive work continues at full width. See the Semaphore note.
  readonly #browserSemaphore: Semaphore;
  // The passive fetch budget the oracle (ssti/sqli/lfi) confirmations share: sized to
  // the target concurrency, deliberately wider than the browser cap so payload-body
  // fetches aren't serialized behind the two headless-browser slots XSS reserves.
  readonly #fetchSemaphore: Semaphore;
  // Hostnames the SSRF guard is told to permit even though they resolve to a
  // disallowed (e.g. loopback) address. Empty in production and set only by tests
  // that serve a fixture on 127.0.0.1 — deliberately a constructor option, not an
  // env var, so nothing in production can accidentally disable the guard.
  readonly #allowedHosts: Set<string>;
  // Present only where scans can be run against a program. Null keeps a
  // URL-only deployment from having to construct one.
  readonly #programsService: ProgramsService | null;
  // The headered fetch the access-control (IDOR) oracle replays identities
  // through. Default is SSRF-guarded (see #guardedHeaderedFetch); tests inject a
  // fake mapping (url, headers) → (status, body) to drive the oracle offline.
  readonly #headeredFetchImpl: HeaderedFetchImpl;
  // The out-of-band SSRF collaborator. Null when the deployment has none, in which
  // case no SSRF payloads are fired and every param is reported `unavailable`.
  readonly #collaborator: CollaboratorClient | null;
  readonly #ssrfDrainTiming: DrainTiming | undefined;
  // SSRF fire is a plain body fetch, so it reuses the oracle classes' fetcher.
  readonly #ssrfFetchImpl: BodyFetchImpl;

  constructor(
    db: Db,
    options: {
      fetchImpl?: FetchImpl;
      tlsCheckImpl?: TlsCheckImpl;
      osvCheckImpl?: OsvCheckImpl;
      llmEnrichImpl?: LlmEnrichImpl;
      timeoutMs?: number;
      maxExtraRequests?: number;
      concurrency?: number;
      defaultUserAgent?: string;
      xssConfirmImpl?: XssConfirmImpl;
      bodyFetchImpl?: BodyFetchImpl;
      browserConcurrency?: number;
      allowedHosts?: string[];
      programsService?: ProgramsService;
      headeredFetchImpl?: HeaderedFetchImpl;
      collaborator?: CollaboratorClient;
      ssrfDrainTiming?: DrainTiming;
    } = {},
  ) {
    this.#db = db;
    this.#fetchImpl = options.fetchImpl ?? fetch;
    this.#timeoutMs = options.timeoutMs ?? 10_000;
    // Every request beyond a target's primary fetch draws on this: robots.txt plus
    // the four probes fit in the default with one to spare.
    this.#maxExtraRequests = options.maxExtraRequests ?? 6;
    this.#concurrency = options.concurrency ?? 10;
    this.#defaultUserAgent = options.defaultUserAgent ?? 'colossus-scanner/1.0';
    this.#xssClass = makeXssInjectionClass(options.xssConfirmImpl);
    this.#oracleClasses = [
      makeSstiInjectionClass(options.bodyFetchImpl),
      makeSqliInjectionClass(options.bodyFetchImpl),
      makeLfiInjectionClass(options.bodyFetchImpl),
      makeCrlfInjectionClass(options.bodyFetchImpl),
    ];
    this.#browserSemaphore = new Semaphore(options.browserConcurrency ?? 2);
    this.#fetchSemaphore = new Semaphore(this.#concurrency);
    this.#allowedHosts = new Set(options.allowedHosts ?? []);
    this.#programsService = options.programsService ?? null;
    this.#headeredFetchImpl = options.headeredFetchImpl ?? ((url, headers) => this.#guardedHeaderedFetch(url, headers));
    this.#tlsCheckImpl =
      options.tlsCheckImpl ?? ((hostname, port) => defaultTlsCheck(hostname, port, this.#timeoutMs));
    this.#osvCheckImpl = options.osvCheckImpl ?? defaultOsvCheck;
    this.#llmEnrichImpl = options.llmEnrichImpl ?? defaultLlmEnrich;
    this.#collaborator = options.collaborator ?? null;
    this.#ssrfDrainTiming = options.ssrfDrainTiming;
    // Bounded so a target that hangs on an SSRF payload (often the unroutable IMDS
    // address) frees its fetch slot instead of stalling the scan.
    this.#ssrfFetchImpl = withTimeout(options.bodyFetchImpl ?? guardedFetchText, this.#timeoutMs);
  }

  async startScan(urls: string[], options: StartScanOptions = {}): Promise<Scan> {
    const programId = options.programId ?? null;
    // A program scan may submit no URLs at all — the inventory is the target
    // list. Without one, an empty list is still the caller asking for nothing.
    if (urls.length === 0 && programId === null) throw new ScanValidationError('urls must not be empty');
    if (urls.length > MAX_URLS) throw new ScanValidationError(`urls must not exceed ${MAX_URLS}`);
    if (options.mode === 'active' && options.confirmAuthorized !== true) {
      throw new ScanValidationError('mode: "active" requires confirmAuthorized: true');
    }
    // The identity-ownership attestation is layered on top of the active-mode one,
    // and only bites in active mode: replaying real sessions is an authenticated
    // active action, so a passive scan simply ignores any identities it is handed.
    if (
      options.mode === 'active' &&
      options.identities !== undefined &&
      options.identities.length > 0 &&
      options.confirmIdentitiesAuthorized !== true
    ) {
      throw new ScanValidationError('access-control identities require confirmIdentitiesAuthorized: true');
    }
    if (options.userAgent !== undefined && options.userAgent.trim() === '') {
      throw new ScanValidationError('userAgent must not be blank');
    }

    const deduped = dedupe(urls);
    const valid = deduped.filter(isAllowedUrl);
    const invalid = deduped.filter((u) => !isAllowedUrl(u));

    const now = new Date();
    const mode: ScanMode = options.mode ?? 'passive';
    // Drawn before the scan row is written: on a program scan the inventory is
    // what decides whether this run has anything to do at all.
    const inventoryHosts = programId === null ? [] : await this.#selectInventoryHosts(programId, mode);
    // `dedupe` only collapses repeats within the submitted list. A program scan
    // draws a second list from the inventory, and an operator who submits a URL
    // the inventory already covers would otherwise get two target rows for the
    // one host: the same request twice, and every finding counted twice in the
    // severity summary. The inventory row is the one kept — it carries the host
    // link that says which host the result belongs to.
    const inventoryUrls = new Set(
      inventoryHosts
        .map((host) => host.endpointUrl)
        .filter((url) => url !== null)
        .map(sameTargetKey),
    );
    const submitted = valid.filter((url) => !inventoryUrls.has(sameTargetKey(url)));
    const hasValid = valid.length > 0 || inventoryHosts.length > 0;

    const [scan] = this.#db
      .insert(scans)
      .values({
        name: options.name ?? defaultScanName(now),
        status: hasValid ? 'pending' : 'failed',
        urls: deduped,
        userAgent: options.userAgent ?? null,
        mode,
        programId,
        confirmAuthorized: options.confirmAuthorized ?? null,
        authorizationNote: options.authorizationNote ?? null,
        error: hasValid ? null : programId === null ? 'no valid URLs to scan' : 'no targets to scan',
        createdAt: now,
        completedAt: hasValid ? null : now,
      })
      .returning()
      .all();
    if (!scan) throw new Error('failed to insert scan');

    for (const url of invalid) {
      this.#db.insert(scanTargets).values({
        scanId: scan.id,
        url,
        status: 'invalid',
        error: 'malformed URL or disallowed scheme',
      }).run();
    }

    if (!hasValid) return scan;

    const submittedRows = submitted.map((url) =>
      this.#db
        .insert(scanTargets)
        .values({ scanId: scan.id, url, status: 'pending' })
        .returning()
        .get(),
    );

    // Inventory targets carry the host they came from, so results can tell an
    // operator which targets they never submitted.
    const inventoryRows = inventoryHosts.map((host) =>
      this.#db
        .insert(scanTargets)
        .values({ scanId: scan.id, url: host.endpointUrl ?? '', status: 'pending', enumeratedHostId: host.id })
        .returning()
        .get(),
    );
    // Stamped at selection, not at completion: a run that crashes partway must
    // not leave its hosts at the front of the queue forever.
    await this.#programsService?.markHostsScanned(inventoryHosts.map((host) => host.id));

    const targetRows = [...submittedRows, ...inventoryRows];

    // Identities ride in memory into the background run and are never written to
    // the database — the deliberate inverse of durable enumerated hosts. Passive
    // scans carry none: access-control checks are active-mode only.
    const identities = mode === 'active' ? options.identities ?? [] : [];

    void this.#runScan(scan.id, targetRows, scan.userAgent ?? this.#defaultUserAgent, scan.mode, programId, identities);

    return scan;
  }

  // The inventory hosts this run may reach, capped by mode and ordered so hosts
  // that appeared since the last run are scanned first.
  async #selectInventoryHosts(programId: number, mode: ScanMode): Promise<EnumeratedHost[]> {
    if (this.#programsService === null) {
      throw new ScanValidationError('this scanner was built without a programs service');
    }
    const program = await this.#programsService.getProgram(programId);
    if (program === null) throw new ScanValidationError(`program ${programId} not found`);
    return this.#programsService.selectHostsToScan(programId, hostCapFor(program, mode));
  }

  async getScan(id: number): Promise<ScanWithTargets | null> {
    const scan = this.#db.select().from(scans).where(eq(scans.id, id)).get();
    if (!scan) return null;

    // Newness is derived per read, like the inventory's (041): a finding is new unless
    // an earlier scan — by id, so re-reading an old scan never changes its answer —
    // recorded the same defect. Findings are still recorded on every scan.
    const prior = new Set(findingsBeforeScan(this.#db, id).map(({ url, ...finding }) => findingIdentity(url, finding)));

    const targetRows = this.#db.select().from(scanTargets).where(eq(scanTargets.scanId, id)).all();
    const targets = targetRows.map((target) => ({
      ...target,
      findings: this.#db
        .select()
        .from(findings)
        .where(eq(findings.scanTargetId, target.id))
        .all()
        .map((finding) => ({ ...finding, isNew: !prior.has(findingIdentity(target.url, finding)) })),
    }));

    const allFindings = targets.flatMap((target) => target.findings);

    return { ...scan, targets, findingsBySeverity: summarizeFindingsBySeverity(allFindings) };
  }

  async listScans(): Promise<Scan[]> {
    return this.#db.select().from(scans).orderBy(scans.createdAt).all().reverse();
  }

  async #runScan(
    scanId: number,
    targetRows: ScanTarget[],
    userAgent: string,
    mode: ScanMode,
    programId: number | null,
    identities: Identity[],
  ): Promise<void> {
    this.#db.update(scans).set({ status: 'running' }).where(eq(scans.id, scanId)).run();

    // Cached per scan run, not on the instance: the PRD requires CVE lookups to be
    // cached per unique version string *within a scan* and never reused across scans.
    const cveCache = new Map<string, OsvMatch | null>();
    // Cached per scan run too: identical finding-sets within one scan share a single
    // LLM call, but explanations are never reused across scans (findings differ by
    // target and time even when the category/severity shape repeats).
    const llmCache = new Map<string, (LlmEnrichment | null)[]>();

    // Roots are the operator-submitted targets: depth 0, and their own discovery
    // budget. Discovery can add new rows to the queue mid-run, so this loop drains a
    // growing queue rather than iterating the fixed initial batch.
    // Read once per run, not per page: the operator may edit the lists while a
    // scan is in flight, and a crawl that changed its mind halfway would be
    // impossible to reason about afterwards.
    const scope =
      programId === null || this.#programsService === null ? null : await this.#programsService.scopeOf(programId);

    const discovery: DiscoveryContext = {
      programId,
      scope,
      discoveredAt: new Date(),
      robotsByOrigin: new Map(),
      seenUrls: new Set(targetRows.map((t) => sameTargetKey(t.url))),
      graphqlProbedOrigins: new Set(),
      depthOf: new Map(targetRows.map((t) => [t.id, 0])),
      rootOf: new Map(targetRows.map((t) => [t.id, t.id])),
      discoveredCount: new Map(targetRows.map((t) => [t.id, new Budget(MAX_DISCOVERED_PER_ROOT)])),
    };

    const ssrf = mode === 'active' ? await this.#preflightSsrf(scanId) : null;

    const queue = [...targetRows];
    while (queue.length > 0) {
      const batch = queue.splice(0, this.#concurrency);
      const discoveredBatches = await Promise.all(
        batch.map((target) => this.#processTarget(target, cveCache, llmCache, userAgent, mode, discovery, ssrf)),
      );
      for (const discovered of discoveredBatches) queue.push(...discovered);
    }

    // Access-control (IDOR) runs once per scan, after the target queue drains: it
    // replays operator-declared private URLs across the supplied identities rather
    // than walking the crawl frontier. Active-mode only, and only when identities
    // were supplied — startScan already cleared both gates.
    if (identities.length > 0) await this.#runAccessControlChecks(scanId, identities);

    // The scan-level drain barrier: every SSRF payload across the whole scan has been
    // fired, so one bounded window resolves them all before the scan completes.
    if (ssrf !== null) {
      this.#persistSsrfOutcomes(await ssrf.drainCollaborator());
      const { fired, received, late, ownEgressDiscarded, unavailable } = ssrf.stats();
      console.warn(
        `[scan ${scanId}] ssrf fired=${fired} received=${received} late=${late} own-egress-discarded=${ownEgressDiscarded} unavailable=${unavailable}`,
      );
    }

    this.#db
      .update(scans)
      .set({ status: 'completed', completedAt: new Date() })
      .where(eq(scans.id, scanId))
      .run();
  }

  async #processTarget(
    target: ScanTarget,
    cveCache: Map<string, OsvMatch | null>,
    llmCache: Map<string, (LlmEnrichment | null)[]>,
    userAgent: string,
    mode: ScanMode,
    discovery: DiscoveryContext,
    ssrf: SsrfProbe<number> | null,
  ): Promise<ScanTarget[]> {
    console.warn(`[scan ${target.scanId}] ${target.url} started`);

    const targetUrl = new URL(target.url);
    const hostname = targetUrl.hostname;
    const disallowedAddress = this.#allowedHosts.has(hostname) ? null : await findDisallowedAddress(hostname);
    if (disallowedAddress !== null) {
      this.#db
        .update(scanTargets)
        .set({
          status: 'invalid',
          error: `refusing to scan ${hostname}: resolves to disallowed address ${disallowedAddress}`,
        })
        .where(eq(scanTargets.id, target.id))
        .run();

      console.warn(`[scan ${target.scanId}] ${target.url} rejected (disallowed address)`);
      return [];
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
    const start = performance.now();

    try {
      const response = await this.#fetchImpl(target.url, {
        redirect: 'manual',
        signal: controller.signal,
        headers: { 'user-agent': userAgent },
      });
      const elapsed = Math.round(performance.now() - start);
      const status: ScanTargetStatus = 'ok';
      const redirectLocation = response.headers.get('location');
      const responseHeaders = lowercaseHeaders(response.headers);
      const setCookies = response.headers.getSetCookie();

      // Read the body here, immediately after the fetch and while the abort timer
      // still bounds it. Discovery is the last step of the pipeline, so deferring
      // the read until then would let a throw from any intervening step (TLS, CVE,
      // enrichment, active-mode injection) silently skip discovery.
      const html = await readHtmlBody(response);

      this.#db
        .update(scanTargets)
        .set({
          status,
          statusCode: response.status,
          responseHeaders,
          responseTimeMs: elapsed,
          redirectLocation: redirectLocation ?? null,
        })
        .where(eq(scanTargets.id, target.id))
        .run();

      // Parsed once, here, and shared by every consumer below (body checks, the
      // generator-tag banner, discovery). An empty `html` means the body was not
      // HTML, was empty, or failed mid-stream — body-derived checks are simply
      // skipped, exactly as the TLS-check failure path degrades.
      const doc = html === '' ? null : parsePageDocument(html, targetUrl);

      const pendingFindings: PendingFinding[] = [...detectHeaderFindings(responseHeaders, setCookies, doc)];

      if (targetUrl.protocol === 'http:') {
        pendingFindings.push(NO_TLS_FINDING);
      } else {
        // TLS-check failures degrade gracefully (target stays `ok`, TLS columns/findings
        // are just skipped) rather than failing the target — mirrors the CVE-lookup
        // degrade-on-failure behavior planned for 005, and keeps one bad handshake from
        // aborting the whole concurrency batch via an unhandled rejection in #runScan.
        try {
          const port = targetUrl.port ? Number(targetUrl.port) : 443;
          const tlsInfo = await this.#tlsCheckImpl(hostname, port);

          this.#db
            .update(scanTargets)
            .set({ tlsVersion: tlsInfo.version, tlsCertExpiresAt: tlsInfo.certExpiresAt })
            .where(eq(scanTargets.id, target.id))
            .run();

          pendingFindings.push(...detectTlsFindings(tlsInfo));
        } catch (tlsErr) {
          const message = tlsErr instanceof Error ? tlsErr.message : String(tlsErr);
          console.warn(`[scan ${target.scanId}] ${target.url} TLS check failed: ${message}`);
        }
      }

      const requestBudget = new Budget(this.#maxExtraRequests);
      const robotsBody = await this.#fetchRobotsTxt(targetUrl, userAgent, requestBudget);
      pendingFindings.push(...(await this.#probeExposedFiles(targetUrl, userAgent, requestBudget)));
      const banner = extractVersionBanner(responseHeaders, robotsBody, doc);
      if (banner !== null) {
        const match = await this.#lookupCve(banner, cveCache, target.scanId, target.url);
        if (match !== null) {
          pendingFindings.push({
            category: CVE_FINDING_CATEGORY,
            severity: CVE_FINDING_SEVERITY,
            confidence: 'possible',
            cveId: match.cveId,
          });
        }
      }

      const enrichments =
        pendingFindings.length > 0
          ? await this.#enrichFindings(pendingFindings, llmCache, target.scanId, target.url)
          : [];

      for (let i = 0; i < pendingFindings.length; i++) {
        const finding = pendingFindings[i];
        if (finding === undefined) continue;
        const enrichment = enrichments[i] ?? null;
        this.#db
          .insert(findings)
          .values({
            scanTargetId: target.id,
            ...finding,
            explanation: finding.explanation ?? enrichment?.explanation ?? null,
            suggestedFix: enrichment?.suggestedFix ?? null,
          })
          .run();
      }

      if (mode === 'active') {
        await this.#injectQueryParams(target, targetUrl, userAgent);
        await this.#runOracleClasses(target, targetUrl);
        if (ssrf !== null) await ssrf.fire(targetUrl, target.id);
      }

      // Before the crawl, and in both modes: the two probe queries are read-only.
      await this.#probeGraphql(target, targetUrl, userAgent, discovery, llmCache);

      // Discovery runs regardless of mode — it's non-intrusive HTML parsing, not a
      // payload-sending check, so it isn't gated behind the active-mode attestation.
      const discovered = await this.#discoverTargets(target, targetUrl, html, robotsBody, userAgent, discovery);

      console.warn(`[scan ${target.scanId}] ${target.url} succeeded`);
      return discovered;
    } catch (err) {
      const timedOut = err instanceof Error && err.name === 'AbortError';
      const status: ScanTargetStatus = timedOut ? 'timeout' : 'unreachable';

      this.#db
        .update(scanTargets)
        .set({
          status,
          responseTimeMs: null,
          error: err instanceof Error ? err.message : String(err),
        })
        .where(eq(scanTargets.id, target.id))
        .run();

      console.warn(`[scan ${target.scanId}] ${target.url} ${timedOut ? 'timed-out' : 'failed'}`);
      return [];
    } finally {
      clearTimeout(timer);
    }
  }

  // A discovered link becomes a real `scan_targets` row, run through the identical
  // pipeline as a submitted URL, bounded to depth-2 and 25 discovered pages per
  // operator-submitted root (walking `discoveredFrom` back to the root would also
  // work but requires a DB round-trip per target; the in-memory maps are scoped to
  // one #runScan call and cost nothing extra).
  async #discoverTargets(
    target: ScanTarget,
    targetUrl: URL,
    html: string,
    robotsTxt: string | null,
    userAgent: string,
    discovery: DiscoveryContext,
  ): Promise<ScanTarget[]> {
    const { links, hostnames } = discoverLinks({ url: targetUrl, html }, robotsTxt, discovery.scope);

    // Recorded before the depth cap is applied: a host named by a page is a host
    // the operator should see in the inventory even when the crawl has run out of
    // depth to visit it. Out-of-scope and unscoped hosts are recorded too —
    // `recordHosts` classifies them, and neither is ever selected for a scan.
    if (discovery.programId !== null && hostnames.length > 0) {
      await this.#programsService?.recordHosts(
        discovery.programId,
        hostnames.map((hostname) => ({ hostname, source: 'crawl' as const })),
        discovery.discoveredAt,
      );
    }

    const depth = discovery.depthOf.get(target.id) ?? 0;
    if (depth >= MAX_DISCOVERY_DEPTH) return [];

    const rootId = discovery.rootOf.get(target.id) ?? target.id;
    const rows: (typeof scanTargets.$inferInsert)[] = [];

    for (const url of links) {
      if (discovery.seenUrls.has(sameTargetKey(url))) continue;

      // `discoverLinks` applied this page's robots.txt to this page's own host,
      // which is all it speaks for. A candidate on another host is gated here
      // instead, against that host's own rules — checked before the budget is
      // consumed, so a URL we may not fetch does not spend a page of it.
      const candidate = new URL(url);
      if (candidate.hostname !== targetUrl.hostname) {
        const prefixes = await this.#disallowedPrefixesFor(candidate, userAgent, discovery);
        if (prefixes === null) continue;
        if (prefixes.some((prefix) => candidate.pathname.startsWith(prefix))) continue;
      }

      // Breaking here leaves the rest of this page's links out of `seenUrls`, so a
      // sibling page under another root can still reach them — intended: the cap is
      // per root, not a global "never visit this URL again".
      if (discovery.discoveredCount.get(rootId)?.tryConsume() !== true) break;

      discovery.seenUrls.add(sameTargetKey(url));
      rows.push({ scanId: target.scanId, url, status: 'pending', discoveredFrom: target.id, discoveredVia: 'crawl' });
    }

    if (rows.length === 0) return [];

    // One insert for the whole page rather than one per link: up to 25 round-trips
    // per page otherwise, and #concurrency pages are in flight at once.
    const created = this.#db.insert(scanTargets).values(rows).returning().all();
    if (created.length !== rows.length) throw new Error('failed to insert discovered scan targets');

    for (const row of created) {
      discovery.depthOf.set(row.id, depth + 1);
      discovery.rootOf.set(row.id, rootId);
    }

    return created;
  }

  // Active-mode only: for each query parameter, substitute a unique canary payload,
  // fetch the mutated URL, then load it in a headless browser to see whether the
  // marker executes. Each attempt records its confirmation outcome so a
  // `not_vulnerable` (page escaped it) is visibly distinct from an `unavailable`
  // (we couldn't test it); a `confirmed` outcome also writes a definitive `xss`
  // finding. A target with no query parameters produces zero attempts. The mutated
  // URLs share the target's host, which the SSRF guard already cleared;
  // per-navigation redirect guarding is 012.
  async #injectQueryParams(target: ScanTarget, targetUrl: URL, userAgent: string): Promise<void> {
    const points = this.#xssClass.enumerate(targetUrl);
    if (points.length === 0) return;

    const attempts: InjectionAttempt[] = [];
    for (const point of points) {
      try {
        await this.#fetchImpl(point.url, { redirect: 'manual', headers: { 'user-agent': userAgent } });
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        console.warn(`[scan ${target.scanId}] ${point.url} injection fetch failed: ${message}`);
      }

      const result = await this.#browserSemaphore.run(() => this.#xssClass.confirm(point));
      attempts.push({ injectionPoint: point.injectionPoint, payload: point.payload, ...result });

      if (result.outcome === 'confirmed') {
        const [inserted] = this.#db
          .insert(findings)
          .values({
            scanTargetId: target.id,
            category: this.#xssClass.category,
            severity: 'high',
            confidence: 'definitive',
            injectionPoint: point.injectionPoint,
            payload: point.payload,
          })
          .returning({ id: findings.id })
          .all();

        // The evidence filename is the finding id, known only after the insert, so the
        // screenshot is written and linked here rather than at capture time.
        if (inserted !== undefined && result.screenshot !== undefined) {
          const evidencePath = await saveEvidence(target.scanId, inserted.id, result.screenshot);
          this.#db.update(findings).set({ evidencePath }).where(eq(findings.id, inserted.id)).run();
        }
      }
    }

    this.#db.update(scanTargets).set({ injectionAttempts: attempts }).where(eq(scanTargets.id, target.id)).run();
  }

  // Active-mode only: run every fetch-based injection class (SSTI, SQLi, LFI) against
  // the target's query parameters. Each class enumerates a payload per param and confirms
  // by fetching the mutated body — those fetches share the wider passive fetch budget
  // (#fetchSemaphore), not the browser cap XSS reserves, so adding classes doesn't
  // serialize their network work behind the two headless-browser slots. A confirmed
  // outcome writes a definitive finding for that class; other outcomes write nothing
  // (the per-attempt record is XSS-specific — see #injectQueryParams). Points and classes
  // run concurrently under the semaphore; the synchronous better-sqlite3 inserts don't race.
  async #runOracleClasses(target: ScanTarget, targetUrl: URL): Promise<void> {
    await Promise.all(
      this.#oracleClasses.flatMap((injectionClass) =>
        injectionClass.enumerate(targetUrl).map(async (point) => {
          const result = await this.#fetchSemaphore.run(() => injectionClass.confirm(point));
          if (result.outcome !== 'confirmed') return;

          this.#db
            .insert(findings)
            .values({
              scanTargetId: target.id,
              category: injectionClass.category,
              severity: 'high',
              confidence: 'definitive',
              injectionPoint: point.injectionPoint,
              payload: point.payload,
              evidenceSnippet: result.evidenceSnippet ?? null,
            })
            .run();
        }),
      ),
    );
  }

  // One SSRF probe per active scan run: it holds this scan's pending tokens in memory
  // until the drain resolves them, and fire shares the oracle fetch budget. The
  // preflight self-test proves the collaborator end-to-end and learns Colossus's own
  // egress IPs; with no collaborator, or a failed or throwing self-test, the probe
  // fires nothing and reports SSRF `unavailable` per param — never a failed scan.
  async #preflightSsrf(scanId: number): Promise<SsrfProbe<number>> {
    if (this.#collaborator === null) return makeUnavailableSsrfProbe('collaborator-not-configured');
    let result;
    try {
      result = await this.#collaborator.selfTest(this.#ssrfFetchImpl);
    } catch (err) {
      result = { ok: false as const, reason: err instanceof Error ? err.message : String(err) };
    }
    if (!result.ok) {
      console.warn(`[scan ${scanId}] ssrf collaborator self-test failed: ${result.reason}`);
      return makeUnavailableSsrfProbe(`collaborator-self-test-failed: ${result.reason}`);
    }
    return makeSsrfProbe<number>(
      (url) => this.#fetchSemaphore.run(() => this.#ssrfFetchImpl(url)),
      this.#collaborator,
      { ...(this.#ssrfDrainTiming ?? DEFAULT_DRAIN_TIMING), ownEgressIps: result.ownEgressIps },
    );
  }

  // Every SSRF verdict is recorded as an `oob` attempt on its target, merged into —
  // never replacing — the XSS attempts already there; an `internal-read` attempt is
  // added only on a signature match (a miss has no honest negative). Either signal
  // writes one definitive finding per (target, param) at the highest tier — `high` for
  // oob, `critical` for internal-read — carrying its body-free proof as
  // `structured_evidence`. `context` is the scan-target id.
  #persistSsrfOutcomes(outcomes: SsrfOutcome<number>[]): void {
    const byTarget = new Map<number, InjectionAttempt[]>();
    for (const outcome of outcomes) {
      const attempts = byTarget.get(outcome.context) ?? [];
      attempts.push({
        check: 'ssrf',
        phase: 'oob',
        injectionPoint: outcome.param,
        payload: outcome.payload,
        outcome: outcome.outcome,
        ...(outcome.error === undefined ? {} : { error: outcome.error }),
      });
      if (outcome.internalRead !== undefined) {
        attempts.push({
          check: 'ssrf',
          phase: 'internal-read',
          injectionPoint: outcome.param,
          payload: outcome.internalRead.payload,
          outcome: 'confirmed',
        });
      }
      byTarget.set(outcome.context, attempts);
    }
    for (const [targetId, ssrfAttempts] of byTarget) {
      const [row] = this.#db
        .select({ injectionAttempts: scanTargets.injectionAttempts })
        .from(scanTargets)
        .where(eq(scanTargets.id, targetId))
        .all();
      const merged = [...(row?.injectionAttempts ?? []), ...ssrfAttempts];
      this.#db.update(scanTargets).set({ injectionAttempts: merged }).where(eq(scanTargets.id, targetId)).run();
    }

    for (const outcome of outcomes) {
      if (outcome.evidence === undefined || outcome.severity === undefined) continue;
      this.#db
        .insert(findings)
        .values({
          scanTargetId: outcome.context,
          category: 'ssrf',
          severity: outcome.severity,
          confidence: 'definitive',
          injectionPoint: outcome.param,
          payload: outcome.payload,
          structuredEvidence: JSON.stringify(outcome.evidence),
        })
        .run();
    }
  }

  // Replays each identity's declared-private URLs across the other identities and
  // the synthesized no-auth control, then persists any `idor` outcome. Each finding
  // hangs off a fresh scan-target row carrying the leaked URL, so it surfaces under
  // `GET /scans/:id` exactly like every other finding. The proof is digests, statuses
  // and identity labels only — no response body — so the report never leaks what the
  // defect exposes. Identities are never written to the database.
  async #runAccessControlChecks(scanId: number, identities: Identity[]): Promise<void> {
    let outcomes;
    let errors;
    try {
      ({ outcomes, errors } = await runAccessControlChecks(identities, this.#headeredFetchImpl));
    } catch (err) {
      // A replay fetch failing (unreachable host, refused address) degrades to "no
      // access-control findings" rather than aborting the scan — mirrors the TLS/CVE
      // degrade paths.
      const message = err instanceof Error ? err.message : String(err);
      console.warn(`[scan ${scanId}] access-control checks failed: ${message}`);
      return;
    }

    // A stale identity session surfaces as a reported scan error rather than a
    // silent miss: one target row per stale-URL carries the error naming the
    // identity, so the operator sees it via GET /scans/:id and knows to re-supply
    // that identity. No finding is fabricated for the URL. The error message is
    // digests/labels only — never the private body.
    for (const error of errors) {
      this.#db
        .insert(scanTargets)
        .values({ scanId, url: error.url, status: 'unreachable', error: error.message })
        .run();
    }

    // One target row per leaked URL, reused across outcomes: a URL exposed to two
    // peers (or mutually declared by both) yields two distinct findings — different
    // unauthorized principals — but must not double as two target rows for the one
    // URL, which would inflate the target count under GET /scans/:id.
    const targetIdByUrl = new Map<string, number>();
    for (const outcome of outcomes) {
      let targetId = targetIdByUrl.get(outcome.url);
      if (targetId === undefined) {
        const [target] = this.#db
          .insert(scanTargets)
          .values({ scanId, url: outcome.url, status: 'ok' })
          .returning()
          .all();
        if (target === undefined) throw new Error('failed to insert access-control scan target');
        targetId = target.id;
        targetIdByUrl.set(outcome.url, targetId);
      }

      this.#db
        .insert(findings)
        .values({
          scanTargetId: targetId,
          category: outcome.category,
          severity: 'high',
          // The cross-identity match is a fact about the responses, not a guess:
          // definitive, exactly as the oracle-confirmed injection findings are.
          confidence: 'definitive',
          structuredEvidence: JSON.stringify({ kind: 'access-control', ...outcome.proof }),
        })
        .run();
    }
  }

  // The SSRF-guarded headered fetch the access-control oracle replays through in
  // production: it refuses a private/loopback/link-local/metadata address before
  // issuing the request, attaches the identity's opaque headers verbatim, and reads
  // a bounded body so a huge response can't exhaust memory. The body is only ever
  // digested downstream, never stored.
  async #guardedHeaderedFetch(url: string, headers: Record<string, string>): Promise<{ status: number; body: string }> {
    const hostname = new URL(url).hostname;
    if (!this.#allowedHosts.has(hostname)) {
      const disallowed = await findDisallowedAddress(hostname);
      if (disallowed !== null) throw new Error(`refusing to replay ${hostname}: resolves to disallowed address ${disallowed}`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
    try {
      const response = await this.#fetchImpl(url, { redirect: 'manual', signal: controller.signal, headers });
      return { status: response.status, body: await readBoundedText(response, MAX_HTML_BYTES) };
    } finally {
      clearTimeout(timer);
    }
  }

  // One robots.txt per origin per run, memoised on the promise so that pages
  // fetched concurrently share the single request rather than racing it.
  async #disallowedPrefixesFor(origin: URL, userAgent: string, discovery: DiscoveryContext): Promise<string[] | null> {
    const cached = discovery.robotsByOrigin.get(origin.origin);
    if (cached !== undefined) return cached;

    const pending = (async (): Promise<string[] | null> => {
      // The candidate host has not cleared the SSRF guard yet — `#processTarget`
      // only does that once a target exists — and fetching its robots.txt is
      // already a request to it. Refused here means the crawl never goes near it.
      if (!this.#allowedHosts.has(origin.hostname) && (await findDisallowedAddress(origin.hostname)) !== null) {
        return null;
      }
      return disallowedPrefixes(await this.#fetchRobotsTxt(origin, userAgent, new Budget(1)));
    })();
    discovery.robotsByOrigin.set(origin.origin, pending);
    return pending;
  }

  async #fetchRobotsTxt(targetUrl: URL, userAgent: string, budget: Budget): Promise<string | null> {
    if (!budget.tryConsume()) return null;
    try {
      const robotsUrl = new URL('/robots.txt', targetUrl).toString();
      const response = await this.#fetchImpl(robotsUrl, { redirect: 'manual', headers: { 'user-agent': userAgent } });
      return await readBoundedText(response, MAX_ROBOTS_BYTES);
    } catch {
      // robots.txt is an extra probe surface, not a required one — a missing or
      // broken robots.txt just means banner extraction relies on headers alone.
      return null;
    }
  }

  // Same-origin GETs for ordinary paths: no payload, so this runs in passive mode and
  // needs no attestation. The host has already cleared the SSRF guard in #processTarget
  // and every probe URL is built against it, so no probe can reach a different host.
  // Probes the target's host for a GraphQL endpoint, once per origin per run. A hit
  // becomes its own target row, owned by the GraphQL module: it is never queued, so it
  // gets no crawl, no passive checks and no active checks, and it sits outside the
  // discovery cap. The host already passed the SSRF guard in #processTarget, and
  // redirects are never followed, so a POST is never re-sent elsewhere.
  async #probeGraphql(
    target: ScanTarget,
    targetUrl: URL,
    userAgent: string,
    discovery: DiscoveryContext,
    llmCache: Map<string, (LlmEnrichment | null)[]>,
  ): Promise<void> {
    if (discovery.graphqlProbedOrigins.has(targetUrl.origin)) return;
    discovery.graphqlProbedOrigins.add(targetUrl.origin);

    const fetch: GraphqlFetch = (url, init) =>
      this.#fetchImpl(url, {
        ...init,
        redirect: 'manual',
        signal: AbortSignal.timeout(this.#timeoutMs),
        headers: { ...(init.headers as Record<string, string>), 'user-agent': userAgent },
      });
    const { endpoint } = await probeHost(targetUrl, fetch);
    if (endpoint === null) return;

    const key = sameTargetKey(endpoint.url);
    if (discovery.seenUrls.has(key)) return;
    discovery.seenUrls.add(key);

    const row = this.#db
      .insert(scanTargets)
      .values({
        scanId: target.scanId,
        url: endpoint.url,
        status: 'ok',
        discoveredFrom: target.id,
        discoveredVia: 'graphql-probe',
        graphqlEndpoint: {
          introspection: endpoint.introspection,
          ...(endpoint.reason === undefined ? {} : { reason: endpoint.reason }),
          detectedBy: endpoint.detectedBy,
        },
      })
      .returning()
      .get();

    if (endpoint.evidence === undefined) return;
    const finding: PendingFinding = {
      category: GRAPHQL_INTROSPECTION_FINDING.category,
      severity: GRAPHQL_INTROSPECTION_FINDING.severity,
      confidence: GRAPHQL_INTROSPECTION_FINDING.confidence,
    };
    const [enrichment] = await this.#enrichFindings([finding], llmCache, target.scanId, endpoint.url);
    this.#db
      .insert(findings)
      .values({
        scanTargetId: row.id,
        ...finding,
        structuredEvidence: JSON.stringify(endpoint.evidence),
        explanation: enrichment?.explanation ?? null,
        suggestedFix: enrichment?.suggestedFix ?? null,
      })
      .run();
  }

  async #probeExposedFiles(targetUrl: URL, userAgent: string, budget: Budget): Promise<PendingFinding[]> {
    const result: PendingFinding[] = [];

    for (const probe of EXPOSED_FILE_PROBES) {
      if (!budget.tryConsume()) break;

      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.#timeoutMs);
      try {
        const url = new URL(probe.path, targetUrl).toString();
        const response = await this.#fetchImpl(url, {
          redirect: 'manual',
          signal: controller.signal,
          headers: { 'user-agent': userAgent },
        });
        if (response.status !== 200) continue;
        if (!probe.matches(await response.text())) continue;

        result.push({
          category: probe.category,
          severity: probe.severity,
          confidence: 'definitive',
          explanation: probe.explanation,
        });
      } catch {
        // A probe is best-effort: an unreachable or slow path says nothing about the
        // target's primary status, so it must not fail the target.
      } finally {
        clearTimeout(timer);
      }
    }

    return result;
  }

  async #lookupCve(
    banner: VersionBanner,
    cache: Map<string, OsvMatch | null>,
    scanId: number,
    url: string,
  ): Promise<OsvMatch | null> {
    const key = `${banner.software}/${banner.version}`;
    if (cache.has(key)) return cache.get(key) ?? null;

    let match: OsvMatch | null = null;
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        match = await this.#osvCheckImpl(banner);
        break;
      } catch (err) {
        if (attempt === 2) {
          const message = err instanceof Error ? err.message : String(err);
          console.warn(`[scan ${scanId}] ${url} CVE lookup failed after retry: ${message}`);
        }
      }
    }

    cache.set(key, match);
    return match;
  }

  async #enrichFindings(
    findingsToEnrich: PendingFinding[],
    cache: Map<string, (LlmEnrichment | null)[]>,
    scanId: number,
    url: string,
  ): Promise<(LlmEnrichment | null)[]> {
    const key = JSON.stringify(
      findingsToEnrich.map((f) => ({
        category: f.category,
        severity: f.severity,
        confidence: f.confidence,
        cveId: f.cveId ?? null,
      })),
    );
    const cached = cache.get(key);
    if (cached !== undefined) return cached;

    const requests: EnrichmentRequest[] = findingsToEnrich.map((finding, i) => ({
      ...finding,
      id: `f${i}`,
    }));

    let byId = new Map<string, LlmEnrichmentResult>();
    for (let attempt = 1; attempt <= 2; attempt++) {
      try {
        const enrichments = await this.#llmEnrichImpl(requests);
        byId = new Map(enrichments.map((e) => [e.id, e]));
        break;
      } catch (err) {
        if (attempt === 2) {
          const message = err instanceof Error ? err.message : String(err);
          console.warn(`[scan ${scanId}] ${url} LLM enrichment failed after retry: ${message}`);
        }
      }
    }

    // Matched by synthetic id, not array position: a short, reordered, or truncated
    // response leaves the unmatched findings null instead of misattributing another
    // finding's explanation/suggestedFix to them.
    const result: (LlmEnrichment | null)[] = requests.map((request) => {
      const match = byId.get(request.id);
      return match !== undefined ? { explanation: match.explanation, suggestedFix: match.suggestedFix } : null;
    });

    cache.set(key, result);
    return result;
  }
}
