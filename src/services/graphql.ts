// GraphQL endpoint detection and introspection exposure. This module owns every
// GraphQL request Colossus sends, and it sends exactly two operations: the fixed
// read-only queries below. There is deliberately no way to send a caller-supplied
// operation, which is what keeps GraphQL probing safe to run in passive mode.

// The same shape as the scanner's own fetch. The scanner hands in a fetch for a host
// the SSRF guard has already cleared, with redirects left unfollowed.
export type GraphqlFetch = (url: string, init: RequestInit) => Promise<Response>;

export type GraphqlIntrospectionEvidence = {
  kind: 'graphql-introspection';
  url: string;
  queryType: string;
  typeCount: number;
  mutationsExposed: boolean;
};

// Why a GraphQL check could not give a real answer. Closed on purpose: the dashboard
// words each one, so a new reason is a deliberate change in both places.
export type GraphqlReason =
  | 'timeout'
  | 'network-error'
  | 'server-error'
  | 'blocked-by-guard'
  | 'rate-limited'
  | 'redirected'
  | 'response-too-large'
  | 'auth-required'
  | 'off-by-operator';

export type GraphqlEndpoint = {
  url: string;
  detectedBy: 'typename';
  introspection: 'enabled' | 'disabled' | 'unavailable';
  reason?: GraphqlReason;
  evidence?: GraphqlIntrospectionEvidence;
};

export type GraphqlProbeResult = { endpoint: GraphqlEndpoint | null };

// Probed in order, stopping at the first confirmed endpoint on a host.
const PROBE_PATHS = ['/graphql', '/api/graphql', '/v1/graphql', '/api/v1/graphql'];

const TYPENAME_QUERY = '{__typename}';
const INTROSPECTION_QUERY = '{__schema{queryType{name} mutationType{name} types{name}}}';

// A body past this is never parsed, not even partly: a cut-off JSON document could
// read as something it isn't.
const MAX_RESPONSE_BYTES = 1024 * 1024;

// What happened on the wire, and nothing more: what the body means is the caller's call.
type QueryResult = { status: 'ok'; body: unknown } | { status: 'failed'; reason: GraphqlReason };

class ResponseTooLarge extends Error {}

// Reads the body in chunks and gives up as soon as it passes the cap, so an endless
// or huge response never sits in memory whole.
async function readCapped(response: Response): Promise<string> {
  if (response.body === null) return '';
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_RESPONSE_BYTES) {
      await reader.cancel();
      throw new ResponseTooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function postQuery(fetch: GraphqlFetch, url: string, query: string): Promise<QueryResult> {
  let response: Response;
  try {
    response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ query }),
    });
  } catch (error) {
    // The scanner's fetch carries an AbortSignal.timeout, which rejects with this name.
    const timedOut = error instanceof Error && error.name === 'TimeoutError';
    return { status: 'failed', reason: timedOut ? 'timeout' : 'network-error' };
  }
  // fetch resolves on a 5xx: it is a response, just not an answer.
  if (response.status >= 500) return { status: 'failed', reason: 'server-error' };
  try {
    return { status: 'ok', body: JSON.parse(await readCapped(response)) };
  } catch (error) {
    if (error instanceof ResponseTooLarge) return { status: 'failed', reason: 'response-too-large' };
    // Not JSON (or the body broke off mid-read): the server did not give a GraphQL answer.
    return { status: 'failed', reason: 'server-error' };
  }
}

function field(value: unknown, ...path: string[]): unknown {
  let current = value;
  for (const key of path) {
    if (typeof current !== 'object' || current === null) return undefined;
    current = (current as Record<string, unknown>)[key];
  }
  return current;
}

async function introspect(fetch: GraphqlFetch, url: string): Promise<GraphqlEndpoint> {
  const result = await postQuery(fetch, url, INTROSPECTION_QUERY);
  if (result.status === 'failed') {
    return { url, detectedBy: 'typename', introspection: 'unavailable', reason: result.reason };
  }
  const response = result.body;
  const queryType = field(response, 'data', '__schema', 'queryType', 'name');
  if (typeof queryType !== 'string') {
    // The server refused in GraphQL's own terms. Judged by shape alone, never by the
    // error message, whose wording differs across every server.
    const errors = field(response, 'errors');
    const refused = Array.isArray(errors) && errors.length > 0 && field(response, 'data', '__schema') == null;
    return refused
      ? { url, detectedBy: 'typename', introspection: 'disabled' }
      : { url, detectedBy: 'typename', introspection: 'unavailable', reason: 'server-error' };
  }
  const types = field(response, 'data', '__schema', 'types');
  return {
    url,
    detectedBy: 'typename',
    introspection: 'enabled',
    evidence: {
      kind: 'graphql-introspection',
      url,
      queryType,
      typeCount: Array.isArray(types) ? types.length : 0,
      mutationsExposed: field(response, 'data', '__schema', 'mutationType') != null,
    },
  };
}

export async function probeHost(origin: URL, fetch: GraphqlFetch): Promise<GraphqlProbeResult> {
  for (const path of PROBE_PATHS) {
    const url = new URL(path, origin).toString();
    // A failed detection request is just "not here": telling failures apart from clean
    // misses is the per-host probe status (061).
    const result = await postQuery(fetch, url, TYPENAME_QUERY);
    if (result.status === 'ok' && typeof field(result.body, 'data', '__typename') === 'string') {
      return { endpoint: await introspect(fetch, url) };
    }
  }
  return { endpoint: null };
}
