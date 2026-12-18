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

export type GraphqlEndpoint = {
  url: string;
  detectedBy: 'typename';
  introspection: 'enabled' | 'unavailable';
  evidence?: GraphqlIntrospectionEvidence;
};

export type GraphqlProbeResult = { endpoint: GraphqlEndpoint | null };

// Probed in order, stopping at the first confirmed endpoint on a host.
const PROBE_PATHS = ['/graphql', '/api/graphql', '/v1/graphql', '/api/v1/graphql'];

const TYPENAME_QUERY = '{__typename}';
const INTROSPECTION_QUERY = '{__schema{queryType{name} mutationType{name} types{name}}}';

// Undefined when the request failed or the body isn't JSON: either way, not a GraphQL
// answer. Telling failures apart from clean misses is the per-host probe status (061).
async function postQuery(fetch: GraphqlFetch, url: string, query: string): Promise<unknown> {
  try {
    const response = await fetch(url, {
      method: 'POST',
      headers: { 'content-type': 'application/json', accept: 'application/json' },
      body: JSON.stringify({ query }),
    });
    return JSON.parse(await response.text());
  } catch {
    return undefined;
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
  const response = await postQuery(fetch, url, INTROSPECTION_QUERY);
  const queryType = field(response, 'data', '__schema', 'queryType', 'name');
  if (typeof queryType !== 'string') return { url, detectedBy: 'typename', introspection: 'unavailable' };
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
    const response = await postQuery(fetch, url, TYPENAME_QUERY);
    if (typeof field(response, 'data', '__typename') === 'string') {
      return { endpoint: await introspect(fetch, url) };
    }
  }
  return { endpoint: null };
}
