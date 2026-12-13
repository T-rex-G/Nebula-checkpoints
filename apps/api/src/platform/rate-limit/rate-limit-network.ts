import { isIP } from 'node:net';

/*
 * The network a request's address is counted as.
 *
 * Express names the client by the address the trusted hop reported, spelled
 * as that hop or the socket wrote it, and the limiter counted that text. Two
 * consequences followed. An IPv4 client reached a dual-stack socket as
 * ::ffff:a.b.c.d and the same client through a proxy as a.b.c.d: two
 * spellings, two allowances. And an IPv6 address is one of the 2^64 a single
 * subnet holds -- a host is routinely handed a whole /64 and can answer from
 * any address in it -- so a caller that changed its address per request was
 * never counted twice.
 *
 * So the address is read rather than copied. An IPv4 address is itself,
 * however it was spelled: dotted, mapped into IPv6 (::ffff:0:0/96) or
 * translated by the well-known NAT64 prefix (64:ff9b::/96). An IPv6 address
 * is counted with its /64, the smallest network an operator assigns to one
 * subscriber or one link. Anything that is not an address -- a socket with
 * none, a forwarding header with something else in it -- has no network, and
 * the caller counts it in the one bucket for requests nobody can be told
 * apart in.
 *
 * `host` keeps the whole address in one canonical spelling, for a limit that
 * is per sender rather than per network.
 */

export type AddressFamily = 'ipv4' | 'ipv6' | '';

export interface RateLimitNetwork {
  readonly family: AddressFamily;
  /* The address in one spelling: dotted for IPv4, eight four-digit groups for IPv6; '' for none. */
  readonly host: string;
  /* What is counted together: the IPv4 address, or the IPv6 /64 it lies in; '' for none. */
  readonly network: string;
}

export const IPV6_NETWORK_PREFIX = 64;
const NONE: RateLimitNetwork = Object.freeze({ family: '', host: '', network: '' });

/* An IPv6 address's eight groups; the address has already been read as IPv6 by node:net. */
function groupsOf(text: string): number[] | null {
  let rest = text;
  const trailing: number[] = [];
  const dotted = /^(.*:)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(rest);
  if (dotted) {
    const [a = 0, b = 0, c = 0, d = 0] = [dotted[2], dotted[3], dotted[4], dotted[5]].map(Number);
    trailing.push(a * 256 + b, c * 256 + d);
    const head = dotted[1] ?? '';
    rest = head.endsWith('::') ? head : head.slice(0, -1);
  }
  const halves = rest.split('::');
  if (halves.length > 2) return null;
  const read = (part: string | undefined): number[] => (part ? part.split(':').map(group => Number.parseInt(group, 16)) : []);
  const left = read(halves[0]);
  const right = read(halves[1]);
  const elided = 8 - left.length - right.length - trailing.length;
  if (halves.length === 2 ? elided < 1 : elided !== 0) return null;
  const groups = [...left, ...new Array<number>(halves.length === 2 ? elided : 0).fill(0), ...right, ...trailing];
  return groups.length === 8 && groups.every(group => Number.isInteger(group) && group >= 0 && group <= 0xffff) ? groups : null;
}

const dottedOf = (high: number, low: number): string => [high >> 8, high & 0xff, low >> 8, low & 0xff].join('.');
const hex = (group: number): string => group.toString(16).padStart(4, '0');

function ipv4(address: string): RateLimitNetwork {
  return { family: 'ipv4', host: address, network: address };
}

export function rateLimitNetwork(address: unknown): RateLimitNetwork {
  if (typeof address !== 'string' || address.length > 64) return NONE;
  /* A zone names the interface a link-local address was reached on, not a different host. */
  const text = address.split('%')[0] ?? '';
  const family = isIP(text);
  if (family === 4) return ipv4(text);
  if (family !== 6) return NONE;
  const groups = groupsOf(text.toLowerCase());
  if (!groups) return NONE;
  const [g0 = 0, g1 = 0, g2 = 0, g3 = 0, g4 = 0, g5 = 0, g6 = 0, g7 = 0] = groups;
  /* An IPv4 client, mapped onto a dual-stack socket or translated by the well-known NAT64 prefix. */
  if (g0 === 0 && g1 === 0 && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0xffff) return ipv4(dottedOf(g6, g7));
  if (g0 === 0x64 && g1 === 0xff9b && g2 === 0 && g3 === 0 && g4 === 0 && g5 === 0) return ipv4(dottedOf(g6, g7));
  return {
    family: 'ipv6',
    host: groups.map(hex).join(':'),
    network: `${[g0, g1, g2, g3].map(hex).join(':')}::/${IPV6_NETWORK_PREFIX}`
  };
}
