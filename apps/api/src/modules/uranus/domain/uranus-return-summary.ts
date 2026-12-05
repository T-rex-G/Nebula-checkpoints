// A summary stores formal slots and expression sites. Values, evidence and
// execution mode belong to the invocation which instantiates it.
export type ReturnTerm<Site> =
  | { op: 'argument'; site: Site; slot: number }
  | { op: 'field'; site: Site; base: ReturnTerm<Site>; name: string }
  | { op: 'choice'; site: Site; guard: Site; slot?: number; yes: ReturnTerm<Site>; no: ReturnTerm<Site> }
  | { op: 'read'; site: Site };

export interface ReturnFrame<Site, Value> {
  admit(site: Site, depth: number): boolean;
  read(site: Site, depth: number): Value;
  argument(slot: number, site: Site, depth: number): Value;
  project(base: Value, name: string, site: Site, depth: number): Value;
  test(slot: number | undefined, site: Site, depth: number): boolean | undefined;
  join(values: Value[]): Value;
}

function evaluateTerm<Site, Value>(term: ReturnTerm<Site>, frame: ReturnFrame<Site, Value>, depth: number): Value {
  if (term.op === 'read' || !frame.admit(term.site, depth)) return frame.read(term.site, depth);
  switch (term.op) {
    case 'argument': return frame.argument(term.slot, term.site, depth);
    case 'field': return frame.project(evaluateTerm(term.base, frame, depth + 2), term.name, term.site, depth + 2);
    case 'choice': {
      const decision = frame.test(term.slot, term.guard, depth + 1);
      if (decision !== undefined) return evaluateTerm(decision ? term.yes : term.no, frame, depth + 1);
      return frame.join([evaluateTerm(term.yes, frame, depth + 1), evaluateTerm(term.no, frame, depth + 1)]);
    }
  }
}

export function instantiateReturn<Site, Value>(body: ReturnTerm<Site>, frame: ReturnFrame<Site, Value>, depth: number): Value {
  return evaluateTerm(body, frame, depth);
}
