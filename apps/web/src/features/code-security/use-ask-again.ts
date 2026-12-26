/*
 * Asks again for what is due and nobody will tell of: a judgement by the feed of advisories that changes nothing is
 * recorded nowhere (ADR-125), so a page that shows one as still to come has to ask. Each wait is twice the last, and
 * together they last past the minute the service leaves a repository it could not judge; then no more until told anew.
 */
import { useEffect, useRef } from 'react';

const FIRST_WAIT_MS = 6000;
const EACH_LONGER = 2;
const MOST_ASKS = 4;

/* `due` is false while an answer is out, so each wait begins with the last answer; `told` is another value when it is to begin anew. */
export function useAskAgain(due: boolean, told: unknown, ask: () => void): void {
  const asked = useRef(0);
  const again = useRef(ask);
  useEffect(() => { again.current = ask; });
  useEffect(() => { asked.current = 0; }, [told]);
  useEffect(() => {
    if (!due || asked.current === MOST_ASKS) return undefined;
    const timer = setTimeout(() => { asked.current += 1; again.current(); }, FIRST_WAIT_MS * EACH_LONGER ** asked.current);
    return () => clearTimeout(timer);
  }, [due]);
}
