/* How grave a finding would be, as every page draws it: a shape for each severity, so the three differ without their tint. */
import type { ReactElement, ReactNode } from 'react';

import { severityLabel } from './scan-model.ts';
import type { Severity } from './scan-model.ts';

const SEVERITY_SHAPES: Readonly<Record<Severity, string>> = Object.freeze({
  critical: 'M8 1.5 14.5 8 8 14.5 1.5 8z',
  serious: 'M8 2 14.5 13.5h-13z',
  warning: 'M8 2.5a5.5 5.5 0 1 0 0 11 5.5 5.5 0 0 0 0-11z'
});
/* The shape alone, where the word is said beside it. */
export const SeverityIcon = ({ severity }: { readonly severity: Severity }): ReactElement =>
  <svg className="ws-sev-icon" viewBox="0 0 16 16" aria-hidden="true" focusable="false"><path d={SEVERITY_SHAPES[severity]} /></svg>;
/* The shape and tint with the severity's word, or with what is beside it when the word is already said (a count under its label). A count of none recedes. */
export function SeverityMark({ severity, zero = false, children }: { readonly severity: Severity; readonly zero?: boolean; readonly children?: ReactNode }): ReactElement {
  return <span className="ws-sev" data-severity={severity} data-zero={zero ? 'true' : undefined}><SeverityIcon severity={severity} />{children ?? severityLabel(severity)}</span>;
}
