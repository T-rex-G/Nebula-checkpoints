/*
 * The map's arithmetic: a name cut to the room there is for it, where the camera goes when it is zoomed, and the
 * shortest chain of relations between two records. No DOM here.
 *
 * The camera is a zoom and a pan from the stage's centre. These say where to send it, and never move it themselves.
 */

/* A text of at most so many characters: what is cut off is told by the last of them. */
export const short = (text: string, most: number): string => (text.length > most ? `${text.slice(0, most - 1)}…` : text);

export const clamp = (value: number, least: number, most: number): number => Math.max(least, Math.min(most, value));

/* ---- The camera ------------------------------------------------------------------------------------------------ */

/* How far a reader may zoom by hand, and how large the map is drawn at the most when it is fitted to the stage. */
const FURTHEST = 0.35;
const CLOSEST = 2.6;
export const ZOOM = Object.freeze({ min: FURTHEST, max: CLOSEST });
export const FIT_MAX = 1.35;

export interface CameraTarget { readonly zoom: number; readonly panX: number; readonly panY: number }
/* A camera with the size of the stage it is on. */
export interface Camera extends CameraTarget { readonly width: number; readonly height: number }

const HALF = 0.5;
interface Point { readonly x: number; readonly y: number }
/* Where the map's own nought stands on the stage. */
const nought = ({ width, height, panX, panY }: Camera): Point => ({ x: width * HALF + panX, y: height * HALF + panY });

/* Zoomed about a point on the stage: what is under it stays under it. */
export function zoomAround(camera: Camera, x: number, y: number, zoom: number): CameraTarget {
  const next = clamp(zoom, ZOOM.min, ZOOM.max);
  const at = nought(camera);
  const scale = next / camera.zoom;
  return { zoom: next, panX: camera.panX + (x - at.x) * (1 - scale), panY: camera.panY + (y - at.y) * (1 - scale) };
}

/* A step in or out about the stage's centre. */
export function zoomStep(from: CameraTarget, factor: number): CameraTarget {
  const zoom = clamp(from.zoom * factor, ZOOM.min, ZOOM.max);
  const scale = zoom / from.zoom;
  return { zoom, panX: from.panX * scale, panY: from.panY * scale };
}

/* ---- How two records are joined -------------------------------------------------------------------------------- */

/* What a relation must have to be walked: its two ends. */
export interface Link { readonly source: string; readonly target: string }

/* A relation on the path, the way it was walked: one followed against its direction is marked, so that it can be said which way it points. */
export type PathStep<E extends Link> = E & { readonly reversed?: boolean };

export interface GraphPath<E extends Link> {
  /* The records from the start to the end, both included. */
  readonly nodeIds: readonly string[];
  /* The relations between them, one fewer than the records. */
  readonly edges: readonly PathStep<E>[];
}

interface Way<E extends Link> { readonly next: string; readonly edge: PathStep<E> }
interface Came<E extends Link> { readonly node: string; readonly edge: PathStep<E> }

/*
 * Breadth first from the start, so the first time the end is reached is by the fewest relations, each followed either
 * way; among paths as short, the one whose relations come first in the graph's order, so the same graph always gives
 * the same path. Null when no chain joins them, when either is not in the graph, or when they are the same record.
 */
export function shortestPath<E extends Link>(nodes: readonly { readonly id: string }[], edges: readonly E[], startId: string, endId: string): GraphPath<E> | null {
  const ways = new Map<string, Way<E>[]>(nodes.map(node => [node.id, []]));
  if (startId === endId || !ways.has(startId) || !ways.has(endId)) return null;
  edges.forEach(edge => {
    const from = ways.get(edge.source), to = ways.get(edge.target);
    if (!from || !to) return;
    from.push({ next: edge.target, edge });
    to.push({ next: edge.source, edge: { ...edge, reversed: true } });
  });
  /* How each record was first come to; the start, by nothing. */
  const came = new Map<string, Came<E> | null>([[startId, null]]);
  const goOn = (reached: readonly string[]): void => {
    const next = reached.flatMap(node => (ways.get(node) ?? []).flatMap(way => {
      if (came.has(way.next)) return [];
      came.set(way.next, { node, edge: way.edge });
      return [way.next];
    }));
    if (next.length && !came.has(endId)) goOn(next);
  };
  goOn([startId]);
  return came.has(endId) ? pathTo(came, endId) : null;
}

function pathTo<E extends Link>(came: ReadonlyMap<string, Came<E> | null>, endId: string): GraphPath<E> {
  const steps: Came<E>[] = [];
  const back = (id: string): void => {
    const step = came.get(id);
    if (!step) return;
    steps.unshift(step);
    back(step.node);
  };
  back(endId);
  return { nodeIds: [...steps.map(step => step.node), endId], edges: steps.map(step => step.edge) };
}
