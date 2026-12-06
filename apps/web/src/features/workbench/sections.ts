/*
 * The workbench's sections -- the editor, upload, commits, pull requests and
 * the rest -- one shown at a time: which is shown, choosing another (refused
 * for a name no section has, a collaborator's section on a repository opened
 * read-only, or one whose capability is not Supported), each section's own
 * place in a long list kept for its repository and branch, and what a section
 * does as it is shown or as another is.
 *
 * And the one section built on demand: a view whose code is loaded the first
 * time it is shown, and started once it has loaded if it is still the one
 * wanted.
 */

export interface Section {
  readonly name: string;
  readonly feature?: string;
}

/* What a section does as it is chosen, and as another is; run in the order given. */
export interface SectionEffect {
  readonly name: string;
  readonly shown?: () => void;
  readonly left?: () => void;
}

interface Scroller { scrollTop: number }

export interface SectionsDeps {
  readonly sections: () => readonly Section[];
  /* The section marked shown, if any. */
  readonly marked: () => string | null;
  /* Whether the repository open is one the reader visits read-only, and the sections such a visit has not. */
  readonly visiting: () => boolean;
  readonly visitorOnly: ReadonlySet<string>;
  /* Whether a section's capability lets it be shown; a refusal is said by what answers. */
  readonly allowed: (feature: string) => boolean;
  /* The repository and branch open, as a key for the places kept in them. */
  readonly place: () => string;
  /* What scrolls on a phone, where the document scrolls rather than the section. */
  readonly scroller: () => Scroller | null;
  readonly ui: {
    /* The tabs and the sections themselves. */
    show(name: string): void;
    /* What is decided by the section shown once it is: the chrome around it, the rail and the phone's bottom bar. */
    settle(name: string): void;
  };
  readonly effects: readonly SectionEffect[];
  readonly saveRoute: (push: boolean) => void;
}

export interface Sections {
  current(): string;
  choose(name: string): void;
}

export function createSections(deps: SectionsDeps): Sections {
  const places = new Map<string, number>();
  /*
   * The repository and branch the section in view was shown in. Its place is
   * kept for them alone: once another repository or branch is open, the
   * offset in view is no list's the reader can come back to, and is not
   * kept. Filed under whatever was open at the moment of leaving instead, a
   * repository opened from a list scrolled deep took that list's place as
   * its own, and opened its list part-way down.
   */
  let shownIn: string | null = null;
  const key = (name: string): string => `${deps.place()}:${name}`;

  function current(): string {
    return deps.marked() || 'editor';
  }

  function choose(name: string): void {
    const section = deps.sections().find(candidate => candidate.name === name);
    const previous = current();
    /*
     * A name no section has leaves the workbench as it was. Deep links carry
     * the name straight from the address, so a typed or stale link would
     * otherwise deselect every section and leave an empty hole.
     */
    if (!section) return;
    /* A collaborator's section on a repository opened read-only lands in the editor instead of on a hidden pane. */
    if (deps.visiting() && deps.visitorOnly.has(name)) {
      choose('editor');
      return;
    }
    if (section.feature && !deps.allowed(section.feature)) return;
    const scroller = deps.scroller();
    /* Chosen again in the place it was shown, a section stays where the reader is; anywhere else it is shown afresh. */
    const here = shownIn === null || shownIn === deps.place();
    const moving = (previous !== name || !here) && scroller;
    if (moving && here) places.set(key(previous), scroller.scrollTop);
    deps.ui.show(name);
    if (moving) scroller.scrollTop = places.get(key(name)) || 0;
    shownIn = deps.place();
    deps.ui.settle(name);
    for (const effect of deps.effects) {
      if (effect.name === name) effect.shown?.();
      else effect.left?.();
    }
    deps.saveRoute(previous !== name);
  }

  return { current, choose };
}

export interface View {
  activate(): void;
}

export interface LazyView<V extends View> {
  /* Shows the view: started at once if loaded, else loaded and then started if still wanted. */
  show(): void;
  /* The view once loaded. */
  loaded(): V | null;
}

export function createLazyView<V extends View>(deps: {
  readonly load: () => Promise<V | null | undefined>;
  /* Whether the view is still the one shown when its code arrives. */
  readonly wanted: () => boolean;
  readonly failed: () => void;
}): LazyView<V> {
  let view: V | null = null;
  /*
   * One load at a time, which starts the view once it arrives if it is still
   * wanted, or says once that it failed. Shown, left and shown again while
   * its code was on its way, each request waited on the load for itself, and
   * a load that failed was said once for each: the same message twice.
   */
  let loading = false;

  function show(): void {
    if (view) {
      view.activate();
      return;
    }
    if (loading) return;
    loading = true;
    deps.load().then(loaded => {
      /* A load that brought no view is settled: nothing is started, and it is not tried again. */
      if (!loaded) return;
      view = loaded;
      if (deps.wanted()) loaded.activate();
    }, () => {
      loading = false;
      deps.failed();
    });
  }

  return { show, loaded: () => view };
}
