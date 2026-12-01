export interface BearHandle { bite(): void; destroy(): void }
export function mountBearFooter(el: HTMLElement, opts: { src: string; plate?: string; caption?: string; auto?: boolean; focusX?: number }): BearHandle;
