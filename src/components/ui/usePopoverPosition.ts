import { useLayoutEffect, useState } from 'react';
import type { RefObject } from 'react';

export interface PopoverStyle {
    position: 'fixed';
    left: number;
    top: number;
    width: number;
    /** Height the popover must fit within; content scrolls. */
    maxHeight: number;
}

/**
 * Native-like popover positioning: `position: fixed` in viewport coordinates,
 * clamped to window edges, flipping upward when there is no room below.
 * Rendered through a portal outside scroll containers, so it neither stretches
 * the page nor overflows the window.
 *
 * `width = 0` means stretch to the anchor width (lists).
 *
 * Drift on scroll/resize is unacceptable: the popover closes instead. Scrolling
 * inside the popover's own scrollable content (`contentRef`) must NOT close it —
 * a long option list is reached by scrolling, so only page/window scroll closes.
 */
export function usePopoverPosition(
    anchorRef: RefObject<HTMLElement | null>,
    open: boolean,
    width: number,
    height: number,
    margin = 8,
    contentRef?: RefObject<HTMLElement | null>,
): PopoverStyle | null {
    const [style, setStyle] = useState<PopoverStyle | null>(null);

    // useLayoutEffect computes the first position before paint; otherwise the
    // popover flashes at the wrong position on the first frame.
    useLayoutEffect(() => {
        if (!open) {
            setStyle(null);
            return;
        }
        const compute = () => {
            const anchor = anchorRef.current;
            if (!anchor) return;
            const rect = anchor.getBoundingClientRect();
            const vw = window.innerWidth;
            const vh = window.innerHeight;

            const popWidth = width > 0 ? width : rect.width;
            let left = rect.left + rect.width / 2 - popWidth / 2;
            left = Math.min(Math.max(margin, left), Math.max(margin, vw - popWidth - margin));

            const below = rect.bottom + 6;
            const above = rect.top - height - 6;
            const availableBelow = vh - below - margin;
            const availableAbove = rect.top - 6 - margin;
            let top: number;
            let maxHeight = height;

            if (height <= availableBelow) {
                top = below;
            } else if (height <= availableAbove) {
                top = above;
            } else {
                // Fits neither below nor above: pin to the top and cap the
                // height so the list scrolls instead of overflowing the edge.
                top = margin;
                maxHeight = Math.max(120, vh - margin * 2);
            }

            setStyle({ position: 'fixed', left, top, width: popWidth, maxHeight });
        };
        compute();

        // Recompute on anchor resize: an expanded list changes dimensions, so
        // edge clamps must be recalculated. Guard covers jsdom tests without
        // ResizeObserver.
        let observer: ResizeObserver | null = null;
        const anchor = anchorRef.current;
        if (typeof ResizeObserver === 'function' && anchor) {
            observer = new ResizeObserver(() => compute());
            observer.observe(anchor);
        }

        // On window resize, recompute position instead of closing, so an open
        // list doesn't vanish before being reopened. Resize may trigger a
        // scroll event from layout reflow — ignore it.
        let suppressScrollCloseUntil = 0;
        const onResize = () => {
            suppressScrollCloseUntil = performance.now() + 250;
            compute();
            requestAnimationFrame(compute);
        };
        const close = (event: Event) => {
            if (performance.now() < suppressScrollCloseUntil) return;
            // Ignore scrolls that originate inside the popover's own content
            // (e.g. the option listbox); those must keep the popover open.
            const target = event.target;
            if (contentRef?.current && target instanceof Node && contentRef.current.contains(target)) return;
            setStyle(null);
        };
        window.addEventListener('resize', onResize);
        document.addEventListener('scroll', close, true);
        return () => {
            window.removeEventListener('resize', onResize);
            document.removeEventListener('scroll', close, true);
            observer?.disconnect();
        };
    }, [open, anchorRef, width, height, margin, contentRef]);

    return style;
}
