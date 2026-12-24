import { useLayoutEffect, useState } from 'react';
import type { RefObject } from 'react';

export interface PopoverStyle {
    position: 'fixed';
    left: number;
    top: number;
    width: number;
    /** Высота, в которую попап обязан уложиться; содержимое скроллится. */
    maxHeight: number;
}

/**
 * Позиционирование попапов (календарь, списки) как у нативных контролов:
 * `position: fixed` в координатах viewport с клампом по краям окна и
 * флипом вверх, когда снизу не хватает места. Попап рендерится через
 * portal вне скролл-контейнеров, поэтому не растягивает страницу и не
 * вылезает за пределы окна - поведение, отличающее приложение от веба.
 *
 * `width = 0` - растянуть попап по ширине якоря (списки).
 *
 * Дрифт при скролле/ресайзе недопустим: попап закрывается.
 */
export function usePopoverPosition(
    anchorRef: RefObject<HTMLElement | null>,
    open: boolean,
    width: number,
    height: number,
    margin = 8,
): PopoverStyle | null {
    const [style, setStyle] = useState<PopoverStyle | null>(null);

    // useLayoutEffect: первая позиция вычисляется до отрисовки кадра, иначе
    // попап на первом кадре мигнёт в неверной позиции.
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
                // Не помещается ни снизу, ни сверху: прижимаем к верху окна и
                // ограничиваем высоту, чтобы список скроллился, а не уходил за край.
                top = margin;
                maxHeight = Math.max(120, vh - margin * 2);
            }

            setStyle({ position: 'fixed', left, top, width: popWidth, maxHeight });
        };
        compute();

        // Пересчёт при изменении размера якоря: раскрытый список меняет
        // габариты, и клампы по краям окна должны пересчитаться.
        // Guard на ResizeObserver: его нет в jsdom-тестах.
        let observer: ResizeObserver | null = null;
        const anchor = anchorRef.current;
        if (typeof ResizeObserver === 'function' && anchor) {
            observer = new ResizeObserver(() => compute());
            observer.observe(anchor);
        }

        // При изменении окна не закрываем поповер, а пересчитываем позицию:
        // иначе открытый список исчезает до повторного открытия. Resize может
        // породить scroll-событие от пересчёта layout — его игнорируем.
        let suppressScrollCloseUntil = 0;
        const onResize = () => {
            suppressScrollCloseUntil = performance.now() + 250;
            compute();
            requestAnimationFrame(compute);
        };
        const close = () => {
            if (performance.now() < suppressScrollCloseUntil) return;
            setStyle(null);
        };
        window.addEventListener('resize', onResize);
        document.addEventListener('scroll', close, true);
        return () => {
            window.removeEventListener('resize', onResize);
            document.removeEventListener('scroll', close, true);
            observer?.disconnect();
        };
    }, [open, anchorRef, width, height, margin]);

    return style;
}
