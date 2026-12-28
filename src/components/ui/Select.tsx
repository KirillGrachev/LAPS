import { useEffect, useId, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { Check, ChevronDown } from './icons';
import { usePopoverPosition } from './usePopoverPosition';

export interface SelectOption<T extends string | number> {
    value: T;
    label: string;
}

interface SelectProps<T extends string | number> {
    value: T;
    options: SelectOption<T>[];
    onChange: (value: T) => void;
    id?: string;
    ariaLabel?: string;
    className?: string;
    disabled?: boolean;
}

const ROW_HEIGHT = 46;
const MAX_ROWS = 5;

/**
 * Custom dropdown styled to match the app.
 *
 * Native `<select>` in WebView2 draws an OS popup that clashes with the
 * product UI, so the list is a popover with theme tokens. Rendered via a
 * portal with `position: fixed`, anchor-based width, clamped to the window
 * edges and flipped upward so it neither stretches the scroll nor overflows
 * the app window.
 */
export function Select<T extends string | number>({
    value,
    options,
    onChange,
    id,
    ariaLabel,
    className = '',
    disabled,
}: SelectProps<T>) {
    const [open, setOpen] = useState(false);
    const [activeIndex, setActiveIndex] = useState(0);
    const rootRef = useRef<HTMLDivElement>(null);
    const popRef = useRef<HTMLDivElement>(null);
    const triggerRef = useRef<HTMLButtonElement>(null);
    const shouldScrollRef = useRef(false);
    const listId = useId();

    const panelHeight = Math.min(options.length, MAX_ROWS) * ROW_HEIGHT + 24;
    const position = usePopoverPosition(rootRef, open, 0, panelHeight, 8, popRef);
    const selectedIndex = Math.max(
        0,
        options.findIndex((option) => option.value === value),
    );
    const selected = options[selectedIndex];
    const optionId = (index: number) => `${listId}-option-${index}`;

    // When the options list or the selected value changes, activeIndex must
    // follow the actually selected item, otherwise the index goes stale and
    // falls out of range. On open it is left untouched: ArrowDown/ArrowUp set
    // their own starting index.
    useEffect(() => {
        setActiveIndex(selectedIndex);
    }, [options, value, selectedIndex]);

    // After closing, the active item returns to the selected one.
    useEffect(() => {
        if (!open) setActiveIndex(selectedIndex);
    }, [open, selectedIndex]);

    // Keyboard navigation can move the highlighted row outside the scroll
    // viewport; scroll it into view. Hover-driven index changes must not
    // scroll, otherwise the list jumps while the pointer crosses rows.
    // The popover renders one commit late (position is computed in a layout
    // effect), so the flag is only consumed once the option node exists.
    useEffect(() => {
        if (!open || !shouldScrollRef.current) return;
        const option = popRef.current?.children[activeIndex];
        if (!option) return;
        shouldScrollRef.current = false;
        option.scrollIntoView?.({ block: 'nearest' });
    }, [open, activeIndex, position]);

    useEffect(() => {
        if (!open) return;
        const onPointerDown = (e: MouseEvent) => {
            const target = e.target as Node;
            if (rootRef.current?.contains(target) || popRef.current?.contains(target)) return;
            setOpen(false);
        };
        const onKeyDown = (e: KeyboardEvent) => {
            if (e.key === 'Escape') {
                setOpen(false);
                triggerRef.current?.focus();
            }
        };
        document.addEventListener('mousedown', onPointerDown);
        document.addEventListener('keydown', onKeyDown);
        return () => {
            document.removeEventListener('mousedown', onPointerDown);
            document.removeEventListener('keydown', onKeyDown);
        };
    }, [open, selectedIndex]);

    const choose = (index: number) => {
        const option = options[index];
        if (!option) return;
        onChange(option.value);
        setOpen(false);
        triggerRef.current?.focus();
    };

    const onTriggerKeyDown = (event: React.KeyboardEvent<HTMLButtonElement>) => {
        if (disabled) return;
        const key = event.key;
        if (!open) {
            if (key === 'ArrowDown' || key === 'ArrowUp' || key === 'Enter' || key === ' ') {
                event.preventDefault();
                setActiveIndex(
                    key === 'ArrowDown'
                        ? Math.min(options.length - 1, selectedIndex + 1)
                        : key === 'ArrowUp'
                          ? Math.max(0, selectedIndex - 1)
                          : selectedIndex,
                );
                shouldScrollRef.current = true;
                setOpen(true);
            }
            return;
        }

        if (key === 'ArrowDown') {
            event.preventDefault();
            shouldScrollRef.current = true;
            setActiveIndex((index) => Math.min(options.length - 1, index + 1));
        } else if (key === 'ArrowUp') {
            event.preventDefault();
            shouldScrollRef.current = true;
            setActiveIndex((index) => Math.max(0, index - 1));
        } else if (key === 'Home') {
            event.preventDefault();
            shouldScrollRef.current = true;
            setActiveIndex(0);
        } else if (key === 'End') {
            event.preventDefault();
            shouldScrollRef.current = true;
            setActiveIndex(options.length - 1);
        } else if (key === 'Enter' || key === ' ') {
            event.preventDefault();
            choose(activeIndex);
        } else if (key === 'Escape') {
            event.preventDefault();
            setOpen(false);
        } else if (key === 'Tab') {
            setOpen(false);
        } else if (key.length === 1 && key.trim()) {
            const needle = key.toLocaleLowerCase();
            const start = (activeIndex + 1) % options.length;
            const found = options.findIndex((_, index) => {
                const position = (start + index) % options.length;
                return options[position].label.toLocaleLowerCase().startsWith(needle);
            });
            if (found >= 0) {
                shouldScrollRef.current = true;
                setActiveIndex((start + found) % options.length);
            }
        }
    };

    return (
        <div ref={rootRef} className={`relative ${className}`}>
            <button
                ref={triggerRef}
                type="button"
                id={id}
                role="combobox"
                aria-label={ariaLabel}
                aria-haspopup="listbox"
                aria-expanded={open}
                aria-controls={open ? listId : undefined}
                aria-activedescendant={open && options.length > 0 ? optionId(activeIndex) : undefined}
                disabled={disabled}
                onClick={() => {
                    if (!open) {
                        setActiveIndex(selectedIndex);
                        shouldScrollRef.current = true;
                    }
                    setOpen((value) => !value);
                }}
                onKeyDown={onTriggerKeyDown}
                className="relative w-full h-[40px] rounded-[10px] bg-input px-3 flex items-center justify-between gap-2 text-left text-ui-base font-semibold text-foreground outline-none transition-colors disabled:opacity-60 disabled:cursor-not-allowed"
            >
                <span className="truncate">{selected?.label ?? ''}</span>
                <ChevronDown
                    size={16}
                    className={`shrink-0 text-muted-foreground opacity-70 pointer-events-none transition-transform duration-200 ${
                        open ? 'rotate-180' : ''
                    }`}
                />
            </button>

            {open &&
                position &&
                createPortal(
                    <div
                        id={listId}
                        ref={popRef}
                        style={{
                            position: position.position,
                            left: position.left,
                            top: position.top,
                            width: position.width,
                            maxHeight: position.maxHeight,
                        }}
                        role="listbox"
                        className={`z-[95] rounded-[12px] bg-surface dark:bg-[#1b1b1f] border border-border shadow-[0_4px_20px_rgba(0,0,0,0.18)] py-1.5 ${
                            options.length > MAX_ROWS || position.maxHeight < panelHeight
                                ? 'overflow-y-auto scrollbar-hide'
                                : 'overflow-hidden'
                        }`}
                    >
                        {options.map((option, index) => {
                            const isSelected = option.value === value;
                            const isActive = index === activeIndex;
                            return (
                                <button
                                    key={String(option.value)}
                                    id={optionId(index)}
                                    type="button"
                                    role="option"
                                    tabIndex={-1}
                                    aria-selected={isSelected}
                                    onMouseEnter={() => setActiveIndex(index)}
                                    onClick={() => choose(index)}
                                    className={`w-full px-3.5 py-2.5 text-left text-ui-base font-semibold transition-colors flex items-center justify-between gap-3 ${
                                        isSelected
                                            ? 'text-primary bg-primary/10'
                                            : isActive
                                              ? 'text-foreground bg-surface-hover'
                                              : 'text-foreground hover:bg-surface-hover'
                                    }`}
                                >
                                    <span className="truncate">{option.label}</span>
                                    {isSelected && <Check size={16} className="shrink-0" />}
                                </button>
                            );
                        })}
                    </div>,
                    document.body,
                )}
        </div>
    );
}
