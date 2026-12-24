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
 * Кастомный выпадающий список в стиле приложения.
 *
 * Нативный `<select>` в WebView2 рисует ОС-попап, чуждый интерфейсу
 * продукта; здесь список - popover с токенами темы. Рендерится через
 * portal с `position: fixed`, шириной по якорю, клампом по краям окна
 * и флипом вверх - не растягивает скролл и не выходит за форму приложения.
 * Шеврон отстоит от края поля на 12px, значение и пункты центрированы.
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
    const listId = useId();

    const panelHeight = Math.min(options.length, MAX_ROWS) * ROW_HEIGHT + 24;
    const position = usePopoverPosition(rootRef, open, 0, panelHeight);
    const selectedIndex = Math.max(
        0,
        options.findIndex((option) => option.value === value),
    );
    const selected = options[selectedIndex];
    const optionId = (index: number) => `${listId}-option-${index}`;

    // При смене списка или выбранного значения activeIndex должен следовать
    // за реально выбранным пунктом, иначе индекс устаревает и выходит за
    // пределы options. При открытии списка не трогаем: клавиши ArrowDown/
    // ArrowUp задают собственный стартовый индекс сами.
    useEffect(() => {
        setActiveIndex(selectedIndex);
    }, [options, value, selectedIndex]);

    // После закрытия активный пункт возвращается к выбранному.
    useEffect(() => {
        if (!open) setActiveIndex(selectedIndex);
    }, [open, selectedIndex]);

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
                setOpen(true);
            }
            return;
        }

        if (key === 'ArrowDown') {
            event.preventDefault();
            setActiveIndex((index) => Math.min(options.length - 1, index + 1));
        } else if (key === 'ArrowUp') {
            event.preventDefault();
            setActiveIndex((index) => Math.max(0, index - 1));
        } else if (key === 'Home') {
            event.preventDefault();
            setActiveIndex(0);
        } else if (key === 'End') {
            event.preventDefault();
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
                aria-activedescendant={
                    open && options.length > 0 ? optionId(activeIndex) : undefined
                }
                disabled={disabled}
                onClick={() => {
                    if (!open) setActiveIndex(selectedIndex);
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
