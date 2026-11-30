import type { ComponentType, ReactNode } from 'react';

import { AppIcon, type AppIconName } from '../AppIcon';

export interface AppIconProps {
    className?: string;
    size?: number | string;
    'aria-hidden'?: boolean;
    'aria-label'?: string;
    title?: string;
    strokeWidth?: number | string;
}

export type IconComponent = ComponentType<AppIconProps>;

function createIcon(name: AppIconName, baseClassName?: string): IconComponent {
    return function Icon({ className = '', size, 'aria-label': ariaLabel }: AppIconProps) {
        return <AppIcon name={name} size={size} label={ariaLabel} className={`${baseClassName ?? ''} ${className}`} />;
    };
}

/** Обводные управляющие иконки из набора PhoneBook. */
function createStrokeIcon(children: ReactNode): IconComponent {
    return function StrokeIcon({ className = '', size, 'aria-label': ariaLabel, strokeWidth = 2 }: AppIconProps) {
        return (
            <svg
                xmlns="http://www.w3.org/2000/svg"
                viewBox="0 0 24 24"
                width={size}
                height={size}
                fill="none"
                stroke="currentColor"
                strokeWidth={strokeWidth}
                strokeLinecap="round"
                strokeLinejoin="round"
                className={`shrink-0 ${className}`}
                role={ariaLabel ? 'img' : undefined}
                aria-label={ariaLabel}
                aria-hidden={ariaLabel ? undefined : true}
            >
                {children}
            </svg>
        );
    };
}

// Иконки, которые уже есть в наборе PhoneBook.
export const ArrowLeft = createIcon('arrow-left');
export const ArrowRight = createIcon('arrow-right');
export const Copy = createIcon('copy');
export const Monitor = createIcon('monitor');
export const Moon = createIcon('moon');
const Refresh = createIcon('refresh');
export const Search = createIcon('search');
export const Settings = createIcon('settings');
export const ShieldAlert = createIcon('shield-alert');
export const Sun = createIcon('sun');

// Совместимые имена: в PhoneBook это те же иконки.
export const RefreshCw = Refresh;
export const RefreshCcw = Refresh;
export const Info = createIcon('help');

// Управляющие иконки PhoneBook.
export const Check = createStrokeIcon(<polyline points="20 6 9 17 4 12" />);
export const ChevronDown = createStrokeIcon(<polyline points="6 9 12 15 18 9" />);
export const ChevronLeft = createStrokeIcon(<polyline points="15 18 9 12 15 6" />);
export const ChevronRight = createStrokeIcon(<polyline points="9 18 15 12 9 6" />);
export const Loader2 = createStrokeIcon(<path d="M21 12a9 9 0 1 1-6.219-8.56" />);
export const Minus = createStrokeIcon(<line x1="5" y1="12" x2="19" y2="12" />);
export const Square = createStrokeIcon(<rect x="3" y="3" width="18" height="18" rx="2" />);
export const X = createStrokeIcon(
    <>
        <path d="M18 6 6 18" />
        <path d="m6 6 12 12" />
    </>,
);

// Дополнительные иконки из присланного листа.
export const AlertTriangle = createIcon('alert-triangle');
export const ArrowBigUp = createIcon('arrow-big-up');
export const Calendar = createIcon('calendar');
export const CalendarClock = createIcon('calendar-clock');
export const CheckCircle2 = createIcon('check-circle');
export const Clock = createIcon('clock');
export const Eye = createIcon('eye');
export const EyeOff = createIcon('eye-off');
export const FolderOpen = createIcon('folder-open');
export const Globe = createIcon('globe');
export const Menu = createIcon('menu');
export const ScrollText = createIcon('scroll-text');
export const Sparkles = createIcon('sparkles');
export const XCircle = createIcon('x-circle');
