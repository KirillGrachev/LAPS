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

// Крупные функциональные иконки: рисуем stroke-SVG, а не CSS-маску,
// чтобы они оставались чёткими на маленьком размере.
export const Copy = createStrokeIcon(
    <>
        <rect x="9" y="9" width="11" height="11" rx="2" />
        <path d="M5 15V5a2 2 0 0 1 2-2h10" />
    </>,
);
export const Calendar = createStrokeIcon(
    <>
        <rect x="3" y="4" width="18" height="17" rx="2" />
        <path d="M16 2v4M8 2v4M3 10h18" />
    </>,
);
export const CalendarClock = createIcon('calendar-clock');
export const CheckCircle2 = createStrokeIcon(
    <>
        <circle cx="12" cy="12" r="9" />
        <path d="m8 12 3 3 5-6" />
    </>,
);
export const Clock = createStrokeIcon(
    <>
        <circle cx="12" cy="12" r="9" />
        <path d="M12 7v5l3 2" />
    </>,
);
export const Eye = createStrokeIcon(
    <>
        <path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12Z" />
        <circle cx="12" cy="12" r="3" />
    </>,
);
export const EyeOff = createStrokeIcon(
    <>
        <path d="M3 3l18 18" />
        <path d="M10.6 10.6a2 2 0 0 0 2.8 2.8" />
        <path d="M9.9 5.2A10.9 10.9 0 0 1 12 5c6.5 0 10 7 10 7a18 18 0 0 1-2.1 3.1" />
        <path d="M6.6 6.6C3.6 8.6 2 12 2 12s3.5 7 10 7a10.9 10.9 0 0 0 4.1-.8" />
    </>,
);
export const XCircle = createStrokeIcon(
    <>
        <circle cx="12" cy="12" r="9" />
        <path d="m9 9 6 6M15 9l-6 6" />
    </>,
);

// Дополнительные иконки из присланного листа.
export const AlertTriangle = createIcon('alert-triangle');
export const ArrowBigUp = createIcon('arrow-big-up');
export const FolderOpen = createIcon('folder-open');
export const Globe = createIcon('globe');
export const Menu = createIcon('menu');
export const ScrollText = createIcon('scroll-text');
export const Sparkles = createIcon('sparkles');
