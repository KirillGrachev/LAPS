import type { CSSProperties } from 'react';

import alertTriangle from '../assets/icons/alert-triangle.svg';
import arrowBigUp from '../assets/icons/arrow-big-up.svg';
import arrowLeft from '../assets/icons/arrow-left.svg';
import arrowRight from '../assets/icons/arrow-right.svg';
import calendar from '../assets/icons/calendar.svg';
import calendarClock from '../assets/icons/calendar-clock.svg';
import checkCircle from '../assets/icons/check-circle.svg';
import clock from '../assets/icons/clock.svg';
import copy from '../assets/icons/copy.svg';
import eye from '../assets/icons/eye.svg';
import eyeOff from '../assets/icons/eye-off.svg';
import folderOpen from '../assets/icons/folder-open.svg';
import globe from '../assets/icons/globe.svg';
import help from '../assets/icons/help.svg';
import menu from '../assets/icons/menu.svg';
import monitor from '../assets/icons/monitor.svg';
import moon from '../assets/icons/moon.svg';
import refresh from '../assets/icons/refresh.svg';
import scrollText from '../assets/icons/scroll-text.svg';
import search from '../assets/icons/search.svg';
import settings from '../assets/icons/settings.svg';
import shieldAlert from '../assets/icons/shield-alert.svg';
import sparkles from '../assets/icons/sparkles.svg';
import sun from '../assets/icons/sun.svg';
import xCircle from '../assets/icons/x-circle.svg';

export type AppIconName =
    | 'alert-triangle'
    | 'arrow-big-up'
    | 'arrow-left'
    | 'arrow-right'
    | 'calendar'
    | 'calendar-clock'
    | 'check-circle'
    | 'clock'
    | 'copy'
    | 'eye'
    | 'eye-off'
    | 'folder-open'
    | 'globe'
    | 'help'
    | 'menu'
    | 'monitor'
    | 'moon'
    | 'refresh'
    | 'scroll-text'
    | 'search'
    | 'settings'
    | 'shield-alert'
    | 'sparkles'
    | 'sun'
    | 'x-circle';

const ICONS: Record<AppIconName, string> = {
    'alert-triangle': alertTriangle,
    'arrow-big-up': arrowBigUp,
    'arrow-left': arrowLeft,
    'arrow-right': arrowRight,
    calendar,
    'calendar-clock': calendarClock,
    'check-circle': checkCircle,
    clock,
    copy,
    eye,
    'eye-off': eyeOff,
    'folder-open': folderOpen,
    globe,
    help,
    menu,
    monitor,
    moon,
    refresh,
    'scroll-text': scrollText,
    search,
    settings,
    'shield-alert': shieldAlert,
    sparkles,
    sun,
    'x-circle': xCircle,
};

interface AppIconProps {
    name: AppIconName;
    className?: string;
    label?: string;
    size?: number | string;
}

/** Icon from the PhoneBook set; color follows the text color via currentColor. */
export function AppIcon({ name, className = '', label, size }: AppIconProps) {
    const style = {
        WebkitMaskImage: `url("${ICONS[name]}")`,
        maskImage: `url("${ICONS[name]}")`,
        ...(size === undefined
            ? {}
            : {
                  width: typeof size === 'number' ? `${size}px` : size,
                  height: typeof size === 'number' ? `${size}px` : size,
              }),
    } as CSSProperties;

    return (
        <span
            className={`app-icon shrink-0 ${className}`}
            style={style}
            role={label ? 'img' : undefined}
            aria-label={label}
            aria-hidden={label ? undefined : true}
        />
    );
}
