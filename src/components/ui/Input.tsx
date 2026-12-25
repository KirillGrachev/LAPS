import { InputHTMLAttributes, forwardRef } from 'react';

export type InputProps = InputHTMLAttributes<HTMLInputElement>;

/**
 * Input field styled like PhoneBook: gray background without a border; focus is
 * indicated by a soft ring to avoid an extra outline around every field.
 */
export const Input = forwardRef<HTMLInputElement, InputProps>(({ className = '', readOnly, ...props }, ref) => {
    const baseClasses =
        'bg-input px-3 py-2 rounded-[10px] text-[15px] font-normal outline-none transition-colors duration-200 disabled:opacity-60 disabled:cursor-not-allowed text-[#1e293b] dark:text-white placeholder:text-muted-foreground';

    return <input ref={ref} readOnly={readOnly} className={`${baseClasses} ${className}`} {...props} />;
});

Input.displayName = 'Input';
