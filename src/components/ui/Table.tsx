import { HTMLAttributes, TdHTMLAttributes, ThHTMLAttributes, forwardRef } from 'react';

const Table = forwardRef<HTMLTableElement, HTMLAttributes<HTMLTableElement> & { wrapperClassName?: string }>(
    ({ className = '', wrapperClassName = 'overflow-x-auto w-full pb-1', ...props }, ref) => (
        <div className={wrapperClassName}>
            <table ref={ref} className={`w-full border-collapse text-ui-base min-w-full ${className}`} {...props} />
        </div>
    ),
);
Table.displayName = 'Table';

const TableHeader = forwardRef<HTMLTableSectionElement, HTMLAttributes<HTMLTableSectionElement>>(
    ({ className = '', ...props }, ref) => <thead ref={ref} className={`sticky top-0 z-10 ${className}`} {...props} />,
);
TableHeader.displayName = 'TableHeader';

const TableBody = forwardRef<HTMLTableSectionElement, HTMLAttributes<HTMLTableSectionElement>>(
    ({ className = '', ...props }, ref) => <tbody ref={ref} className={className} {...props} />,
);
TableBody.displayName = 'TableBody';

const TableRow = forwardRef<HTMLTableRowElement, HTMLAttributes<HTMLTableRowElement>>(
    ({ className = '', ...props }, ref) => (
        <tr
            ref={ref}
            className={`border-b border-border last:border-b-0 dark:border-white/5 transition-colors hover:bg-[#f8fafc]/50 dark:hover:bg-white/5 ${className}`}
            {...props}
        />
    ),
);
TableRow.displayName = 'TableRow';

const TableHead = forwardRef<HTMLTableCellElement, ThHTMLAttributes<HTMLTableCellElement>>(
    ({ className = '', ...props }, ref) => (
        <th
            ref={ref}
            className={`bg-[#f1f5f9] dark:bg-[#131316] text-left px-[14px] py-[10px] font-semibold text-[#64748b] dark:text-[#94a3b8] text-ui-xs uppercase ${className}`}
            {...props}
        />
    ),
);
TableHead.displayName = 'TableHead';

const TableCell = forwardRef<HTMLTableCellElement, TdHTMLAttributes<HTMLTableCellElement>>(
    ({ className = '', ...props }, ref) => (
        <td ref={ref} className={`px-[14px] py-[10px] align-top ${className}`} {...props} />
    ),
);
TableCell.displayName = 'TableCell';

export { Table, TableHeader, TableBody, TableRow, TableHead, TableCell };
