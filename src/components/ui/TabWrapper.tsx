import { motion } from 'motion/react';
import { ReactNode } from 'react';

interface TabWrapperProps {
    children: ReactNode;
    id: string;
    className?: string;
}

/** Soft fade-in wrapper for tabs. LoginScreen intentionally does not use it: the "rise" animation was removed there. */
export function TabWrapper({ children, id, className = '' }: TabWrapperProps) {
    return (
        <motion.div
            key={id}
            initial={{ opacity: 0 }}
            animate={{ opacity: 1 }}
            transition={{ duration: 0.22, ease: 'easeOut' }}
            className={`bg-background overflow-hidden flex flex-col ${className}`}
        >
            {children}
        </motion.div>
    );
}
