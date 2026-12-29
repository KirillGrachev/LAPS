import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import App from './App.tsx';
import { applyThemeBootstrap } from './context/ThemeContext.tsx';
import './index.css';

// Apply the saved theme before React renders, so the first paint has
// the correct colors and a dark session never flashes light.
applyThemeBootstrap();

createRoot(document.getElementById('root')!).render(
    <StrictMode>
        <App />
    </StrictMode>,
);
