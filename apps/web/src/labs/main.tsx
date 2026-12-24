import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '../shared/theme.css';
import './labs.css';
import Labs from './Labs.tsx';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Labs />
  </StrictMode>,
);
