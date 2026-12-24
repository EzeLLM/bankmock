import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import '../shared/theme.css';
import './oscar.css';
import Oscar from './Oscar.tsx';

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <Oscar />
  </StrictMode>,
);
