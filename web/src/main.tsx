import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import 'react-loading-skeleton/dist/skeleton.css';
// keep this as last style import
import './shared/xguard-ui/scss/index.scss';
import './shared/scss/enterprise.scss';
import { App } from './app/App.tsx';

// biome-ignore lint/style/noNonNullAssertion: always there
createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
