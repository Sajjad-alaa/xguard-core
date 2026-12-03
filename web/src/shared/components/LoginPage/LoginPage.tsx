import './style.scss';
import dayjs from 'dayjs';
import type { PropsWithChildren } from 'react';
import { TopBarTheme } from '../PageTopBar/components/TopBarTheme/TopBarTheme';
import { LoginPageLogo } from './LoginPageLogo';

const CAPABILITIES = [
  {
    title: 'Hardware-Backed Device Keys',
    desc: 'TPM 2.0, Secure Enclave and Android Keystore keys, verified by attestation where the platform supports it.',
  },
  {
    title: 'Continuous Device Posture',
    desc: 'Periodic reports on EDR, Geo-IP, OS updates, disk encryption and firewall, checked per location.',
  },
  {
    title: 'WireGuard Access with MFA',
    desc: 'Per-location MFA for VPN connections: TOTP, email, OpenID, FIDO2 security keys and mobile approval.',
  },
] as const;

export const LoginPage = ({ children, id }: PropsWithChildren & { id?: string }) => {
  return (
    <div id="login-page">
      <aside className="login-showcase" aria-label="XGuard Enterprise Zero Trust">
        <div className="showcase-grid" aria-hidden="true" />
        <div className="showcase-glow showcase-glow-teal" aria-hidden="true" />
        <div className="showcase-glow showcase-glow-indigo" aria-hidden="true" />

        <div className="showcase-inner">
          <div className="showcase-badge">
            <span className="showcase-dot" aria-hidden="true" />
            <span>XGuard Zero Trust • Enterprise Edition</span>
          </div>

          <div className="showcase-hero">
            <h2>Zero-Trust Network Access, Device-Aware.</h2>
            <p>
              Protect private networks with hardware-backed device identity, continuous
              endpoint posture verification, and identity-aware WireGuard policy
              enforcement.
            </p>
          </div>

          <div className="showcase-visual" aria-hidden="true">
            <svg viewBox="0 0 360 156" fill="none" xmlns="http://www.w3.org/2000/svg">
              <rect x="14" y="26" width="92" height="48" rx="10" className="vis-node" />
              <rect x="14" y="88" width="92" height="48" rx="10" className="vis-node" />
              <rect x="254" y="56" width="92" height="50" rx="10" className="vis-node" />
              <path
                d="M106 50 L150 50 L166 78 M106 112 L150 112 L166 84 M206 81 L254 81"
                className="vis-link"
              />
              <polygon
                points="186,44 218,62 218,98 186,116 154,98 154,62"
                className="vis-shield"
              />
              <path
                d="M177 80 L184 87 L197 72"
                className="vis-check"
                strokeLinecap="round"
                strokeLinejoin="round"
              />
            </svg>
          </div>

          <ul className="showcase-capabilities">
            {CAPABILITIES.map((cap) => (
              <li key={cap.title}>
                <span className="cap-indicator" aria-hidden="true" />
                <div>
                  <p className="cap-title">{cap.title}</p>
                  <p className="cap-desc">{cap.desc}</p>
                </div>
              </li>
            ))}
          </ul>

          <div className="showcase-footer">
            <span>WireGuard VPN</span>
            <span>•</span>
            <span>FIDO2 + TOTP + OIDC MFA</span>
          </div>
        </div>
      </aside>

      <div className="main-track">
        <div className="login-top-controls">
          <TopBarTheme />
        </div>
        <main id={id}>
          <div className="login-brand-row">
            <LoginPageLogo />
            <span className="login-edition-chip">Console</span>
          </div>
          <div className="login-panel-body">{children}</div>
          <footer>
            <p>© {dayjs().year()} XGuard Enterprise • Zero-Trust Access Control</p>
          </footer>
        </main>
      </div>
    </div>
  );
};
