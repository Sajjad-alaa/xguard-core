import './style.scss';
import { setCommandPaletteOpen, useApp } from '../../hooks/useApp';
import { useAuth } from '../../hooks/useAuth';
import { Icon } from '../../xguard-ui/components/Icon';
import { IconButton } from '../../xguard-ui/components/IconButton/IconButton';
import { getNavigationConfig } from '../Navigation/navConfig';
import { TopBarProfile } from './components/TopBarProfile/TopBarProfile';
import { TopBarTheme } from './components/TopBarTheme/TopBarTheme';

type Props = {
  title: string;
  navOpen: boolean;
};

function resolveSectionLabel(pathname: string): string | null {
  for (const group of getNavigationConfig()) {
    for (const item of group.items) {
      if (pathname === item.link || pathname.startsWith(`${item.link}/`)) {
        return group.label;
      }
    }
  }
  return null;
}

export const PageTopBar = ({ title, navOpen }: Props) => {
  const isAdmin = useAuth((s) => s.isAdmin);
  const pathname = typeof window !== 'undefined' ? window.location.pathname : '';
  const sectionLabel = isAdmin ? resolveSectionLabel(pathname) : null;

  return (
    <header className="page-top-bar">
      {!navOpen && isAdmin && (
        <div className="topbar-menu-trigger">
          <IconButton
            onClick={() => {
              useApp.setState({
                navigationOpen: true,
              });
            }}
            icon="hamburger"
          />
        </div>
      )}
      <div className="page-title-cluster">
        {sectionLabel && (
          <span className="topbar-section-crumb">
            <span>{sectionLabel}</span>
            <span className="crumb-sep" aria-hidden="true">
              /
            </span>
          </span>
        )}
        <p className="page-title">{title}</p>
        {isAdmin && <span className="enterprise-tag">Enterprise</span>}
      </div>
      <div className="right">
        {isAdmin && (
          <button
            type="button"
            className="topbar-command-trigger"
            data-testid="topbar-command-trigger"
            aria-label="Open command palette"
            onClick={() => setCommandPaletteOpen(true)}
          >
            <Icon icon="search" size={16} />
            <span className="command-placeholder">
              Search policies, locations, logs...
            </span>
            <kbd>⌘K</kbd>
          </button>
        )}
        <TopBarTheme />
        <TopBarProfile />
      </div>
    </header>
  );
};
