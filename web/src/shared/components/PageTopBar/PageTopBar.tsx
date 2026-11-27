import './style.scss';
import { setCommandPaletteOpen, useApp } from '../../hooks/useApp';
import { useAuth } from '../../hooks/useAuth';
import { Icon } from '../../xguard-ui/components/Icon';
import { IconButton } from '../../xguard-ui/components/IconButton/IconButton';
import { TopBarProfile } from './components/TopBarProfile/TopBarProfile';
import { TopBarTheme } from './components/TopBarTheme/TopBarTheme';

type Props = {
  title: string;
  navOpen: boolean;
};

export const PageTopBar = ({ title, navOpen }: Props) => {
  const isAdmin = useAuth((s) => s.isAdmin);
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
            <span className="command-placeholder">Search or jump to...</span>
            <kbd>⌘K</kbd>
          </button>
        )}
        <TopBarTheme />
        <TopBarProfile />
      </div>
    </header>
  );
};
