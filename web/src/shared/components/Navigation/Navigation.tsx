import { Link } from '@tanstack/react-router';
import clsx from 'clsx';
import { useState } from 'react';
import {
  setCommandPaletteOpen,
  toggleNavigationCollapsed,
  useApp,
} from '../../hooks/useApp';
import { useAuth } from '../../hooks/useAuth';
import { NavTutorialsButton } from '../../video-tutorials/components/widget/NavTutorialsButton/NavTutorialsButton';
import { useVideoTutorialsSections } from '../../video-tutorials/resolved';
import { CounterLabel } from '../../xguard-ui/components/CounterLabel/CounterLabel';
import { Fold } from '../../xguard-ui/components/Fold/Fold';
import { Icon } from '../../xguard-ui/components/Icon';
import { isPresent } from '../../xguard-ui/utils/isPresent';
import { NavLogo } from './assets/NavLogo';
import {
  getNavigationConfig,
  type NavGroupConfig,
  type NavItemConfig,
} from './navConfig';
import './style.scss';

export const Navigation = () => {
  const isAdmin = useAuth((s) => s.isAdmin);
  const isOpen = useApp((s) => s.navigationOpen);
  const isCollapsed = useApp((s) => s.navigationCollapsed);

  const videoTutorialSections = useVideoTutorialsSections();
  const hasTutorialSections = videoTutorialSections.some(
    (section) => section.videos.length > 0,
  );

  const rawVersion = useApp((s) => s.appInfo.version);
  const semverVersion = rawVersion ? rawVersion.split('+')[0] : null;
  const navigationGroups = getNavigationConfig();

  if (!isAdmin || !isOpen) return null;

  return (
    <>
      <div
        className="nav-backdrop"
        aria-hidden="true"
        onClick={() => {
          useApp.setState({ navigationOpen: false });
        }}
      />
      <aside
        className={clsx('navigation', { collapsed: isCollapsed })}
        aria-label="Primary navigation"
      >
        <div className="top">
          <Link to="/vpn-overview" className="brand-link" title="XGuard Enterprise">
            <NavLogo compact={isCollapsed} />
            {!isCollapsed && <span className="enterprise-pill">Enterprise</span>}
          </Link>
          <div className="control">
            <button
              type="button"
              className="nav-icon-btn nav-collapse-btn"
              data-testid="nav-collapse-toggle"
              aria-label={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              title={isCollapsed ? 'Expand sidebar' : 'Collapse sidebar'}
              onClick={toggleNavigationCollapsed}
            >
              <Icon
                icon={isCollapsed ? 'navigation-uncollapse' : 'navigation-collapse'}
                size={18}
              />
            </button>
            <button
              type="button"
              className="nav-icon-btn nav-mobile-close"
              aria-label="Close navigation"
              title="Close navigation"
              onClick={() => {
                useApp.setState({
                  navigationOpen: false,
                });
              }}
            >
              <Icon icon="close" size={18} />
            </button>
          </div>
        </div>

        <div className="nav-command-wrap">
          <button
            type="button"
            className="nav-command-btn"
            aria-label="Open quick command palette"
            title={isCollapsed ? 'Quick jump (Ctrl+K)' : undefined}
            onClick={() => setCommandPaletteOpen(true)}
          >
            <Icon icon="search" size={16} />
            {!isCollapsed && (
              <>
                <span className="nav-command-label">Quick jump...</span>
                <kbd className="nav-command-kbd">⌘K</kbd>
              </>
            )}
          </button>
        </div>

        <nav className="groups">
          {navigationGroups.map((group) => (
            <NavGroup key={group.id} group={group} collapsed={isCollapsed} />
          ))}
        </nav>

        <div className="bottom">
          {hasTutorialSections && (
            <div className="nav-group nav-tutorials-wrap">
              <NavTutorialsButton />
            </div>
          )}
          <div
            className={clsx('nav-status-strip', { compact: isCollapsed })}
            title={
              semverVersion ? `Control Plane • v${semverVersion}` : 'Control Plane Online'
            }
          >
            <span className="status-dot" aria-hidden="true" />
            {!isCollapsed && (
              <>
                <span className="status-label">Control Plane</span>
                {semverVersion && <span className="version-badge">v{semverVersion}</span>}
              </>
            )}
          </div>
        </div>
      </aside>
    </>
  );
};

const NavGroup = ({
  group,
  collapsed,
}: {
  group: NavGroupConfig;
  collapsed: boolean;
}) => {
  const [isOpen, setIsOpen] = useState(true);

  if (collapsed) {
    return (
      <div className="nav-group collapsed-group">
        <div className="nav-group-divider" aria-hidden="true" />
        <div className="items">
          {group.items.map((item) => (
            <NavItem key={item.id} item={item} collapsed />
          ))}
        </div>
      </div>
    );
  }

  return (
    <div className="nav-group">
      <button
        type="button"
        className="track"
        aria-expanded={isOpen}
        onClick={() => {
          setIsOpen((s) => !s);
        }}
      >
        <Icon icon="arrow-small" rotationDirection={isOpen ? 'down' : 'right'} />
        <p>{group.label}</p>
      </button>
      <Fold open={isOpen}>
        <div className="items">
          {group.items.map((item) => (
            <NavItem key={item.id} item={item} collapsed={false} />
          ))}
        </div>
      </Fold>
    </div>
  );
};

const NavItem = ({ item, collapsed }: { item: NavItemConfig; collapsed: boolean }) => {
  const showPending = isPresent(item.pendingCount) && (item.pendingCount ?? 0) > 0;

  return (
    <Link
      to={item.link}
      className={clsx('nav-item', { collapsed })}
      data-testid={item.testId}
      title={collapsed ? item.label : undefined}
      aria-label={item.label}
    >
      <Icon icon={item.icon} />
      {!collapsed && <span>{item.label}</span>}
      {!collapsed && showPending && (
        <div className="right">
          <CounterLabel value={item.pendingCount ?? 0} variant="warning" />
        </div>
      )}
    </Link>
  );
};
