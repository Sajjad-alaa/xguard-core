import { Link } from '@tanstack/react-router';
import clsx from 'clsx';
import { useState } from 'react';
import { toggleNavigationCollapsed, useApp } from '../../hooks/useApp';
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

const SidebarRailIcon = ({ collapsed }: { collapsed: boolean }) => (
  <svg
    width="16"
    height="16"
    viewBox="0 0 16 16"
    fill="none"
    aria-hidden="true"
    className="nav-rail-svg"
  >
    <rect
      x="1.75"
      y="2.25"
      width="12.5"
      height="11.5"
      rx="2.25"
      stroke="currentColor"
      strokeWidth="1.4"
    />
    <path d="M5.75 2.5V13.5" stroke="currentColor" strokeWidth="1.4" />
    {collapsed ? (
      <path
        d="M8.75 6L10.75 8L8.75 10"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    ) : (
      <path
        d="M10.75 6L8.75 8L10.75 10"
        stroke="currentColor"
        strokeWidth="1.4"
        strokeLinecap="round"
        strokeLinejoin="round"
      />
    )}
  </svg>
);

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
              <SidebarRailIcon collapsed={isCollapsed} />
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
                <div className="status-copy">
                  <span className="status-label">Control Plane</span>
                  <span className="status-sublabel">Zero-Trust Active</span>
                </div>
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
        <p>{group.label}</p>
        <Icon icon="arrow-small" rotationDirection={isOpen ? 'down' : 'right'} />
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
