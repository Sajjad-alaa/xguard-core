import './style.scss';
import { useNavigate } from '@tanstack/react-router';
import clsx from 'clsx';
import { useEffect, useMemo, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import { useTheme } from '../../hooks/theme/useTheme';
import {
  setCommandPaletteOpen,
  toggleNavigationCollapsed,
  useApp,
} from '../../hooks/useApp';
import { useAuth } from '../../hooks/useAuth';
import { Icon } from '../../xguard-ui/components/Icon';
import type { IconKindValue } from '../../xguard-ui/components/Icon/icon-types';
import { getNavigationConfig } from '../Navigation/navConfig';

interface CommandActionItem {
  id: string;
  label: string;
  category: string;
  keywords: string;
  icon: IconKindValue;
  shortcut?: string;
  perform: () => void;
}

export const CommandPalette = () => {
  const isOpen = useApp((s) => s.commandPaletteOpen);
  const isNavCollapsed = useApp((s) => s.navigationCollapsed);
  const isAdmin = useAuth((s) => s.isAdmin);
  const user = useAuth((s) => s.user);
  const { theme, changeTheme } = useTheme();
  const navigate = useNavigate();

  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    const onWindowKeyDown = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault();
        setCommandPaletteOpen(!useApp.getState().commandPaletteOpen);
      }
    };
    window.addEventListener('keydown', onWindowKeyDown);
    return () => window.removeEventListener('keydown', onWindowKeyDown);
  }, []);

  useEffect(() => {
    if (isOpen) {
      setQuery('');
      setSelectedIndex(0);
      queueMicrotask(() => {
        inputRef.current?.focus();
      });
    }
  }, [isOpen]);

  const allItems = useMemo<CommandActionItem[]>(() => {
    const closeAnd = (fn: () => void) => () => {
      setCommandPaletteOpen(false);
      fn();
    };

    const items: CommandActionItem[] = [];

    if (isAdmin) {
      for (const group of getNavigationConfig()) {
        for (const nav of group.items) {
          items.push({
            id: `nav:${nav.id}`,
            label: nav.label,
            category: group.label,
            keywords: `${nav.label} ${group.label} ${nav.link}`,
            icon: nav.icon,
            perform: closeAnd(() => {
              navigate({ to: nav.link });
            }),
          });
        }
      }

      items.push({
        id: 'action:new-posture',
        label: 'New Posture Check Policy',
        category: 'Quick Actions',
        keywords: 'create posture policy zero trust geoip edr',
        icon: 'plus',
        perform: closeAnd(() => {
          navigate({ to: '/posture-checks/new' });
        }),
      });

      items.push({
        id: 'action:toggle-sidebar',
        label: isNavCollapsed ? 'Expand Navigation Sidebar' : 'Collapse Sidebar to Rail',
        category: 'Workspace',
        keywords: 'sidebar navigation rail collapse expand',
        icon: 'menu',
        perform: closeAnd(() => {
          toggleNavigationCollapsed();
        }),
      });
    }

    items.push({
      id: 'action:toggle-theme',
      label: theme === 'dark' ? 'Switch to Light Theme' : 'Switch to Dark Theme',
      category: 'Appearance',
      keywords: 'theme dark light obsidian appearance mode',
      icon: theme === 'dark' ? 'light-theme' : 'dark-theme',
      perform: closeAnd(() => {
        changeTheme(theme === 'dark' ? 'light' : 'dark');
      }),
    });

    if (user?.username) {
      const username = user.username;
      items.push({
        id: 'action:profile',
        label: `Open Profile (${user.email})`,
        category: 'Account',
        keywords: `profile account user mfa devices ${user.email}`,
        icon: 'profile',
        perform: closeAnd(() => {
          navigate({
            to: '/user/$username',
            params: { username },
          });
        }),
      });
    }

    return items;
  }, [changeTheme, isAdmin, isNavCollapsed, navigate, theme, user]);

  const filteredItems = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allItems;
    return allItems.filter(
      (item) =>
        item.label.toLowerCase().includes(q) ||
        item.category.toLowerCase().includes(q) ||
        item.keywords.toLowerCase().includes(q),
    );
  }, [allItems, query]);

  const safeIndex =
    filteredItems.length === 0 ? 0 : Math.min(selectedIndex, filteredItems.length - 1);

  if (!isOpen) return null;

  const portalTarget = document.getElementById('modals-root') ?? document.body;

  return createPortal(
    <div
      className="command-palette-backdrop"
      data-testid="command-palette-backdrop"
      onClick={() => setCommandPaletteOpen(false)}
    >
      <div
        className="command-palette-dialog"
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        data-testid="command-palette"
        onClick={(e) => e.stopPropagation()}
        onKeyDown={(e) => {
          if (e.key === 'Escape') {
            e.preventDefault();
            setCommandPaletteOpen(false);
          } else if (e.key === 'ArrowDown' && filteredItems.length > 0) {
            e.preventDefault();
            setSelectedIndex((prev) => (prev + 1) % filteredItems.length);
          } else if (e.key === 'ArrowUp' && filteredItems.length > 0) {
            e.preventDefault();
            setSelectedIndex(
              (prev) => (prev - 1 + filteredItems.length) % filteredItems.length,
            );
          } else if (e.key === 'Enter' && filteredItems[safeIndex]) {
            e.preventDefault();
            filteredItems[safeIndex].perform();
          }
        }}
      >
        <div className="command-palette-search">
          <Icon icon="search" size={18} />
          <input
            ref={inputRef}
            type="text"
            value={query}
            placeholder="Search pages, policies, actions..."
            aria-label="Search commands"
            onChange={(e) => {
              setQuery(e.target.value);
              setSelectedIndex(0);
            }}
          />
          <button
            type="button"
            className="command-palette-esc"
            onClick={() => setCommandPaletteOpen(false)}
          >
            ESC
          </button>
        </div>

        <div className="command-palette-list" role="listbox">
          {filteredItems.length === 0 ? (
            <div className="command-palette-empty">
              No matching pages or actions for &ldquo;{query.trim()}&rdquo;.
            </div>
          ) : (
            filteredItems.map((item, idx) => (
              <button
                key={item.id}
                type="button"
                role="option"
                aria-selected={idx === safeIndex}
                className={clsx('command-palette-item', {
                  active: idx === safeIndex,
                })}
                onMouseEnter={() => setSelectedIndex(idx)}
                onClick={item.perform}
              >
                <span className="item-icon">
                  <Icon icon={item.icon} size={18} />
                </span>
                <span className="item-label">{item.label}</span>
                <span className="item-category">{item.category}</span>
              </button>
            ))
          )}
        </div>

        <div className="command-palette-footer">
          <span>
            <kbd>↑</kbd> <kbd>↓</kbd> Navigate
          </span>
          <span>
            <kbd>↵</kbd> Open
          </span>
          <span>
            <kbd>ESC</kbd> Close
          </span>
        </div>
      </div>
    </div>,
    portalTarget,
  );
};
