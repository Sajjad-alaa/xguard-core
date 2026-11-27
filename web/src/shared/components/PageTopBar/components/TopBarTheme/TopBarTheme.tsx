import { useTheme } from '../../../../hooks/theme/useTheme';
import { Icon } from '../../../../xguard-ui/components/Icon';
import './style.scss';

export const TopBarTheme = () => {
  const { theme, changeTheme } = useTheme();
  const isDark = theme === 'dark';
  const nextTheme = isDark ? 'light' : 'dark';
  const label = isDark ? 'Switch to light theme' : 'Switch to dark theme';

  return (
    <div className="top-bar-theme">
      <button
        type="button"
        className="theme-toggle-btn"
        data-testid="topbar-theme-toggle"
        aria-label={label}
        title={label}
        onClick={() => changeTheme(nextTheme)}
      >
        <Icon icon={isDark ? 'light-theme' : 'dark-theme'} size={18} />
      </button>
    </div>
  );
};
