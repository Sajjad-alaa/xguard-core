import clsx from 'clsx';
import { Badge } from '../../xguard-ui/components/Badge/Badge';
import type { BadgeProps } from '../../xguard-ui/components/Badge/types';
import { Button } from '../../xguard-ui/components/Button/Button';
import type { ButtonProps } from '../../xguard-ui/components/Button/types';
import { Icon } from '../../xguard-ui/components/Icon';
import type { IconKindValue } from '../../xguard-ui/components/Icon/icon-types';
import { isPresent } from '../../xguard-ui/utils/isPresent';
import './style.scss';

export interface HeroMetricItem {
  label: string;
  value: string | number;
  meta?: string;
  tone?: 'teal' | 'emerald' | 'indigo' | 'amber';
}

type Props = {
  icon: IconKindValue;
  title: string;
  subtitle: string;
  badgeProps?: BadgeProps;
  actionButton?: ButtonProps;
  metrics?: HeroMetricItem[];
  className?: string;
};

export const EnterpriseHeroHeader = ({
  icon,
  title,
  subtitle,
  badgeProps,
  actionButton,
  metrics,
  className,
}: Props) => {
  return (
    <section className={clsx('enterprise-hero-header', className)}>
      <div className="hero-top-row">
        <div className="hero-identity">
          <div className="hero-icon-well" aria-hidden="true">
            <Icon icon={icon} size={22} />
          </div>
          <div className="hero-copy">
            <div className="hero-title-row">
              <h2 className="hero-title">{title}</h2>
              {isPresent(badgeProps) && <Badge {...badgeProps} />}
            </div>
            <p className="hero-subtitle">{subtitle}</p>
          </div>
        </div>
        {isPresent(actionButton) && (
          <div className="hero-actions">
            <Button {...actionButton} />
          </div>
        )}
      </div>
      {isPresent(metrics) && metrics.length > 0 && (
        <div className="hero-metrics-strip">
          {metrics.map((metric) => (
            <div
              key={metric.label}
              className={clsx('hero-metric-card', `tone-${metric.tone ?? 'teal'}`)}
            >
              <span className="metric-label">{metric.label}</span>
              <span className="metric-value">{metric.value}</span>
              {metric.meta && <span className="metric-meta">{metric.meta}</span>}
            </div>
          ))}
        </div>
      )}
    </section>
  );
};
