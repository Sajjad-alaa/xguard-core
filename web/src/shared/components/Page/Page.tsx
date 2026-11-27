import './style.scss';
import { useMatch } from '@tanstack/react-router';
import clsx from 'clsx';
import type { HtmlHTMLAttributes, PropsWithChildren, Ref } from 'react';
import { useApp } from '../../hooks/useApp';
import { useAuth } from '../../hooks/useAuth';
import { isPresent } from '../../xguard-ui/utils/isPresent';
import { PageTopBar } from '../PageTopBar/PageTopBar';

interface Props extends HtmlHTMLAttributes<HTMLDivElement>, PropsWithChildren {
  ref?: Ref<HTMLDivElement>;
  title: string;
}

export const Page = ({ title, children, className, ...containerProps }: Props) => {
  const isMatched = useMatch({ from: '/_authorized' });
  const isNavOpen = useApp((s) => s.navigationOpen && isPresent(isMatched));
  const isNavCollapsed = useApp((s) => s.navigationCollapsed);
  const isAdmin = useAuth((s) => s.isAdmin);

  return (
    <div
      className={clsx('page', className, {
        nav: isNavOpen && isAdmin,
        'nav-collapsed': isNavOpen && isAdmin && isNavCollapsed,
      })}
      {...containerProps}
    >
      <PageTopBar title={title} navOpen={isNavOpen} />
      <div className="page-content">{children}</div>
    </div>
  );
};
