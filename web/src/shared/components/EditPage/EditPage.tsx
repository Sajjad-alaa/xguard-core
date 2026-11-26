import type { CSSProperties, HTMLProps, PropsWithChildren } from 'react';
import { LayoutGrid } from '../LayoutGrid/LayoutGrid';
import { Page } from '../Page/Page';
import './style.scss';
import clsx from 'clsx';
import { isPresent } from '../../xguard-ui/utils/isPresent';
import { Breadcrumbs } from '../Breadcrumbs/Breadcrumbs';
import type { BreadcrumbsProps } from '../Breadcrumbs/types';
import { EditHeader } from '../EditHeader/EditHeader';
import type { EditHeaderProps } from '../EditHeader/types';

type Props = {
  pageTitle: string;
  headerProps: EditHeaderProps;
  links?: BreadcrumbsProps['links'];
  onBack?: BreadcrumbsProps['onBack'];
  wide?: boolean;
  maxWidth?: string | number;
} & PropsWithChildren &
  HTMLProps<HTMLDivElement>;

export const EditPage = ({
  pageTitle,
  children,
  className,
  links,
  onBack,
  headerProps,
  wide = false,
  maxWidth,
  style,
  ...containerProps
}: Props) => {
  const pageStyle: CSSProperties | undefined =
    maxWidth !== undefined
      ? ({
          ...style,
          '--edit-page-max-width':
            typeof maxWidth === 'number' ? `${maxWidth}px` : maxWidth,
        } as CSSProperties)
      : style;

  return (
    <Page
      title={pageTitle}
      className={clsx('edit-page', { 'edit-page-wide': wide }, className)}
      style={pageStyle}
      {...containerProps}
    >
      {isPresent(links) && <Breadcrumbs links={links} onBack={onBack} />}
      <LayoutGrid>
        <div className="main-content">
          <EditHeader {...headerProps} />
          <div className="card">{children}</div>
        </div>
      </LayoutGrid>
    </Page>
  );
};
