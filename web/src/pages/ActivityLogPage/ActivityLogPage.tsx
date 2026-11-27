import { keepPreviousData, useInfiniteQuery, useQuery } from '@tanstack/react-query';
import type { ColumnFiltersState, SortingState } from '@tanstack/react-table';
import { useMemo, useState } from 'react';
import { m } from '../../paraglide/messages';
import type {
  ActivityLogEventTypeValue,
  ActivityLogModuleValue,
} from '../../shared/api/activity-log-types';
import api from '../../shared/api/api';
import type { ActivityLogEvent, ActivityLogSortKey } from '../../shared/api/types';
import { EnterpriseHeroHeader } from '../../shared/components/EnterpriseHeroHeader/EnterpriseHeroHeader';
import { Page } from '../../shared/components/Page/Page';
import { TablePageLayout } from '../../shared/layout/TablePageLayout/TablePageLayout';
import { getLocationsQueryOptions } from '../../shared/query';
import type { DateRange } from '../../shared/xguard-ui/components/DateInput/types';
import { isPresent } from '../../shared/xguard-ui/utils/isPresent';
import { ActivityLogTable } from './ActivityLogTable';
import { LogDetailsDrawer } from './LogDetailsDrawer/LogDetailsDrawer';

const mapColumnFiltersToApiParams = (
  columnFilters: ColumnFiltersState,
): Record<string, string[]> => {
  const result: Record<string, string[]> = {};
  for (const filter of columnFilters) {
    if (Array.isArray(filter.value) && filter.value.length > 0) {
      result[filter.id] = filter.value.filter(
        (value): value is string => typeof value === 'string',
      );
    }
  }
  return result;
};

export const ActivityLogPage = () => {
  const [search, setSearch] = useState('');
  const [dateRange, setDateRange] = useState<DateRange | null>(null);
  const [sortingState, setSortingState] = useState<SortingState>([
    { id: 'timestamp', desc: true },
  ]);
  const [columnFilters, setColumnFilters] = useState<ColumnFiltersState>([]);
  const [selectedRow, setSelectedRow] = useState<ActivityLogEvent | null>(null);

  const { data: locations } = useQuery(getLocationsQueryOptions);
  const locationFilterOptions = useMemo(
    () =>
      locations?.map((loc) => ({
        id: loc.name,
        label: loc.name,
        searchFields: [loc.name],
      })) ?? [],
    [locations],
  );

  const filterParams = useMemo(
    () => mapColumnFiltersToApiParams(columnFilters),
    [columnFilters],
  );

  const eventFilter = filterParams.event as ActivityLogEventTypeValue[] | undefined;
  const moduleFilter = filterParams.module as ActivityLogModuleValue[] | undefined;
  const locationFilter = filterParams.location as string[] | undefined;

  const activeSorting = sortingState[0];

  const { data, fetchNextPage, isFetchingNextPage } = useInfiniteQuery({
    queryKey: ['activity-log', { search, dateRange, sortingState, columnFilters }],
    initialPageParam: 1,
    queryFn: ({ pageParam }) =>
      api.getActivityLog({
        page: pageParam,
        search: search.length > 0 ? search : undefined,
        from: dateRange?.start.toISOString(),
        until: dateRange?.end.toISOString(),
        sort_by: activeSorting?.id as ActivityLogSortKey,
        sort_order: activeSorting ? (activeSorting.desc ? 'desc' : 'asc') : undefined,
        event: eventFilter,
        module: moduleFilter,
        location: locationFilter,
      }),
    placeholderData: keepPreviousData,
    getNextPageParam: (lastPage) => lastPage?.pagination.next_page,
    getPreviousPageParam: (page) => {
      if (page.pagination.current_page !== 1) {
        return page.pagination.current_page - 1;
      }
      return null;
    },
  });

  const flatQueryData = useMemo(() => data?.pages.flat() ?? null, [data?.pages]);
  const flatData = useMemo(
    () => flatQueryData?.flatMap((page) => page.data) ?? null,
    [flatQueryData],
  );

  const lastItem = flatQueryData ? flatQueryData[flatQueryData?.length - 1] : null;
  const pagination = lastItem ? lastItem.pagination : null;

  return (
    <Page id="activity-log-page" title={m.cmp_nav_item_activity_log()}>
      <TablePageLayout>
        <EnterpriseHeroHeader
          icon="activity"
          title={m.cmp_nav_item_activity_log()}
          subtitle="Real-time immutable audit trail of VPN sessions, firewall decisions, hardware attestation, and device posture checks."
          badgeProps={{
            text: 'Audit Stream',
            variant: 'success',
            size: 'compact',
          }}
        />
        {isPresent(flatData) && isPresent(pagination) && (
          <ActivityLogTable
            data={flatData}
            loadingNextPage={isFetchingNextPage}
            onNextPage={() => {
              fetchNextPage();
            }}
            hasNextPage={pagination.next_page !== null}
            search={search}
            onSearchChange={setSearch}
            sortingState={sortingState}
            onSortingChange={setSortingState}
            columnFilters={columnFilters}
            onColumnFiltersChange={setColumnFilters}
            locationFilterOptions={locationFilterOptions}
            dateRange={dateRange}
            onDateRangeChange={setDateRange}
            onRowClick={setSelectedRow}
          />
        )}
      </TablePageLayout>
      <LogDetailsDrawer
        selectedRow={selectedRow}
        onClose={() => {
          setSelectedRow(null);
        }}
      />
    </Page>
  );
};
