import { createFileRoute } from '@tanstack/react-router';
import { PosturePolicyEditorPage } from '../../../../pages/PostureChecksPage/PosturePolicyEditorPage';
import {
  getDevicePosturesQueryOptions,
  getDevicePostureVersionsQueryOptions,
  getGeoIpStatusQueryOptions,
  getLocationsQueryOptions,
} from '../../../../shared/query';

export const Route = createFileRoute('/_authorized/_default/posture-checks/new')({
  component: RouteComponent,
  loader: ({ context }) =>
    Promise.all([
      context.queryClient.fetchQuery(getDevicePosturesQueryOptions),
      context.queryClient.fetchQuery(getDevicePostureVersionsQueryOptions),
      context.queryClient.fetchQuery(getLocationsQueryOptions),
      context.queryClient.fetchQuery(getGeoIpStatusQueryOptions).catch(() => null),
    ]),
});

function RouteComponent() {
  return <PosturePolicyEditorPage />;
}
