import { createFileRoute, notFound } from '@tanstack/react-router';
import { PosturePolicyEditorPage } from '../../../../../pages/PostureChecksPage/PosturePolicyEditorPage';
import {
  getDevicePosturesQueryOptions,
  getDevicePostureVersionsQueryOptions,
  getGeoIpStatusQueryOptions,
  getLocationsQueryOptions,
} from '../../../../../shared/query';

export const Route = createFileRoute(
  '/_authorized/_default/posture-checks/$postureId/edit',
)({
  loader: async ({ context, params }) => {
    const id = Number(params.postureId);
    if (!Number.isSafeInteger(id) || id <= 0) throw notFound();
    await Promise.all([
      context.queryClient.fetchQuery(getDevicePosturesQueryOptions),
      context.queryClient.fetchQuery(getDevicePostureVersionsQueryOptions),
      context.queryClient.fetchQuery(getLocationsQueryOptions),
      context.queryClient.fetchQuery(getGeoIpStatusQueryOptions).catch(() => null),
    ]);
    return id;
  },
  component: RouteComponent,
});

function RouteComponent() {
  const postureId = Route.useLoaderData();
  return <PosturePolicyEditorPage postureId={postureId} />;
}
