import './style.scss';
import { useQuery } from '@tanstack/react-query';
import { useMemo } from 'react';
import { m } from '../../../paraglide/messages';
import {
  ActivityLogStreamType,
  type ActivityLogStreamTypeValue,
} from '../../../shared/api/types';
import {
  ContextualHelpKey,
  ContextualHelpSidebar,
} from '../../../shared/components/ContextualHelp';
import { SettingsHeader } from '../../../shared/components/SettingsHeader/SettingsHeader';
import { SettingsLayout } from '../../../shared/components/SettingsLayout/SettingsLayout';
import { openModal } from '../../../shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../../../shared/hooks/modalControls/modalTypes';
import { getActivityLogStreamsQueryOptions } from '../../../shared/query';
import { Button } from '../../../shared/xguard-ui/components/Button/Button';
import type { ButtonProps } from '../../../shared/xguard-ui/components/Button/types';
import { EmptyState } from '../../../shared/xguard-ui/components/EmptyState/EmptyState';
import { Icon } from '../../../shared/xguard-ui/components/Icon';
import { TableTop } from '../../../shared/xguard-ui/components/table/TableTop/TableTop';
import { ActivityLogStreamTable } from './ActivityLogStreamTable';
import { AddLogStreamingModal } from './modals/AddDestinationModal/AddLogStreamingModal';
import { openLogStreamingPreset } from './modals/AddDestinationModal/logStreamingPreset';
import { EditLogStreamingModal } from './modals/EditDestinationModal/EditLogStreamingModal';

type StreamTargetCard = {
  type: ActivityLogStreamTypeValue;
  title: string;
  protocol: string;
  summary: string;
  testId: string;
};

const STREAM_TARGETS: StreamTargetCard[] = [
  {
    type: ActivityLogStreamType.Syslog,
    title: 'Syslog',
    protocol: 'RFC 5424 / TLS',
    summary:
      'Stream structured audit and VPN events to SIEM appliances or syslog collectors.',
    testId: 'quick-stream-syslog',
  },
  {
    type: ActivityLogStreamType.Http,
    title: 'HTTP Webhook',
    protocol: 'HTTPS JSON',
    summary:
      'Deliver batched or newline-delimited JSON payloads with custom auth headers.',
    testId: 'quick-stream-http',
  },
  {
    type: ActivityLogStreamType.SplunkHec,
    title: 'Splunk HEC',
    protocol: 'Event Collector',
    summary: 'Forward security telemetry straight into Splunk indexes using HEC tokens.',
    testId: 'quick-stream-splunk',
  },
  {
    type: ActivityLogStreamType.LogstashHttp,
    title: 'Logstash',
    protocol: 'Elastic Pipeline',
    summary:
      'Ingest real-time control-plane and posture logs into Elastic Stack pipelines.',
    testId: 'quick-stream-logstash',
  },
  {
    type: ActivityLogStreamType.VectorHttp,
    title: 'Vector',
    protocol: 'High-Throughput',
    summary: 'Route high-volume security observability streams with Datadog Vector HTTP.',
    testId: 'quick-stream-vector',
  },
];

export const SettingsActivityLogStreamingPage = () => {
  const { data: streams } = useQuery(getActivityLogStreamsQueryOptions);

  const isEmpty = !streams || streams.length === 0;

  const addButtonProps = useMemo(
    (): ButtonProps => ({
      text: m.settings_activity_log_streaming_add_log_streaming_button(),
      iconLeft: 'file-add',
      testId: 'add-activity-stream',
      onClick: () => openModal(ModalName.AddLogStreaming),
    }),
    [],
  );

  return (
    <SettingsLayout
      id="settings-activity-log-streaming-tab"
      suggestion={<ContextualHelpSidebar pageKey={ContextualHelpKey.SettingsActivity} />}
    >
      <SettingsHeader
        icon="activity"
        title={m.settings_activity_log_streaming_title()}
        subtitle={m.settings_activity_log_streaming_description()}
        badgeProps={{
          text: `${streams?.length ?? 0} Active`,
          variant: isEmpty ? 'neutral' : 'success',
          size: 'compact',
        }}
      />
      {isEmpty ? (
        <div className="stream-empty-hub">
          <EmptyState
            id="empty-state-upstreams"
            icon="log"
            title={m.settings_activity_log_streaming_no_upstreams()}
            subtitle={m.settings_activity_log_streaming_no_upstreams_subtitle()}
            primaryAction={addButtonProps}
          />
          <div className="stream-destinations-section">
            <div className="destinations-header">
              <p className="destinations-title">
                Supported SIEM &amp; Telemetry Pipelines
              </p>
              <span className="destinations-hint">
                Select any destination below to configure streaming immediately
              </span>
            </div>
            <div className="stream-destinations-grid">
              {STREAM_TARGETS.map((target) => (
                <button
                  key={target.type}
                  type="button"
                  className="stream-destination-card"
                  data-testid={target.testId}
                  onClick={() => openLogStreamingPreset(target.type)}
                >
                  <div className="card-top">
                    <span className="card-name">{target.title}</span>
                    <span className="card-protocol">{target.protocol}</span>
                  </div>
                  <p className="card-summary">{target.summary}</p>
                  <span className="card-cta">
                    <span>Configure</span>
                    <Icon icon="arrow-small" size={14} />
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>
      ) : (
        <>
          <TableTop text={m.settings_activity_log_streaming_table_title()}>
            <Button {...addButtonProps} />
          </TableTop>
          <ActivityLogStreamTable data={streams} />
        </>
      )}
      <AddLogStreamingModal />
      <EditLogStreamingModal />
    </SettingsLayout>
  );
};
