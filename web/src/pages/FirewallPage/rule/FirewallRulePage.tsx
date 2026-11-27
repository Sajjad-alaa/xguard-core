import './style.scss';
import { useStore } from '@tanstack/react-form';
import { useMutation, useSuspenseQuery } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import axios from 'axios';
import { useMemo } from 'react';
import { m } from '../../../paraglide/messages';
import api from '../../../shared/api/api';
import { type FirewallRule, FirewallRuleAction } from '../../../shared/api/types';
import { EditPage } from '../../../shared/components/EditPage/EditPage';
import { EditPageControls } from '../../../shared/components/EditPageControls/EditPageControls';
import { useAppForm } from '../../../shared/form';
import { formChangeLogic } from '../../../shared/formLogic';
import { openModal } from '../../../shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../../../shared/hooks/modalControls/modalTypes';
import { getFirewallRulesQueryOptions } from '../../../shared/query';
import { Badge } from '../../../shared/xguard-ui/components/Badge/Badge';
import { BadgeVariant } from '../../../shared/xguard-ui/components/Badge/types';
import { Button } from '../../../shared/xguard-ui/components/Button/Button';
import { EmptyStateFlexible } from '../../../shared/xguard-ui/components/EmptyStateFlexible/EmptyStateFlexible';
import { SizedBox } from '../../../shared/xguard-ui/components/SizedBox/SizedBox';
import { Snackbar } from '../../../shared/xguard-ui/providers/snackbar/snackbar';
import { ThemeSpacing } from '../../../shared/xguard-ui/types';
import { actionLabel, protocolName } from '../summary';
import { type FirewallNames, useFirewallNames } from '../useFirewallNames';
import {
  COMMON_PROTOCOLS,
  duplicateRuleToForm,
  emptyForm,
  type FormFields,
  formSchema,
  formToInput,
  ruleToForm,
} from './form';

type Props = {
  ruleId?: number;
  duplicateOf?: number;
};

const actionOptions = [
  FirewallRuleAction.Allow,
  FirewallRuleAction.Deny,
  FirewallRuleAction.Reject,
].map((action) => ({ key: action, label: actionLabel(action), value: action }));

const toOptions = (items: FirewallNames['users']) =>
  items.map((item) => ({ id: item.id, label: item.label }));

const errorMessage = (error: unknown) =>
  axios.isAxiosError(error) && typeof error.response?.data?.msg === 'string'
    ? error.response.data.msg
    : m.firewall_save_failed();

export const FirewallRulePage = ({ ruleId, duplicateOf }: Props) => {
  const navigate = useNavigate();
  const { data: rules } = useSuspenseQuery(getFirewallRulesQueryOptions);
  const names = useFirewallNames();

  const existingRule = useMemo(
    () => (ruleId !== undefined ? rules.find((r) => r.id === ruleId) : undefined),
    [rules, ruleId],
  );
  const sourceRule = useMemo(
    () =>
      duplicateOf !== undefined ? rules.find((r) => r.id === duplicateOf) : undefined,
    [rules, duplicateOf],
  );

  const isEdit = ruleId !== undefined;

  if (isEdit && !existingRule) {
    return (
      <EditPage
        pageTitle={m.firewall_title()}
        links={[
          <Link key="firewall" to="/firewall">
            {m.firewall_title()}
          </Link>,
        ]}
        onBack={() => navigate({ to: '/firewall' })}
        headerProps={{ title: m.firewall_modal_edit_title() }}
      >
        <EmptyStateFlexible
          icon="rules"
          title={m.firewall_rule_not_found_title()}
          subtitle={m.firewall_rule_not_found_subtitle()}
          primaryAction={{
            text: m.firewall_back_to_rules(),
            onClick: () => navigate({ to: '/firewall' }),
          }}
        />
      </EditPage>
    );
  }

  const breadcrumbs = [
    <Link key="firewall" to="/firewall">
      {m.firewall_title()}
    </Link>,
    <span key="current">
      {existingRule ? existingRule.name : m.firewall_modal_create_title()}
    </span>,
  ];

  return (
    <EditPage
      id="firewall-rule-page"
      wide
      pageTitle={m.firewall_title()}
      links={breadcrumbs}
      onBack={() => navigate({ to: '/firewall' })}
      headerProps={{
        icon: 'protection',
        title: existingRule
          ? m.firewall_modal_edit_title()
          : m.firewall_modal_create_title(),
        subtitle:
          'Define zero-trust packet enforcement, identity sources, destinations, service ports, and posture requirements.',
        badgeProps: existingRule
          ? {
              text: `Order #${existingRule.priority}`,
              variant: 'additional',
              size: 'compact',
            }
          : undefined,
      }}
    >
      <FirewallRuleForm rule={existingRule} duplicateSource={sourceRule} names={names} />
    </EditPage>
  );
};

type FormProps = {
  rule?: FirewallRule;
  duplicateSource?: FirewallRule;
  names: FirewallNames;
};

const summarizeSources = (values: FormFields): string => {
  if (values.any_source) return m.firewall_label_any_source();
  const parts: string[] = [];
  if (values.all_users) {
    parts.push(m.firewall_all_users());
  } else if (values.users.length > 0) {
    parts.push(`${values.users.length} user(s)`);
  }
  if (values.groups.length > 0) {
    parts.push(`${values.groups.length} group(s)`);
  }
  if (values.all_network_devices) {
    parts.push(m.firewall_all_network_devices());
  } else if (values.devices.length > 0) {
    parts.push(`${values.devices.length} device(s)`);
  }
  return parts.length > 0 ? parts.join(', ') : 'No sources selected yet';
};

const summarizeDestinations = (values: FormFields): string => {
  if (values.any_destination) return m.firewall_label_any_destination();
  const entries = (values.destinations ?? '')
    .split(/[\s,]+/)
    .map((v) => v.trim())
    .filter(Boolean);
  if (entries.length === 0) return 'No targets entered yet';
  if (entries.length <= 2) return entries.join(', ');
  return `${entries.slice(0, 2).join(', ')} +${entries.length - 2}`;
};

const FirewallRuleForm = ({ rule, duplicateSource, names }: FormProps) => {
  const navigate = useNavigate();

  const defaultValues = useMemo((): FormFields => {
    if (rule) return ruleToForm(rule);
    if (duplicateSource) return duplicateRuleToForm(duplicateSource);
    return emptyForm();
  }, [rule, duplicateSource]);

  const mutationOptions = {
    meta: { invalidate: [['firewall']] },
    onSuccess: () => {
      Snackbar.success(m.firewall_save_success());
      navigate({ to: '/firewall' });
    },
    onError: (error: unknown) => Snackbar.error(errorMessage(error)),
  };

  const { mutateAsync: addRule } = useMutation({
    mutationFn: api.firewall.addRule,
    ...mutationOptions,
  });
  const { mutateAsync: editRule } = useMutation({
    mutationFn: api.firewall.editRule,
    ...mutationOptions,
  });

  const form = useAppForm({
    defaultValues,
    validationLogic: formChangeLogic,
    validators: {
      onSubmit: formSchema,
      onChange: formSchema,
    },
    onSubmit: async ({ value }) => {
      const input = formToInput(value, rule?.expires_at ?? null);
      try {
        if (rule) {
          await editRule({ id: rule.id, ...input });
        } else {
          await addRule(input);
        }
      } catch {
        // Reported by the mutation's onError.
      }
    },
  });

  const isSubmitting = useStore(form.store, (s) => s.isSubmitting);
  const values = useStore(form.store, (s) => s.values);
  const {
    action,
    any_source: anySource,
    all_users: allUsers,
    all_network_devices: allDevices,
    any_destination: anyDestination,
    all_locations: allLocations,
  } = values;

  const userOptions = useMemo(() => toOptions(names.users), [names.users]);
  const groupOptions = useMemo(() => toOptions(names.groups), [names.groups]);
  const deviceOptions = useMemo(() => toOptions(names.devices), [names.devices]);
  const locationOptions = useMemo(() => toOptions(names.locations), [names.locations]);
  const postureOptions = useMemo(() => toOptions(names.postures ?? []), [names.postures]);
  const counter = (count: number) => `+${count}`;

  const actionBadgeVariant =
    action === FirewallRuleAction.Allow
      ? BadgeVariant.Success
      : action === FirewallRuleAction.Deny
        ? BadgeVariant.Critical
        : BadgeVariant.Warning;

  const selectedProtocols = useMemo(() => {
    const list = Array.from(values.protocols).map((proto) => protocolName(proto));
    return list.length > 0 ? list.join(', ') : 'Any protocol';
  }, [values.protocols]);

  const sourcesSummary = useMemo(() => summarizeSources(values), [values]);
  const destinationsSummary = useMemo(() => summarizeDestinations(values), [values]);
  const locationsSummary = values.all_locations
    ? m.firewall_all_locations()
    : values.locations.length > 0
      ? `${values.locations.length} location(s)`
      : 'None selected';

  return (
    <form
      className="firewall-rule-form"
      onSubmit={(e) => {
        e.stopPropagation();
        e.preventDefault();
        form.handleSubmit();
      }}
    >
      <form.AppForm>
        <div className="firewall-rule-layout">
          <div className="firewall-rule-main">
            <section className="rule-section-card">
              <div className="rule-section-header">
                <div>
                  <h5>{m.firewall_section_general()}</h5>
                  <p>Identity, enforcement action, and priority order.</p>
                </div>
              </div>
              <form.AppField name="name">
                {(field) => <field.FormInput required label={m.firewall_label_name()} />}
              </form.AppField>
              <SizedBox height={ThemeSpacing.Xl} />
              <form.AppField name="description">
                {(field) => <field.FormTextarea label={m.firewall_label_description()} />}
              </form.AppField>
              <SizedBox height={ThemeSpacing.Xl} />
              <div className="row">
                <form.AppField name="action">
                  {(field) => (
                    <field.FormSelect
                      required
                      label={m.firewall_label_action()}
                      helper={m.firewall_helper_action()}
                      options={actionOptions}
                    />
                  )}
                </form.AppField>
                <form.AppField name="priority">
                  {(field) => (
                    <field.FormInput
                      type="number"
                      required
                      label={m.firewall_label_priority()}
                      helper={m.firewall_helper_priority()}
                    />
                  )}
                </form.AppField>
              </div>
              <SizedBox height={ThemeSpacing.Xl} />
              <form.AppField name="enabled">
                {(field) => <field.FormToggle label={m.firewall_label_enabled()} />}
              </form.AppField>
            </section>

            <section className="rule-section-card">
              <div className="rule-section-header">
                <div>
                  <h5>{m.firewall_section_sources()}</h5>
                  <p>{m.firewall_section_sources_text()}</p>
                </div>
              </div>
              <form.AppField name="any_source">
                {(field) => <field.FormToggle label={m.firewall_label_any_source()} />}
              </form.AppField>
              {!anySource && (
                <>
                  <SizedBox height={ThemeSpacing.Xl} />
                  <form.AppField name="users">
                    {(field) => (
                      <field.FormSelectMultiple
                        options={userOptions}
                        counterText={counter}
                        editText={m.firewall_edit_selection()}
                        modalTitle={m.firewall_select_users()}
                        toggleText={m.firewall_all_users()}
                        toggleValue={allUsers}
                        onToggleChange={(value) => form.setFieldValue('all_users', value)}
                      />
                    )}
                  </form.AppField>
                  <SizedBox height={ThemeSpacing.Xl} />
                  <p className="field-label">{m.firewall_label_groups()}</p>
                  <form.AppField name="groups">
                    {(field) => (
                      <field.FormSelectMultiple
                        options={groupOptions}
                        counterText={counter}
                        editText={m.firewall_edit_selection()}
                        modalTitle={m.firewall_select_groups()}
                        toggleValue={false}
                        onToggleChange={() => {}}
                      />
                    )}
                  </form.AppField>
                  <SizedBox height={ThemeSpacing.Xl} />
                  <form.AppField name="devices">
                    {(field) => (
                      <field.FormSelectMultiple
                        options={deviceOptions}
                        counterText={counter}
                        editText={m.firewall_edit_selection()}
                        modalTitle={m.firewall_select_devices()}
                        toggleText={m.firewall_all_network_devices()}
                        toggleValue={allDevices}
                        onToggleChange={(value) =>
                          form.setFieldValue('all_network_devices', value)
                        }
                      />
                    )}
                  </form.AppField>
                </>
              )}
            </section>

            <div className="rule-two-col">
              <section className="rule-section-card">
                <div className="rule-section-header">
                  <div>
                    <h5>{m.firewall_section_destinations()}</h5>
                    <p>Destination hosts, subnets, or CIDRs.</p>
                  </div>
                </div>
                <form.AppField name="any_destination">
                  {(field) => (
                    <field.FormToggle label={m.firewall_label_any_destination()} />
                  )}
                </form.AppField>
                {!anyDestination && (
                  <>
                    <SizedBox height={ThemeSpacing.Xl} />
                    <form.AppField name="destinations">
                      {(field) => (
                        <field.FormTextarea
                          required
                          label={m.firewall_label_destinations()}
                          helper={m.firewall_helper_destinations()}
                        />
                      )}
                    </form.AppField>
                  </>
                )}
              </section>

              <section className="rule-section-card">
                <div className="rule-section-header">
                  <div>
                    <h5>{m.firewall_section_services()}</h5>
                    <p>Layer 3/4 protocols and port ranges.</p>
                  </div>
                </div>
                <p className="field-label">{m.firewall_label_protocols()}</p>
                <form.AppField name="protocols">
                  {(field) => (
                    <field.FormCheckboxGroup
                      values={[...COMMON_PROTOCOLS]}
                      getLabel={protocolName}
                    />
                  )}
                </form.AppField>
                <SizedBox height={ThemeSpacing.Xl} />
                <form.AppField name="ports">
                  {(field) => (
                    <field.FormInput
                      label={m.firewall_label_ports()}
                      helper={m.firewall_helper_ports()}
                    />
                  )}
                </form.AppField>
              </section>
            </div>

            <div className="rule-two-col">
              <section className="rule-section-card">
                <div className="rule-section-header">
                  <div>
                    <h5>{m.firewall_section_locations()}</h5>
                    <p>Select target locations enforcing this rule.</p>
                  </div>
                </div>
                <form.AppField name="locations">
                  {(field) => (
                    <field.FormSelectMultiple
                      options={locationOptions}
                      counterText={counter}
                      editText={m.firewall_edit_selection()}
                      modalTitle={m.firewall_select_locations()}
                      toggleText={m.firewall_all_locations()}
                      toggleValue={allLocations}
                      onToggleChange={(value) =>
                        form.setFieldValue('all_locations', value)
                      }
                    />
                  )}
                </form.AppField>
              </section>

              <section className="rule-section-card">
                <div className="rule-section-header">
                  <div>
                    <h5>{m.firewall_section_posture()}</h5>
                    <p>Optional device compliance gates for Allow traffic.</p>
                  </div>
                </div>
                {action === FirewallRuleAction.Allow ? (
                  <>
                    <p className="section-helper">{m.firewall_section_posture_text()}</p>
                    {postureOptions.length === 0 ? (
                      <p className="section-helper">
                        {m.firewall_postures_empty_cta()}{' '}
                        <Link to="/posture-checks/new">
                          {m.firewall_postures_create_link()}
                        </Link>
                      </p>
                    ) : (
                      <form.AppField name="postures">
                        {(field) => (
                          <field.FormSelectMultiple
                            options={postureOptions}
                            counterText={counter}
                            editText={m.firewall_edit_selection()}
                            modalTitle={m.firewall_select_postures()}
                            toggleValue={false}
                            onToggleChange={() => {}}
                          />
                        )}
                      </form.AppField>
                    )}
                  </>
                ) : (
                  <p className="section-helper">
                    {m.firewall_section_posture_deny_note()}
                  </p>
                )}
              </section>
            </div>

            <EditPageControls
              deleteProps={
                rule
                  ? {
                      text: m.controls_delete(),
                      disabled: isSubmitting,
                      onClick: () =>
                        openModal(ModalName.ConfirmAction, {
                          title: m.firewall_delete_confirm_title(),
                          contentMd: m.firewall_delete_confirm_body({ name: rule.name }),
                          actionPromise: () => api.firewall.deleteRule(rule.id),
                          invalidateKeys: [['firewall']],
                          submitProps: {
                            text: m.controls_delete(),
                            variant: 'critical',
                          },
                          onSuccess: () => {
                            Snackbar.default(m.firewall_delete_success());
                            navigate({ to: '/firewall', replace: true });
                          },
                          onError: () => Snackbar.error(m.firewall_delete_failed()),
                        }),
                    }
                  : undefined
              }
              cancelProps={{
                disabled: isSubmitting,
                onClick: () => navigate({ to: '/firewall' }),
              }}
              submitProps={{
                testId: 'submit',
                text: rule ? m.controls_save_changes() : m.firewall_add(),
                loading: isSubmitting,
                onClick: () => form.handleSubmit(),
              }}
            />
          </div>

          <aside className="firewall-rule-sidebar" aria-label="Live rule summary">
            <div className="summary-card">
              <div className="summary-card-header">
                <p className="summary-title">Live Rule Preview</p>
                <p className="summary-subtitle">
                  Real-time snapshot of enforcement scope
                </p>
              </div>

              <div className="summary-identity">
                <p className="summary-rule-name">
                  {values.name.trim() || 'Untitled firewall rule'}
                </p>
                {values.description?.trim() && (
                  <p className="summary-rule-desc">{values.description.trim()}</p>
                )}
              </div>

              <div className="summary-badges">
                <Badge
                  size="compact"
                  variant={actionBadgeVariant}
                  text={actionLabel(action)}
                />
                <Badge
                  size="compact"
                  variant={values.enabled ? BadgeVariant.Success : BadgeVariant.Neutral}
                  text={values.enabled ? 'Enabled' : 'Disabled'}
                />
                <span className="summary-order-pill">#{values.priority}</span>
              </div>

              <div className="summary-block">
                <span className="summary-label">Sources (Who)</span>
                <span className="summary-value">{sourcesSummary}</span>
              </div>

              <div className="summary-block">
                <span className="summary-label">Destinations (Where)</span>
                <span className="summary-value">{destinationsSummary}</span>
              </div>

              <div className="summary-block">
                <span className="summary-label">Protocols &amp; Ports</span>
                <span className="summary-value">
                  {selectedProtocols}
                  {values.ports?.trim() ? ` (${values.ports.trim()})` : ' • All ports'}
                </span>
              </div>

              <div className="summary-block">
                <span className="summary-label">Locations</span>
                <span className="summary-value">{locationsSummary}</span>
              </div>

              <div className="summary-block">
                <span className="summary-label">Posture Enforcement</span>
                <span className="summary-value">
                  {action === FirewallRuleAction.Allow
                    ? values.postures.length > 0
                      ? `${values.postures.length} posture policy check(s)`
                      : 'No posture checks required'
                    : 'Not applicable on Deny/Reject'}
                </span>
              </div>

              <div className="summary-actions">
                <Button
                  testId="summary-submit"
                  text={rule ? m.controls_save_changes() : m.firewall_add()}
                  loading={isSubmitting}
                  onClick={() => form.handleSubmit()}
                />
                <Button
                  variant="secondary"
                  text={m.controls_cancel()}
                  disabled={isSubmitting}
                  onClick={() => navigate({ to: '/firewall' })}
                />
              </div>
            </div>
          </aside>
        </div>
      </form.AppForm>
    </form>
  );
};
