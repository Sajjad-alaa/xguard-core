import { useMemo } from 'react';
import z from 'zod';
import { useShallow } from 'zustand/react/shallow';
import { m } from '../../../paraglide/messages';
import { Controls } from '../../../shared/components/Controls/Controls';
import { WizardCard } from '../../../shared/components/wizard/WizardCard/WizardCard';
import { useAppForm } from '../../../shared/form';
import { formChangeLogic } from '../../../shared/formLogic';
import { Validate } from '../../../shared/validate';
import { Button } from '../../../shared/xguard-ui/components/Button/Button';
import { InfoBanner } from '../../../shared/xguard-ui/components/InfoBanner/InfoBanner';
import { SizedBox } from '../../../shared/xguard-ui/components/SizedBox/SizedBox';
import { ThemeSpacing } from '../../../shared/xguard-ui/types';
import { useMigrationWizardStore } from '../store/useMigrationWizardStore';

type FormFields = StoreValues;

type StoreValues = {
  common_name: string;
  ip_or_domain: string;
  grpc_port: number;
  adoption_token: string;
};

export const MigrationWizardEdgeComponentStep = () => {
  const defaultValues = useMigrationWizardStore(
    useShallow(
      (s): FormFields => ({
        common_name: s.common_name,
        ip_or_domain: s.ip_or_domain,
        grpc_port: s.grpc_port,
        adoption_token: s.adoption_token,
      }),
    ),
  );

  const formSchema = useMemo(
    () =>
      z.object({
        common_name: z
          .string()
          .min(1, m.edge_setup_component_error_common_name_required()),
        ip_or_domain: z
          .string()
          .min(1, m.edge_setup_component_error_ip_or_domain_required())
          .refine((val) =>
            Validate.any(
              val,
              [Validate.IPv4, Validate.IPv6, Validate.Domain, Validate.Hostname],
              false,
            ),
          ),
        grpc_port: z
          .number()
          .min(1, m.edge_setup_component_error_grpc_port_required())
          .max(65535, m.edge_setup_component_error_grpc_port_max()),
        adoption_token: z
          .string()
          .trim()
          .min(1, m.edge_setup_component_error_adoption_token_required())
          .regex(
            /^[\x21-\x7e]{0,256}$/,
            m.edge_setup_component_error_adoption_token_invalid(),
          ),
      }),
    [],
  );

  const form = useAppForm({
    defaultValues,
    validationLogic: formChangeLogic,
    validators: {
      onSubmit: formSchema,
      onChange: formSchema,
    },
    onSubmit: ({ value }) => {
      useMigrationWizardStore.setState({
        ...value,
        proxy_url: {
          domain: value.ip_or_domain,
          port: value.grpc_port,
        },
      });
      useMigrationWizardStore.getState().next();
    },
  });

  return (
    <WizardCard>
      <InfoBanner
        icon="info-outlined"
        variant="info"
        text={m.migration_wizard_edge_component_info()}
      />
      <SizedBox height={ThemeSpacing.Xl} />
      <form
        onSubmit={(e) => {
          e.stopPropagation();
          e.preventDefault();
          form.handleSubmit();
        }}
      >
        <form.AppForm>
          <form.AppField name="common_name">
            {(field) => (
              <field.FormInput
                required
                label={m.edge_setup_component_label_common_name()}
                helper={m.edge_setup_component_error_common_name_help()}
                type="text"
              />
            )}
          </form.AppField>
          <SizedBox height={ThemeSpacing.Xl} />
          <form.AppField name="ip_or_domain">
            {(field) => (
              <field.FormInput
                required
                label={m.edge_setup_component_label_ip_or_domain()}
                helper={m.edge_setup_component_label_ip_or_domain_help()}
                type="text"
              />
            )}
          </form.AppField>
          <SizedBox height={ThemeSpacing.Xl} />
          <form.AppField name="grpc_port">
            {(field) => (
              <field.FormInput
                required
                label={m.edge_setup_component_label_grpc_port()}
                helper={m.edge_setup_component_label_grpc_port_help()}
                type="number"
              />
            )}
          </form.AppField>
          <SizedBox height={ThemeSpacing.Xl} />
          <form.AppField name="adoption_token">
            {(field) => (
              <field.FormInput
                required
                label={m.edge_setup_component_label_adoption_token()}
                helper={m.edge_setup_component_label_adoption_token_help()}
                type="password"
              />
            )}
          </form.AppField>
          <Controls>
            <Button
              variant="outlined"
              text={m.controls_back()}
              onClick={() => {
                useMigrationWizardStore.getState().back();
              }}
            />
            <div className="right">
              <Button text={m.edge_setup_component_controls_submit()} type="submit" />
            </div>
          </Controls>
        </form.AppForm>
      </form>
    </WizardCard>
  );
};
