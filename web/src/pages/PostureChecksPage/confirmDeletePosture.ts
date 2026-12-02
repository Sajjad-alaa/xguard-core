import type { QueryKey } from '@tanstack/react-query';
import { queryClient } from '../../app/query';
import { m } from '../../paraglide/messages';
import api from '../../shared/api/api';
import { openModal } from '../../shared/hooks/modalControls/modalsSubjects';
import { ModalName } from '../../shared/hooks/modalControls/modalTypes';
import { Snackbar } from '../../shared/xguard-ui/providers/snackbar/snackbar';

/** Escapes text for the Markdown confirm body, so a rule or policy name is shown as written. */
export const escapeMarkdown = (text: string): string =>
  text.replace(/[\\`*_{}[\]()#+\-.!|<>~]/g, (c) => `\\${c}`);

/** The Markdown body: the plain question, or the list of firewall rules that block the delete. */
export const deletePostureBody = (name: string, ruleNames: string[]): string => {
  if (ruleNames.length === 0) {
    return m.posture_checks_delete_confirm_body({ name: escapeMarkdown(name) });
  }
  const list = ruleNames.map((rule) => `- ${escapeMarkdown(rule)}`).join('\n');
  return `${m.posture_checks_delete_blocked_body({ name: escapeMarkdown(name) })}\n\n${list}`;
};

interface DeletablePosture {
  id: number;
  name: string;
  firewall_rules?: number[];
}

/**
 * Asks before deleting a posture policy. A policy that firewall Allow rules require cannot be
 * deleted (Core answers 409): the dialog lists those rules instead of offering the delete.
 */
export const confirmDeletePosture = async (
  posture: DeletablePosture,
  invalidateKeys: QueryKey[],
  onDeleted?: () => void,
) => {
  const ruleIds = posture.firewall_rules ?? [];
  let ruleNames: string[] = [];
  if (ruleIds.length > 0) {
    try {
      const rules = await queryClient.fetchQuery({
        queryKey: ['firewall', 'rule'],
        queryFn: api.firewall.getRules,
      });
      ruleNames = rules.data
        .filter((rule) => ruleIds.includes(rule.id))
        .map((rule) => rule.name);
    } catch {
      // Fall back to the ids; Core refuses the delete either way.
    }
    if (ruleNames.length === 0) {
      ruleNames = ruleIds.map((id) => `#${id}`);
    }
  }
  const blocked = ruleNames.length > 0;
  openModal(ModalName.ConfirmAction, {
    title: blocked
      ? m.posture_checks_delete_blocked_title()
      : m.posture_checks_delete_confirm_title(),
    contentMd: deletePostureBody(posture.name, ruleNames),
    actionPromise: () => api.devicePosture.deleteDevicePosture(posture.id),
    invalidateKeys,
    submitProps: blocked ? undefined : { text: m.controls_delete(), variant: 'critical' },
    onSuccess: () => {
      Snackbar.default(m.posture_checks_delete_success());
      onDeleted?.();
    },
    onError: (message) => Snackbar.error(message || m.posture_checks_delete_failed()),
  });
};
