import { describe, expect, it } from 'vitest';
import { m } from '../../paraglide/messages';
import { createAdminErrorMessage, useSetupCodeStore } from './setupCode';

describe('setup code', () => {
  it('reports a refused setup code distinctly from other failures', () => {
    expect(createAdminErrorMessage({ response: { status: 403 } })).toBe(
      m.initial_setup_setup_code_rejected(),
    );
    expect(createAdminErrorMessage({ response: { status: 500 } })).toBe(
      m.initial_setup_admin_user_error_create_failed(),
    );
    expect(createAdminErrorMessage(undefined)).toBe(
      m.initial_setup_admin_user_error_create_failed(),
    );
  });

  it('keeps the code in memory only', () => {
    useSetupCodeStore.getState().setCode('ABCD-EFGH');
    expect(useSetupCodeStore.getState().code).toBe('ABCD-EFGH');
    expect('persist' in useSetupCodeStore).toBe(false);
  });
});
