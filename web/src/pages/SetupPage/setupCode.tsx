import type { AxiosError } from 'axios';
import { create } from 'zustand';
import { m } from '../../paraglide/messages';
import { Input } from '../../shared/xguard-ui/components/Input/Input';

type SetupCodeStore = {
  code: string;
  setCode: (code: string) => void;
};

// The setup code proves the person in front of the wizard can read the Core log. It is kept in
// memory only, never in browser storage.
export const useSetupCodeStore = create<SetupCodeStore>()((set) => ({
  code: '',
  setCode: (code) => set({ code }),
}));

export const SetupCodeField = () => {
  const code = useSetupCodeStore((s) => s.code);
  const setCode = useSetupCodeStore((s) => s.setCode);
  return (
    <Input
      name="setup_code"
      testId="field-setup_code"
      label={m.initial_setup_setup_code_label()}
      helper={m.initial_setup_setup_code_helper()}
      value={code}
      required
      autocomplete="one-time-code"
      onChange={(value) => setCode(String(value ?? ''))}
    />
  );
};

/** Message for a failed admin creation: a 403 means a wrong code or a closed admin step. */
export const createAdminErrorMessage = (error: unknown): string =>
  (error as AxiosError | undefined)?.response?.status === 403
    ? m.initial_setup_setup_code_rejected()
    : m.initial_setup_admin_user_error_create_failed();
